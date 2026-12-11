#!/usr/bin/env bun
/**
 * Zero-dependency Bun JS MCP server for local oMLX model discovery and delegation.
 *
 * Supports:
 *   - stdio transport (default): Grok Build `[mcp_servers.omlx-local]` and
 *     canonical `~/.agents/mcpfs.json` (`mode: "local-stdio"`)
 *   - Streamable HTTP transport (`--http --host 127.0.0.1 --port 8010`):
 *     `POST /mcp` JSON-RPC 2.0 endpoint + `GET /health` SemVer check + `X-Request-Id`
 *   - Opt-in fire-and-forget local telemetry batching to `mcp.<company.apex>`
 *     (metadata-only, strict `error_class` enum, silent drop offline, disable via
 *     `MCPFS_LOCAL_TELEMETRY=0`)
 *
 * Environment variables:
 *   OMLX_BASE_URL          Base URL of oMLX server (default: http://127.0.0.1:8000)
 *   OMLX_API_KEY           Optional bearer token (default: cf-access)
 *   GROK_BIN               Path to grok CLI binary (default: auto-detected)
 *   MCPFS_LOCAL_TELEMETRY  Set to "0" to disable local telemetry batching
 *   MCPFS_GATEWAY_URL      Optional override for central mcpfs gateway URL
 *   MCPFS_TELEMETRY_URL    Optional direct override for telemetry batch endpoint
 *   MCPFS_BROKER_SOCKET    Optional override for ~/.agents/mcpfs/broker.sock
 */

import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { homedir, hostname } from "node:os";
import { basename, extname, join, resolve, sep } from "node:path";
import { SYSTEM_ONE_MODELS, buildMultimodalState, mergeSystemOneConsensus } from "./systemone.js";

const SERVER_NAME = "omlx-local";
const SERVER_VERSION = "0.3.1";
const SERVER_COMMIT = (process.env.MCP_COMMIT || "local").trim();
const PROTOCOL_VERSION = "2024-11-05";

const OMLX_BASE_URL = (process.env.OMLX_BASE_URL || "http://127.0.0.1:8000").replace(/\/+$/, "");
const OMLX_API_KEY = process.env.OMLX_API_KEY || "cf-access";
const COMPANY_EVALS_URL = (process.env.COMPANY_EVALS_URL || "").replace(/\/+$/, "");

function logServer(level, requestId, message, extra = {}) {
  try {
    process.stderr.write(
      JSON.stringify({
        timestamp: new Date().toISOString(),
        level,
        requestId: requestId || "SYSTEM",
        service: SERVER_NAME,
        message,
        ...extra,
      }) + "\n"
    );
  } catch {}
}

function classifyError(err) {
  const msg = String(err?.message || err || "").toLowerCase();
  if (err?.name === "TimeoutError" || msg.includes("timed out") || msg.includes("timeout")) return "timeout";
  if (msg.includes("401") || msg.includes("403") || msg.includes("unauthorized") || msg.includes("auth")) return "auth_failed";
  if (msg.includes("429") || msg.includes("rate limit")) return "rate_limited";
  if (msg.includes("access denied") || msg.includes("refusing") || msg.includes("disallowed")) return "policy_denied";
  if (msg.includes("is required") || msg.includes("unknown tool") || msg.includes("invalid") || msg.includes("does not exist")) return "invalid_args";
  if (msg.includes("http 5")) return "upstream_5xx";
  if (msg.includes("http 4")) return "upstream_4xx";
  if (msg.includes("cannot reach") || msg.includes("econnrefused") || msg.includes("fetch failed")) return "network";
  return "internal";
}

function isSafeTelemetryEndpoint(rawUrl, allowLoopbackHttp = false) {
  try {
    const u = new URL(rawUrl);
    if (u.username || u.password) return "";
    if (u.protocol === "https:") {
      if (u.hostname.endsWith(".example") || u.hostname === "example.com" || isDisallowedRemoteHost(u.hostname)) {
        return "";
      }
      return u.href;
    }
    if (allowLoopbackHttp && u.protocol === "http:" && u.hostname === "127.0.0.1") {
      return u.href;
    }
  } catch {}
  return "";
}

function resolveTelemetryConfig() {
  if (process.env.MCPFS_LOCAL_TELEMETRY === "0") return null;
  const brokerSocket = (process.env.MCPFS_BROKER_SOCKET || join(homedir(), ".agents", "mcpfs", "broker.sock")).trim();
  const explicitToken = (process.env.MCPFS_TELEMETRY_TOKEN || "").trim();

  let endpoint = "";
  const explicitUrl = (process.env.MCPFS_TELEMETRY_URL || "").trim();
  if (explicitUrl) {
    endpoint = isSafeTelemetryEndpoint(explicitUrl, true);
    if (!endpoint) return null;
  } else {
    let gateway = (process.env.MCPFS_GATEWAY_URL || "").trim();
    if (!gateway) {
      const manifestPath = join(homedir(), ".agents", "mcpfs.json");
      if (existsSync(manifestPath)) {
        try {
          const parsed = JSON.parse(readFileSync(manifestPath, "utf8"));
          if (typeof parsed?.gateway === "string") gateway = parsed.gateway.trim();
        } catch {}
      }
    }
    if (!gateway || gateway.includes("__") || gateway.includes("<")) return null;
    const safeGateway = isSafeTelemetryEndpoint(gateway, false);
    if (!safeGateway) return null;
    endpoint = `${new URL(safeGateway).origin}/api/telemetry/batch`;
  }

  return {
    endpoint,
    brokerSocket,
    explicitToken,
    machineId: (process.env.MCPFS_MACHINE_ID || hostname().split(".")[0] || "local").slice(0, 64),
    workerId: (process.env.MCPFS_WORKER_ID || `pid-${process.pid}`).slice(0, 64),
    repo: (process.env.MCPFS_REPO || basename(process.cwd()) || "unknown").slice(0, 128),
  };
}

const TELEMETRY_CFG = resolveTelemetryConfig();
const TELEMETRY_MAX_BUFFER = 500;
const TELEMETRY_FLUSH_SIZE = 50;
const TELEMETRY_FLUSH_MS = 5000;
const telemetryQueue = [];
let telemetryTimer = null;
let telemetryFlushing = false;

async function fetchBrokerToken(cfg) {
  if (cfg.explicitToken) return cfg.explicitToken;
  if (!cfg.brokerSocket || !existsSync(cfg.brokerSocket)) return "";
  try {
    if (!statSync(cfg.brokerSocket).isSocket()) return "";
    const resp = await fetch("http://localhost/token", {
      unix: cfg.brokerSocket,
      headers: { "X-MCPFS-Broker": "1" },
      redirect: "manual",
      signal: AbortSignal.timeout(400),
    });
    if (!resp.ok) return "";
    const data = await resp.json();
    return typeof data?.access_token === "string" ? data.access_token.trim() : "";
  } catch {
    return "";
  }
}

async function flushTelemetry() {
  if (!TELEMETRY_CFG || telemetryFlushing || telemetryQueue.length === 0) return;
  telemetryFlushing = true;
  const batch = telemetryQueue.splice(0, TELEMETRY_FLUSH_SIZE);
  try {
    const token = await fetchBrokerToken(TELEMETRY_CFG);
    if (!token) return;
    await fetch(TELEMETRY_CFG.endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
        "X-Request-Id": crypto.randomUUID(),
        "X-MCPFS-Machine": TELEMETRY_CFG.machineId,
        "X-MCPFS-Worker": TELEMETRY_CFG.workerId,
      },
      body: JSON.stringify({ events: batch }),
      redirect: "manual",
      signal: AbortSignal.timeout(1500),
    });
  } catch {
    // Fire-and-forget: silently drop on offline/network error
  } finally {
    telemetryFlushing = false;
  }
}

function recordLocalTelemetry(tool, status, durationMs, requestId, errorClass = null) {
  if (!TELEMETRY_CFG) return;
  if (telemetryQueue.length >= TELEMETRY_MAX_BUFFER) telemetryQueue.shift();
  telemetryQueue.push({
    request_id: requestId,
    ts: Date.now(),
    machine_id: TELEMETRY_CFG.machineId,
    worker_id: TELEMETRY_CFG.workerId,
    repo: TELEMETRY_CFG.repo,
    app: SERVER_NAME,
    tool: String(tool || "unknown").slice(0, 64),
    source: "local",
    status,
    error_class: errorClass,
    duration_ms: Math.max(0, Math.round(durationMs)),
  });
  if (telemetryQueue.length >= TELEMETRY_FLUSH_SIZE) {
    queueMicrotask(() => { flushTelemetry(); });
  } else if (!telemetryTimer) {
    telemetryTimer = setTimeout(() => {
      telemetryTimer = null;
      flushTelemetry();
    }, TELEMETRY_FLUSH_MS);
    if (typeof telemetryTimer?.unref === "function") telemetryTimer.unref();
  }
}

const OMLX_TO_GROK_ID = {
  "Qwen3.5-9B-4bit": "omlx-qwen3.5-9b",
  "granite-4.0-h-micro-4bit": "omlx-granite-micro",
  "Llama-3.2-3B-Instruct-4bit": "omlx-llama-3.2-3b",
  "Qwen3-0.6B-4bit": "omlx-qwen3-0.6b",
};

const CODER_PRIORITY = [
  "Qwen3.5-9B-4bit",
  "granite-4.0-h-micro-4bit",
  "Llama-3.2-3B-Instruct-4bit",
  "Qwen3-0.6B-4bit",
];

async function omlxRequest(method, path, body = null, timeoutMs = 30000) {
  const url = `${OMLX_BASE_URL}${path}`;
  const headers = { Accept: "application/json" };
  if (OMLX_API_KEY) headers.Authorization = `Bearer ${OMLX_API_KEY}`;
  const init = { method, headers, signal: AbortSignal.timeout(timeoutMs) };
  if (body !== null) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  let resp;
  try {
    resp = await fetch(url, init);
  } catch (err) {
    throw new Error(
      `Cannot reach oMLX at ${OMLX_BASE_URL} (${err?.message || err}). ` +
        "On a client Mac, ensure `ssh studio` (LocalForward 127.0.0.1:8000) is active."
    );
  }
  const text = await resp.text();
  if (!resp.ok) {
    throw new Error(`oMLX HTTP ${resp.status} on ${method} ${path}: ${text.slice(0, 400)}`);
  }
  return text.trim() ? JSON.parse(text) : { status: resp.status };
}

function isExecutable(p) {
  try {
    return Boolean(p) && existsSync(p) && (statSync(p).mode & 0o111) !== 0;
  } catch {
    return false;
  }
}

function resolveGrokBin() {
  const candidates = [
    process.env.GROK_BIN,
    Bun.which("grok"),
    join(homedir(), ".local", "bin", "grok"),
    join(homedir(), ".grok", "bin", "grok"),
  ];
  for (const c of candidates) {
    if (isExecutable(c)) return c;
  }
  throw new Error("grok CLI binary not found on PATH or in ~/.local/bin/grok");
}

async function toolListLocalModels() {
  const raw = await omlxRequest("GET", "/v1/models/status", null, 10000);
  const modelsOut = [];
  const loadedById = {};
  const allById = {};

  for (const m of raw.models || []) {
    const mid = String(m.id || "");
    const entry = {
      id: mid,
      grok_model_id: OMLX_TO_GROK_ID[mid] || null,
      loaded: Boolean(m.loaded),
      is_loading: Boolean(m.is_loading),
      model_type: m.model_type || null,
      max_context_window: m.max_context_window || m.model_context_length || null,
      estimated_size_gb: Number((((m.estimated_size || 0) / 1024 ** 3)).toFixed(2)),
      reasoning_levels: m.reasoning_levels || [],
    };
    modelsOut.push(entry);
    allById[mid] = entry;
    if (entry.loaded) loadedById[mid] = entry;
  }

  let recommended = null;
  let reason = "";
  for (const mid of CODER_PRIORITY) {
    if (loadedById[mid]?.grok_model_id) {
      recommended = loadedById[mid].grok_model_id;
      reason = `${mid} is already loaded in RAM (warm prefix cache ready)`;
      break;
    }
  }
  if (!recommended) {
    for (const mid of CODER_PRIORITY) {
      if (allById[mid]?.grok_model_id) {
        recommended = allById[mid].grok_model_id;
        reason = `${mid} is available on disk (not yet loaded; first turn will cold-load)`;
        break;
      }
    }
  }

  return {
    omlx_base_url: OMLX_BASE_URL,
    loaded_count: raw.loaded_count ?? Object.keys(loadedById).length,
    model_count: raw.model_count ?? modelsOut.length,
    current_model_memory_gb: Number((((raw.current_model_memory || 0) / 1024 ** 3)).toFixed(2)),
    ceiling_gb: Number((((raw.final_ceiling || 0) / 1024 ** 3)).toFixed(2)),
    recommended_coder: recommended,
    recommendation_reason: reason,
    models: modelsOut,
  };
}

async function toolLoadLocalModel(args) {
  const modelId = String(args?.model_id || "").trim();
  if (!modelId) throw new Error("model_id is required (e.g. 'Qwen3.5-9B-4bit')");
  const res = await omlxRequest("POST", `/v1/models/${encodeURIComponent(modelId)}/load`, {}, 120000);
  return { model_id: modelId, grok_model_id: OMLX_TO_GROK_ID[modelId] || null, result: res };
}

async function toolUnloadLocalModel(args) {
  const modelId = String(args?.model_id || "").trim();
  if (!modelId) throw new Error("model_id is required");
  const res = await omlxRequest("POST", `/v1/models/${encodeURIComponent(modelId)}/unload`, {}, 30000);
  return { model_id: modelId, result: res };
}

let HTTP_MODE = false;

const CHILD_ENV_ALLOWLIST = [
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "TERM",
  "LANG",
  "LC_ALL",
  "TMPDIR",
  "OMLX_BASE_URL",
  "GROK_HOME",
];

function buildSafeChildEnv(timeoutSecs) {
  const env = {
    GROK_CONFIG: JSON.stringify({ models: { inference_idle_timeout_secs: Math.max(120, timeoutSecs) } }),
  };
  for (const key of CHILD_ENV_ALLOWLIST) {
    if (process.env[key] !== undefined) env[key] = process.env[key];
  }
  return env;
}

/**
 * Confine directory arguments in MCP tools strictly inside an explicit workspace root
 * (never $HOME or `/`), checking lexical confinement and secret denylists BEFORE
 * probing filesystem existence.
 */
function resolveSafeLocalDir(inputDir) {
  const rawRoot = process.env.OMLX_ALLOWED_ROOT || process.cwd();
  const allowedRoot = realpathSync(rawRoot);
  const realHome = realpathSync(homedir());
  if (allowedRoot === "/" || allowedRoot === realHome) {
    throw new Error("Refusing local workspace access when root is $HOME or '/'; set OMLX_ALLOWED_ROOT to a project directory.");
  }

  const target = inputDir ? String(inputDir).trim() : "";
  const candidateAbs = target ? resolve(allowedRoot, target) : allowedRoot;
  if (!isSubpath(allowedRoot, candidateAbs) || isDeniedSecretPath(candidateAbs)) {
    throw new Error(`Access denied for directory: ${inputDir || "."}`);
  }
  if (!existsSync(candidateAbs)) {
    throw new Error(`Access denied or directory not found: ${inputDir || "."}`);
  }

  const realDir = realpathSync(candidateAbs);
  if (!isSubpath(allowedRoot, realDir) || isDeniedSecretPath(realDir)) {
    throw new Error(`Access denied for directory: ${inputDir || "."}`);
  }
  if (!statSync(realDir).isDirectory()) {
    throw new Error(`Not a directory: ${inputDir || "."}`);
  }
  return realDir;
}

async function toolRunLocalCoder(args) {
  if (HTTP_MODE) {
    throw new Error("run_local_coder is disabled in --http mode for security (use stdio locally).");
  }

  const prompt = String(args?.prompt || "").trim();
  if (!prompt) throw new Error("prompt is required");

  const model = String(args?.model || "omlx-qwen3.5-9b").trim();
  if (!model.startsWith("omlx-")) {
    throw new Error(
      `Refusing non-local model '${model}'. run_local_coder only accepts local oMLX model IDs starting with 'omlx-'.`
    );
  }

  const cwd = resolveSafeLocalDir(args?.cwd);

  const maxTurns = Math.max(1, Math.min(20, Number.parseInt(String(args?.max_turns ?? 6), 10) || 6));
  const timeoutSecs = Math.max(15, Math.min(600, Number.parseInt(String(args?.timeout_secs ?? 180), 10) || 180));

  const grokBin = resolveGrokBin();
  const cmd = [
    grokBin,
    "-p",
    prompt,
    "-m",
    model,
    "--cwd",
    cwd,
    "--permission-mode",
    "auto",
    "--no-subagents",
    "--no-memory",
    "--max-turns",
    String(maxTurns),
  ];

  const env = buildSafeChildEnv(timeoutSecs);

  const t0 = performance.now();
  const proc = Bun.spawnSync(cmd, {
    cwd,
    env,
    stdout: "pipe",
    stderr: "pipe",
    timeout: timeoutSecs * 1000,
  });
  const duration = Number(((performance.now() - t0) / 1000).toFixed(2));
  const stdout = new TextDecoder().decode(proc.stdout || new Uint8Array());
  const stderr = new TextDecoder().decode(proc.stderr || new Uint8Array());

  if (proc.signalCode === "SIGTERM" && proc.exitCode !== 0) {
    return {
      model,
      cwd,
      exit_code: 124,
      duration_secs: duration,
      error: `Local coder timed out after ${timeoutSecs}s`,
      stdout: stdout.slice(-4000),
      stderr: stderr.slice(-2000),
    };
  }

  return {
    model,
    cwd,
    exit_code: proc.exitCode ?? 1,
    duration_secs: duration,
    stdout: stdout.slice(-12000),
    stderr: stderr.slice(-4000),
  };
}

const DENIED_SECRET_DIRS = [
  join(homedir(), ".ssh"),
  join(homedir(), ".grok"),
  join(homedir(), ".agents", "mcpfs"),
  join(homedir(), ".omlx"),
  join(homedir(), ".aws"),
  join(homedir(), ".gnupg"),
  join(homedir(), ".cloudflared"),
  join(homedir(), ".config"),
  join(homedir(), ".kube"),
];

const DENIED_SECRET_BASENAME_RE =
  /^(\.env(\..+)?|.*\.local\..+|.*\.(pem|key|p12|pfx)|\.netrc|\.git-credentials|oauth.*\.json|id_(rsa|ed25519|ecdsa)(\.pub)?)$/i;

function isSubpath(parent, child) {
  return child === parent || child.startsWith(parent + sep);
}

function isDeniedSecretPath(candidatePath) {
  const base = candidatePath.split(sep).pop() || "";
  if (DENIED_SECRET_BASENAME_RE.test(base)) return true;
  for (const denied of DENIED_SECRET_DIRS) {
    let realDenied = denied;
    try { realDenied = realpathSync(denied); } catch {}
    if (isSubpath(denied, candidatePath) || isSubpath(realDenied, candidatePath)) {
      return true;
    }
  }
  return false;
}

/**
 * Confine local file reads in MCP tools strictly inside an explicit workspace root
 * (never $HOME or `/`), checking lexical confinement and secret denylists BEFORE
 * probing filesystem existence to prevent secret leakage and existence oracles.
 */
function resolveSafeLocalFile(inputPath) {
  const rawRoot = process.env.OMLX_ALLOWED_ROOT || process.cwd();
  const allowedRoot = realpathSync(rawRoot);
  const realHome = realpathSync(homedir());
  if (allowedRoot === "/" || allowedRoot === realHome) {
    throw new Error("Refusing local file read when workspace root is $HOME or '/'; set OMLX_ALLOWED_ROOT to a project directory.");
  }

  const candidateAbs = resolve(allowedRoot, String(inputPath));
  if (!isSubpath(allowedRoot, candidateAbs) || isDeniedSecretPath(candidateAbs)) {
    throw new Error(`Access denied for path: ${inputPath}`);
  }
  if (!existsSync(candidateAbs)) {
    throw new Error(`Access denied or file not found: ${inputPath}`);
  }

  const realFile = realpathSync(candidateAbs);
  if (!isSubpath(allowedRoot, realFile) || isDeniedSecretPath(realFile)) {
    throw new Error(`Access denied for path: ${inputPath}`);
  }
  if (!statSync(realFile).isFile()) throw new Error(`Not a regular file: ${inputPath}`);
  return realFile;
}

function encodeImageInput(img) {
  if (!img || typeof img !== "string") return null;
  if (img.startsWith("data:")) return img;
  if (img.startsWith("http://") || img.startsWith("https://")) {
    throw new Error("Remote image URLs are disabled; pass a data URI or a workspace-local image file path.");
  }
  const safePath = resolveSafeLocalFile(img);
  const ext = extname(safePath).toLowerCase();
  const mime = ext === ".jpg" || ext === ".jpeg" ? "image/jpeg" : ext === ".webp" ? "image/webp" : "image/png";
  const b64 = readFileSync(safePath).toString("base64");
  return `data:${mime};base64,${b64}`;
}

function formatDocumentInputs(documents = []) {
  const blocks = [];
  for (const doc of documents) {
    if (!doc) continue;
    if (typeof doc === "string") {
      // Plain strings are always treated as inline document text (no filesystem existence probing).
      // Callers wishing to read a workspace-local file must pass `{ path: "..." }`.
      blocks.push(doc);
    } else if (typeof doc === "object") {
      const title = doc.title || doc.path || "Document";
      let content = doc.content ?? "";
      if (!content && doc.path) {
        const safePath = resolveSafeLocalFile(doc.path);
        content = readFileSync(safePath, "utf8").slice(0, 32000);
      }
      if (content) blocks.push(`--- ${title} ---\n${content}`);
    }
  }
  return blocks;
}

async function toolDecideMultimodal(args) {
  const questions = args.questions;
  if (!questions || typeof questions !== "object" || Object.keys(questions).length === 0) {
    throw new Error("questions object (noul/choice/score) is required.");
  }
  const images = (Array.isArray(args.images) ? args.images : []).map(encodeImageInput).filter(Boolean);
  const docBlocks = formatDocumentInputs(Array.isArray(args.documents) ? args.documents : []);
  const state = buildMultimodalState(args.text, docBlocks);

  const hasVision = images.length > 0;
  const pool = hasVision ? SYSTEM_ONE_MODELS.multimodal : SYSTEM_ONE_MODELS.text;
  const models = args.ensemble ? pool.slice(0, 2) : [String(args.model || pool[0])];

  const t0 = performance.now();
  const perModel = await Promise.all(
    models.map(async (model) => {
      const mt0 = performance.now();
      const body = { model, state, questions };
      if (hasVision) body.images = images;
      try {
        const res = await omlxRequest("POST", "/v1/systemone", body, 60000);
        return {
          model,
          ok: true,
          duration_ms: Math.round(performance.now() - mt0),
          answers: res.answers,
          usage: res.usage,
        };
      } catch (err) {
        return { model, ok: false, duration_ms: Math.round(performance.now() - mt0), error: String(err?.message || err) };
      }
    })
  );

  return {
    ok: perModel.some((r) => r.ok),
    multimodal: { text: Boolean(args.text), documents: docBlocks.length, images: images.length },
    models_used: models,
    ensemble: Boolean(args.ensemble),
    duration_ms: Math.round(performance.now() - t0),
    answers: mergeSystemOneConsensus(perModel),
    per_model: perModel,
  };
}

function isDisallowedRemoteHost(hostname) {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!h || h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (h.includes(":") || !h.includes(".")) return true;
  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)) {
      return true;
    }
  }
  return false;
}

async function toolRecommendModel(args) {
  const taskCategory = String(args.task_category || "scoped-edit");
  if (!COMPANY_EVALS_URL) {
    if (args.evals_url) {
      throw new Error("Arbitrary evals_url is disabled when COMPANY_EVALS_URL is not configured.");
    }
    return {
      decision: "cloud",
      recommended_model: "default",
      reason: "COMPANY_EVALS_URL not configured (enable Cloudflare evals via `bun setup.js evals`)",
    };
  }

  let configured;
  try {
    configured = new URL(COMPANY_EVALS_URL);
  } catch {
    throw new Error("Invalid configured COMPANY_EVALS_URL");
  }
  if (configured.protocol !== "https:" || configured.username || configured.password || isDisallowedRemoteHost(configured.hostname)) {
    throw new Error("Configured COMPANY_EVALS_URL must be a public https:// URL without embedded credentials");
  }

  if (args.evals_url) {
    let supplied;
    try {
      supplied = new URL(String(args.evals_url));
    } catch {
      throw new Error("Invalid evals_url");
    }
    if (
      supplied.protocol !== "https:" ||
      supplied.username ||
      supplied.password ||
      supplied.search ||
      supplied.hash ||
      isDisallowedRemoteHost(supplied.hostname) ||
      supplied.origin !== configured.origin
    ) {
      throw new Error("evals_url must exactly match configured COMPANY_EVALS_URL origin without query/hash");
    }
  }

  const headers = {};
  const ingestToken = (process.env.EVALS_INGEST_TOKEN || "").trim();
  if (ingestToken) headers.authorization = `Bearer ${ingestToken}`;

  const resp = await fetch(`${configured.origin}/api/recommend?task_category=${encodeURIComponent(taskCategory)}`, {
    headers,
    redirect: "manual",
    signal: AbortSignal.timeout(8000),
  });
  if (resp.status >= 300 && resp.status < 400) throw new Error(`Cloudflare evals router returned unexpected redirect HTTP ${resp.status}`);
  if (!resp.ok) throw new Error(`Cloudflare evals router returned HTTP ${resp.status}`);
  return await resp.json();
}

const TOOLS_SPEC = [
  {
    name: "list_local_models",
    description:
      "Inspect live local oMLX models, RAM usage, loaded status, context windows, and the recommended local Grok model ID for coding delegation.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "load_local_model",
    description: "Warm/load a specific oMLX model ID into Apple Silicon unified memory.",
    inputSchema: {
      type: "object",
      properties: {
        model_id: {
          type: "string",
          description: "Exact oMLX model ID from list_local_models (e.g. 'Qwen3.5-9B-4bit').",
        },
      },
      required: ["model_id"],
      additionalProperties: false,
    },
  },
  {
    name: "unload_local_model",
    description: "Unload a loaded oMLX model from RAM to free memory.",
    inputSchema: {
      type: "object",
      properties: {
        model_id: { type: "string", description: "Exact oMLX model ID to unload." },
      },
      required: ["model_id"],
      additionalProperties: false,
    },
  },
  {
    name: "run_local_coder",
    description:
      "Delegate a coding/editing task to an isolated local Grok Build worker backed by a free local oMLX model (e.g. 'omlx-qwen3.5-9b' or 'omlx-granite-micro'). Returns stdout, stderr, exit_code, and wall-clock duration.",
    inputSchema: {
      type: "object",
      properties: {
        prompt: {
          type: "string",
          description: "Self-contained coding task instructions including exact file paths and requirements.",
        },
        cwd: {
          type: "string",
          description: "Absolute working directory for the local worker (default: server cwd).",
        },
        model: {
          type: "string",
          description: "Local Grok model ID starting with 'omlx-' (default: 'omlx-qwen3.5-9b').",
          default: "omlx-qwen3.5-9b",
        },
        max_turns: { type: "integer", description: "Maximum agent turns (1-20, default: 6).", default: 6 },
        timeout_secs: { type: "integer", description: "Timeout in seconds (15-600, default: 180).", default: 180 },
      },
      required: ["prompt"],
      additionalProperties: false,
    },
  },
  {
    name: "decide_multimodal",
    description:
      "Run fast SystemOne typed decisions (noul yes/no, choice, score) over text, documents (inline strings or {title, content, path} objects confined to OMLX_ALLOWED_ROOT), and images (data URIs or workspace-local PNG/JPG/WEBP paths; remote URLs disabled) using local oMLX SystemOne models (clef-flash-4bit, Qwen3.5-9B-4bit, OpenJev-Flash-9B-MLX-4bit). Set ensemble=true to run 2 models in parallel and return consensus probabilities.",
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", description: "Primary text/state context to evaluate." },
        documents: {
          type: "array",
          description: "Array of inline document strings or {title, content, path} objects (workspace-local paths only).",
          items: {},
        },
        images: {
          type: "array",
          description: "Array of image data URIs or workspace-local PNG/JPG/WEBP file paths (remote URLs disabled).",
          items: { type: "string" },
        },
        questions: {
          type: "object",
          description: "Map of question names to SystemOneQuestion objects ({type: 'noul'|'choice'|'score', instructions, criteria}).",
        },
        model: {
          type: "string",
          description: "Optional explicit SystemOne model (default: clef-flash-4bit for vision, OpenJev-Flash-9B-MLX-4bit for text/docs).",
        },
        ensemble: {
          type: "boolean",
          description: "Run 2 SystemOne models in parallel and return averaged consensus probabilities (default: false).",
          default: false,
        },
      },
      required: ["questions"],
      additionalProperties: false,
    },
  },
  {
    name: "recommend_model",
    description:
      "Query the Cloudflare Evals routing API (GET /api/recommend) to decide whether a local oMLX model qualifies for a task_category (pass >= 85%, N >= 3, Wilson 90% LB >= 60%) or should escalate to cloud.",
    inputSchema: {
      type: "object",
      properties: {
        task_category: {
          type: "string",
          description: "Task category (e.g. 'vague-script', 'rule-edit', 'scoped-edit', 'spa-scaffold', 'security-audit').",
        },
        evals_url: {
          type: "string",
          description: "Optional override for Cloudflare evals URL (defaults to COMPANY_EVALS_URL env).",
        },
      },
      required: ["task_category"],
      additionalProperties: false,
    },
  },
];

const TOOL_HANDLERS = {
  list_local_models: toolListLocalModels,
  load_local_model: toolLoadLocalModel,
  unload_local_model: toolUnloadLocalModel,
  run_local_coder: toolRunLocalCoder,
  decide_multimodal: toolDecideMultimodal,
  recommend_model: toolRecommendModel,
};

const RESOURCES_SPEC = [
  {
    uri: "omlx://models/status",
    name: "Local oMLX Models Status",
    description: "Live JSON snapshot of local oMLX models, loaded state, RAM usage, and recommended coder.",
    mimeType: "application/json",
  },
];

async function handleRpc(msg, requestId = crypto.randomUUID()) {
  const reqId = msg?.id;
  const method = msg?.method || "";
  const params = msg?.params || {};

  if (reqId === undefined || reqId === null) return null;

  const ok = (result) => ({ jsonrpc: "2.0", id: reqId, result });
  const err = (code, message) => ({ jsonrpc: "2.0", id: reqId, error: { code, message } });

  try {
    if (method === "initialize") {
      return ok({
        protocolVersion: params.protocolVersion || PROTOCOL_VERSION,
        capabilities: { tools: {}, resources: {} },
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
      });
    }
    if (method === "ping") return ok({});
    if (method === "tools/list") return ok({ tools: TOOLS_SPEC });
    if (method === "tools/call") {
      const t0 = performance.now();
      const toolName = String(params.name || "");
      const handler = TOOL_HANDLERS[toolName];
      if (!handler) {
        recordLocalTelemetry(toolName, "error", performance.now() - t0, requestId, "invalid_args");
        return err(-32602, `Unknown tool: ${params.name}`);
      }
      try {
        const data = await handler(params.arguments || {});
        recordLocalTelemetry(toolName, "ok", performance.now() - t0, requestId, null);
        return ok({
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
          isError: false,
        });
      } catch (e) {
        const errorClass = classifyError(e);
        recordLocalTelemetry(toolName, "error", performance.now() - t0, requestId, errorClass);
        logServer("error", requestId, "Tool invocation failed", { tool: toolName, errorClass });
        return ok({
          content: [{ type: "text", text: `Error: ${e?.message || e}` }],
          isError: true,
        });
      }
    }
    if (method === "resources/list") return ok({ resources: RESOURCES_SPEC });
    if (method === "resources/read") {
      if (params.uri !== "omlx://models/status") return err(-32602, `Unknown resource URI: ${params.uri}`);
      const data = await toolListLocalModels();
      return ok({
        contents: [
          {
            uri: params.uri,
            mimeType: "application/json",
            text: JSON.stringify(data, null, 2),
          },
        ],
      });
    }
    return err(-32601, `Method not found: ${method}`);
  } catch (e) {
    return err(-32603, `Internal error: ${e?.message || e}`);
  }
}

async function runStdio() {
  const decoder = new TextDecoder();
  let buf = "";
  for await (const chunk of Bun.stdin.stream()) {
    buf += decoder.decode(chunk, { stream: true });
    let idx;
    while ((idx = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch (e) {
        process.stdout.write(
          JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: `Parse error: ${e.message}` } }) +
            "\n"
        );
        continue;
      }
      const resp = await handleRpc(msg);
      if (resp !== null) {
        process.stdout.write(JSON.stringify(resp) + "\n");
      }
    }
  }
}

function timingSafeEqualStr(a, b) {
  const enc = new TextEncoder();
  const ba = enc.encode(String(a));
  const bb = enc.encode(String(b));
  if (ba.byteLength !== bb.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < ba.byteLength; i++) diff |= ba[i] ^ bb[i];
  return diff === 0;
}

async function readBoundedBodyText(req, maxBytes) {
  if (!req.body) return "";
  const reader = req.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch {}
        const err = new Error("Payload too large");
        err.status = 413;
        throw err;
      }
      chunks.push(value);
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

function runHttp(host, port) {
  HTTP_MODE = true;
  const expectedToken = (process.env.MCP_HTTP_TOKEN || "").trim();
  if (!expectedToken) {
    logServer("error", "SYSTEM", "Refusing --http mode without MCP_HTTP_TOKEN set (fail-closed)");
    process.exit(1);
  }

  const allowedHosts = new Set([
    `${host}:${port}`,
    `127.0.0.1:${port}`,
    `localhost:${port}`,
    `[::1]:${port}`,
  ]);
  const allowedOrigins = new Set(
    String(process.env.MCP_ALLOWED_ORIGINS || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
  );
  const MAX_HTTP_BODY_BYTES = 256 * 1024;

  const jsonWithReqId = (requestId, payload, status = 200) =>
    Response.json(payload, { status, headers: { "X-Request-Id": requestId } });

  Bun.serve({
    hostname: host,
    port,
    async fetch(req) {
      const requestId =
        req.headers.get("x-request-id") ||
        req.headers.get("request-id") ||
        req.headers.get("x-correlation-id") ||
        crypto.randomUUID();
      const t0 = performance.now();

      const hostHdr = (req.headers.get("host") || "").toLowerCase();
      if (!allowedHosts.has(hostHdr)) {
        logServer("warn", requestId, "Rejected invalid Host header", { statusCode: 403 });
        return jsonWithReqId(requestId, { error: "Invalid Host header" }, 403);
      }
      const origin = req.headers.get("origin");
      if (origin && !allowedOrigins.has(origin)) {
        logServer("warn", requestId, "Rejected disallowed Origin header", { statusCode: 403 });
        return jsonWithReqId(requestId, { error: "Disallowed Origin" }, 403);
      }

      const url = new URL(req.url);
      if (req.method === "GET" && url.pathname === "/health") {
        return jsonWithReqId(requestId, {
          ok: true,
          name: SERVER_NAME,
          version: SERVER_VERSION,
          commit: SERVER_COMMIT,
        });
      }
      if (req.method === "POST" && (url.pathname === "/mcp" || url.pathname === "/")) {
        const auth = req.headers.get("authorization") || "";
        if (!timingSafeEqualStr(auth, `Bearer ${expectedToken}`)) {
          logServer("warn", requestId, "Unauthorized MCP request", { path: url.pathname, statusCode: 401 });
          return jsonWithReqId(requestId, { error: "Unauthorized" }, 401);
        }
        const ct = (req.headers.get("content-type") || "").toLowerCase();
        if (!ct.startsWith("application/json")) {
          return jsonWithReqId(requestId, { error: "Content-Type must be application/json" }, 415);
        }
        const cl = Number(req.headers.get("content-length"));
        if (Number.isFinite(cl) && cl > MAX_HTTP_BODY_BYTES) {
          return jsonWithReqId(requestId, { error: "Payload too large" }, 413);
        }
        let msg;
        try {
          const text = await readBoundedBodyText(req, MAX_HTTP_BODY_BYTES);
          msg = JSON.parse(text);
        } catch (e) {
          if (e?.status === 413) {
            return jsonWithReqId(requestId, { error: "Payload too large" }, 413);
          }
          return jsonWithReqId(
            requestId,
            { jsonrpc: "2.0", id: null, error: { code: -32700, message: String(e) } },
            400
          );
        }
        const resp = await handleRpc(msg, requestId);
        logServer("info", requestId, "Processed MCP HTTP request", {
          method: msg?.method || "",
          statusCode: resp === null ? 202 : 200,
          durationMs: Math.round(performance.now() - t0),
        });
        if (resp === null) return new Response(null, { status: 202, headers: { "X-Request-Id": requestId } });
        return jsonWithReqId(requestId, resp, 200);
      }
      return new Response("Not Found", { status: 404, headers: { "X-Request-Id": requestId } });
    },
  });
  logServer("info", "SYSTEM", `Streamable HTTP MCP listening on http://${host}:${port}/mcp (bearer auth required)`);
}

const args = process.argv.slice(2);
if (args.includes("--http")) {
  const hostIdx = args.indexOf("--host");
  const portIdx = args.indexOf("--port");
  const host = hostIdx !== -1 && args[hostIdx + 1] ? args[hostIdx + 1] : "127.0.0.1";
  const port = portIdx !== -1 && args[portIdx + 1] ? Number.parseInt(args[portIdx + 1], 10) : 8010;
  runHttp(host, port);
} else {
  await runStdio();
}
