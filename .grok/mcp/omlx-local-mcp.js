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

import { startHttpTransport } from "./http-transport.js";
import { toolRunLocalCoder } from "./local-coder.js";
import { toolDecideMultimodal } from "./multimodal.js";
import { classifyError, isDisallowedRemoteHost } from "./workspace-guard.js";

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
  run_local_coder: (args) => toolRunLocalCoder(args, { httpMode: HTTP_MODE }),
  decide_multimodal: (args) => toolDecideMultimodal(args, omlxRequest),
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
      const toolName = String(params.name || "");
      const handler = TOOL_HANDLERS[toolName];
      if (!handler) {
        return err(-32602, `Unknown tool: ${params.name}`);
      }
      try {
        const data = await handler(params.arguments || {});
        return ok({
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
          isError: false,
        });
      } catch (e) {
        const errorClass = classifyError(e);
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

function runHttp(host, port) {
  HTTP_MODE = true;
  startHttpTransport({
    host,
    port,
    serverName: SERVER_NAME,
    serverVersion: SERVER_VERSION,
    serverCommit: SERVER_COMMIT,
    handleRpc,
    logServer,
  });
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
