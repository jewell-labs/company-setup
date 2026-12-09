#!/usr/bin/env bun
/**
 * Zero-dependency Bun JS MCP server for local oMLX model discovery and delegation.
 *
 * Supports:
 *   - stdio transport (default): Grok Build `[mcp_servers.omlx-local]` and
 *     local `openai/mcpfs` mounts
 *   - Streamable HTTP transport (`--http --host 127.0.0.1 --port 8010`):
 *     `POST /mcp` JSON-RPC 2.0 endpoint for remote `openai/mcpfs` & Cloudflare Access
 *
 * Environment variables:
 *   OMLX_BASE_URL   Base URL of oMLX server (default: http://127.0.0.1:8000)
 *   OMLX_API_KEY    Optional bearer token (default: cf-access)
 *   GROK_BIN        Path to grok CLI binary (default: auto-detected)
 */

import { existsSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const SERVER_NAME = "omlx-local";
const SERVER_VERSION = "0.2.0";
const PROTOCOL_VERSION = "2024-11-05";

const OMLX_BASE_URL = (process.env.OMLX_BASE_URL || "http://127.0.0.1:8000").replace(/\/+$/, "");
const OMLX_API_KEY = process.env.OMLX_API_KEY || "cf-access";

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

async function toolRunLocalCoder(args) {
  const prompt = String(args?.prompt || "").trim();
  if (!prompt) throw new Error("prompt is required");

  const model = String(args?.model || "omlx-qwen3.5-9b").trim();
  if (!model.startsWith("omlx-")) {
    throw new Error(
      `Refusing non-local model '${model}'. run_local_coder only accepts local oMLX model IDs starting with 'omlx-'.`
    );
  }

  const cwd = String(args?.cwd || process.cwd()).trim() || process.cwd();
  if (!existsSync(cwd) || !statSync(cwd).isDirectory()) {
    throw new Error(`cwd does not exist or is not a directory: ${cwd}`);
  }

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
    "--always-approve",
    "--no-subagents",
    "--no-memory",
    "--max-turns",
    String(maxTurns),
  ];

  const env = {
    ...process.env,
    GROK_CONFIG: JSON.stringify({ models: { inference_idle_timeout_secs: Math.max(120, timeoutSecs) } }),
  };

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
];

const TOOL_HANDLERS = {
  list_local_models: toolListLocalModels,
  load_local_model: toolLoadLocalModel,
  unload_local_model: toolUnloadLocalModel,
  run_local_coder: toolRunLocalCoder,
};

const RESOURCES_SPEC = [
  {
    uri: "omlx://models/status",
    name: "Local oMLX Models Status",
    description: "Live JSON snapshot of local oMLX models, loaded state, RAM usage, and recommended coder.",
    mimeType: "application/json",
  },
];

async function handleRpc(msg) {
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
      const handler = TOOL_HANDLERS[params.name];
      if (!handler) return err(-32602, `Unknown tool: ${params.name}`);
      try {
        const data = await handler(params.arguments || {});
        return ok({
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
          isError: false,
        });
      } catch (e) {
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
  Bun.serve({
    hostname: host,
    port,
    async fetch(req) {
      const url = new URL(req.url);
      if (req.method === "GET" && url.pathname === "/health") {
        return Response.json({ status: "ok", server: SERVER_NAME, version: SERVER_VERSION });
      }
      if (req.method === "POST" && (url.pathname === "/mcp" || url.pathname === "/")) {
        let msg;
        try {
          msg = await req.json();
        } catch (e) {
          return Response.json(
            { jsonrpc: "2.0", id: null, error: { code: -32700, message: String(e) } },
            { status: 400 }
          );
        }
        const resp = await handleRpc(msg);
        if (resp === null) return new Response(null, { status: 202 });
        return Response.json(resp);
      }
      return new Response("Not Found", { status: 404 });
    },
  });
  console.error(`[${SERVER_NAME}] Streamable HTTP MCP listening on http://${host}:${port}/mcp`);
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
