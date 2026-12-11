/**
 * Zero-egress Dynamic Workers execution for:
 *   1. Agent Cloud Code Mode (`run_code` on `POST /mcp`)
 *   2. Child-app `bundled-ts` macro/helper tools (`<repo>/.agents/tools/*.ts`)
 *
 * Always invoked from the stateless Worker entrypoint (`fetch()`), NEVER inside
 * the Durable Object, so isolates do not share the DO's 10-concurrent-isolate ceiling.
 */

import { RpcTarget } from "cloudflare:workers";
import { classifyError, redactText, redactValue } from "./security.js";

export const CODEMODE_LIMITS = {
  MAX_SCRIPT_BYTES: 64 * 1024,
  MAX_OUTPUT_BYTES: 256 * 1024,
  DEFAULT_TIMEOUT_MS: 30_000,
  MAX_TIMEOUT_MS: 60_000,
  DEFAULT_MAX_CALLS: 32,
  MAX_CALLS_CEILING: 100,
  MAX_CONCURRENT_CALLS: 4,
  MAX_LOG_LINES: 100,
  MAX_RECURSION_DEPTH: 3,
};

const TEXT_ENC = new TextEncoder();

export class McpfsToolBridge extends RpcTarget {
  #invokeToolFn;
  #maxCalls;
  #maxConcurrent;
  #depth;
  #callCount = 0;
  #inFlight = 0;
  #logs = [];
  #redactionPatterns;

  constructor({ invokeToolFn, maxCalls = CODEMODE_LIMITS.DEFAULT_MAX_CALLS, depth = 0, redactionPatterns = [] }) {
    super();
    this.#invokeToolFn = invokeToolFn;
    this.#maxCalls = Math.max(1, Math.min(CODEMODE_LIMITS.MAX_CALLS_CEILING, Number(maxCalls) || CODEMODE_LIMITS.DEFAULT_MAX_CALLS));
    this.#maxConcurrent = CODEMODE_LIMITS.MAX_CONCURRENT_CALLS;
    this.#depth = depth;
    this.#redactionPatterns = redactionPatterns;
  }

  getLogs() {
    return this.#logs;
  }

  getCallCount() {
    return this.#callCount;
  }

  log(level, line) {
    if (this.#logs.length >= CODEMODE_LIMITS.MAX_LOG_LINES) return;
    const safeLine = redactText(String(line ?? "").slice(0, 1024), this.#redactionPatterns);
    this.#logs.push({ level: String(level || "log").slice(0, 16), message: safeLine });
  }

  async callTool(fullName, args = {}) {
    if (this.#depth >= CODEMODE_LIMITS.MAX_RECURSION_DEPTH) {
      const err = new Error("Maximum bundled tool recursion depth exceeded");
      err.errorClass = "policy_denied";
      throw err;
    }
    if (this.#callCount >= this.#maxCalls) {
      const err = new Error(`Code Mode tool call budget exceeded (max ${this.#maxCalls})`);
      err.errorClass = "rate_limited";
      throw err;
    }
    if (this.#inFlight >= this.#maxConcurrent) {
      const err = new Error(`Code Mode concurrency limit exceeded (max ${this.#maxConcurrent})`);
      err.errorClass = "rate_limited";
      throw err;
    }
    this.#callCount += 1;
    this.#inFlight += 1;
    try {
      const res = await this.#invokeToolFn(String(fullName || ""), args ?? {}, this.#depth + 1);
      return redactValue(res, this.#redactionPatterns);
    } finally {
      this.#inFlight -= 1;
    }
  }
}

function buildMcpfsProxySource(toolCatalog) {
  const byApp = {};
  for (const t of toolCatalog) {
    const app = String(t.app || "");
    const name = String(t.tool_name || "");
    if (!app || !name) continue;
    if (!byApp[app]) byApp[app] = [];
    byApp[app].push(name);
  }
  const mapJson = JSON.stringify(byApp);
  return `
const TOOL_MAP = ${mapJson};
function createMcpfsProxy(bridge) {
  const root = {};
  for (const [app, tools] of Object.entries(TOOL_MAP)) {
    const ns = {};
    for (const tool of tools) {
      const fullName = app + "." + tool;
      ns[tool] = (args = {}) => bridge.callTool(fullName, args);
    }
    root[app] = Object.freeze(ns);
  }
  root.$call = (fullName, args = {}) => bridge.callTool(fullName, args);
  return Object.freeze(root);
}
`;
}

function boundJsonOutput(value, redactionPatterns) {
  const safeVal = redactValue(value, redactionPatterns);
  const serialized = JSON.stringify(safeVal);
  if (serialized && TEXT_ENC.encode(serialized).byteLength > CODEMODE_LIMITS.MAX_OUTPUT_BYTES) {
    const err = new Error(`Code Mode output exceeded ${CODEMODE_LIMITS.MAX_OUTPUT_BYTES} bytes`);
    err.errorClass = "rate_limited";
    throw err;
  }
  return safeVal;
}

async function runWithTimeout(promise, timeoutMs) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          const err = new Error(`Dynamic Worker execution timed out after ${timeoutMs}ms`);
          err.errorClass = "timeout";
          reject(err);
        }, timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Execute agent-provided JavaScript inside an ephemeral zero-egress Dynamic Worker.
 */
export async function executeCodeMode({
  loader,
  code,
  toolCatalog,
  invokeToolFn,
  timeoutMs = CODEMODE_LIMITS.DEFAULT_TIMEOUT_MS,
  maxCalls = CODEMODE_LIMITS.DEFAULT_MAX_CALLS,
  redactionPatterns = [],
}) {
  const src = String(code || "");
  if (!src.trim()) {
    const err = new Error("code is required");
    err.errorClass = "invalid_args";
    throw err;
  }
  if (TEXT_ENC.encode(src).byteLength > CODEMODE_LIMITS.MAX_SCRIPT_BYTES) {
    const err = new Error(`Script exceeds ${CODEMODE_LIMITS.MAX_SCRIPT_BYTES} byte ceiling`);
    err.errorClass = "invalid_args";
    throw err;
  }
  if (!loader || typeof loader.load !== "function") {
    const err = new Error("Dynamic Workers binding (env.LOADER) is unavailable");
    err.errorClass = "internal";
    throw err;
  }

  const boundedTimeout = Math.max(1000, Math.min(CODEMODE_LIMITS.MAX_TIMEOUT_MS, Number(timeoutMs) || CODEMODE_LIMITS.DEFAULT_TIMEOUT_MS));
  const proxySrc = buildMcpfsProxySource(toolCatalog);

  const runnerModule = `
import { WorkerEntrypoint } from "cloudflare:workers";
import userFn from "./user.js";
${proxySrc}
export default class CodeModeRunner extends WorkerEntrypoint {
  async evaluate(bridge) {
    const mcpfs = createMcpfsProxy(bridge);
    const safeConsole = {
      log: (...a) => bridge.log("log", a.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(" ")),
      warn: (...a) => bridge.log("warn", a.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(" ")),
      error: (...a) => bridge.log("error", a.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(" ")),
    };
    return await userFn(mcpfs, safeConsole);
  }
}
`;
  const userModule = `export default async function(mcpfs, console) {\n${src}\n}\n`;

  const bridge = new McpfsToolBridge({ invokeToolFn, maxCalls, depth: 0, redactionPatterns });
  const t0 = performance.now();

  const worker = loader.load({
    compatibilityDate: "2026-12-08",
    mainModule: "runner.js",
    modules: { "runner.js": runnerModule, "user.js": userModule },
    globalOutbound: null,
  });

  try {
    const entrypoint = worker.getEntrypoint();
    const rawResult = await runWithTimeout(entrypoint.evaluate(bridge), boundedTimeout);
    const result = boundJsonOutput(rawResult === undefined ? null : rawResult, redactionPatterns);
    return {
      ok: true,
      result,
      logs: bridge.getLogs(),
      tool_calls: bridge.getCallCount(),
      duration_ms: Math.round(performance.now() - t0),
    };
  } catch (err) {
    return {
      ok: false,
      error_class: classifyError(err),
      error: redactText(err?.message || String(err), redactionPatterns),
      logs: bridge.getLogs(),
      tool_calls: bridge.getCallCount(),
      duration_ms: Math.round(performance.now() - t0),
    };
  }
}

/**
 * Execute a registered child-app `bundled-ts` tool inside an ephemeral zero-egress Dynamic Worker.
 * Bundled tools export `export default async function(args, { mcpfs, console }) { ... }` (JS/ES module).
 */
export async function executeBundledTool({
  loader,
  moduleSource,
  args = {},
  toolCatalog,
  invokeToolFn,
  depth = 0,
  timeoutMs = CODEMODE_LIMITS.DEFAULT_TIMEOUT_MS,
  redactionPatterns = [],
}) {
  const src = String(moduleSource || "");
  if (!src.trim() || TEXT_ENC.encode(src).byteLength > CODEMODE_LIMITS.MAX_SCRIPT_BYTES) {
    const err = new Error("Invalid or oversized bundled tool source");
    err.errorClass = "invalid_args";
    throw err;
  }
  if (!loader || typeof loader.load !== "function") {
    const err = new Error("Dynamic Workers binding (env.LOADER) is unavailable");
    err.errorClass = "internal";
    throw err;
  }

  const proxySrc = buildMcpfsProxySource(toolCatalog);
  const runnerModule = `
import { WorkerEntrypoint } from "cloudflare:workers";
import toolFn from "./tool.js";
${proxySrc}
export default class BundledToolRunner extends WorkerEntrypoint {
  async run(bridge, args) {
    const mcpfs = createMcpfsProxy(bridge);
    const console = {
      log: (...a) => bridge.log("log", a.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(" ")),
      warn: (...a) => bridge.log("warn", a.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(" ")),
      error: (...a) => bridge.log("error", a.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(" ")),
    };
    if (typeof toolFn !== "function") {
      throw new Error("Bundled tool must default-export an async function(args, ctx)");
    }
    return await toolFn(args ?? {}, { mcpfs, console });
  }
}
`;

  const bridge = new McpfsToolBridge({ invokeToolFn, maxCalls: 16, depth, redactionPatterns });
  const worker = loader.load({
    compatibilityDate: "2026-12-08",
    mainModule: "runner.js",
    modules: {
      "runner.js": runnerModule,
      "tool.js": src,
    },
    globalOutbound: null,
  });

  const entrypoint = worker.getEntrypoint();
  const rawResult = await runWithTimeout(entrypoint.run(bridge, args), Math.min(timeoutMs, CODEMODE_LIMITS.MAX_TIMEOUT_MS));
  return boundJsonOutput(rawResult === undefined ? null : rawResult, redactionPatterns);
}
