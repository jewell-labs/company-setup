/**
 * Zero-egress Dynamic Workers execution for:
 *   1. Agent Cloud Code Mode (`run_code` on `POST /mcp`)
 *   2. Child-app `bundled-ts` macro/helper tools (`<repo>/.agents/tools/*.ts`)
 *
 * Always invoked from the stateless Worker entrypoint (`fetch()`), NEVER inside
 * the Durable Object, so isolates do not share the DO's 10-concurrent-isolate ceiling.
 */

import { RpcTarget } from "cloudflare:workers";
import { MAX_BUNDLED_TOOL_BYTES, classifyError, redactText, redactValue } from "./security.js";

export const CODEMODE_LIMITS = {
  MAX_SCRIPT_BYTES: MAX_BUNDLED_TOOL_BYTES,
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
  #depth;
  #callCount = 0;
  #inFlight = 0;
  #logs = [];
  #redactionPatterns;

  constructor({ invokeToolFn, maxCalls = CODEMODE_LIMITS.DEFAULT_MAX_CALLS, depth = 0, redactionPatterns = [] }) {
    super();
    this.#invokeToolFn = invokeToolFn;
    this.#maxCalls = Math.max(1, Math.min(CODEMODE_LIMITS.MAX_CALLS_CEILING, Number(maxCalls) || CODEMODE_LIMITS.DEFAULT_MAX_CALLS));
    this.#depth = depth;
    this.#redactionPatterns = redactionPatterns;
  }

  getLogs() { return this.#logs; }
  getCallCount() { return this.#callCount; }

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
    if (this.#inFlight >= CODEMODE_LIMITS.MAX_CONCURRENT_CALLS) {
      const err = new Error(`Code Mode concurrency limit exceeded (max ${CODEMODE_LIMITS.MAX_CONCURRENT_CALLS})`);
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

function buildRunnerModule(toolCatalog, invokeExpr) {
  const byApp = {};
  for (const t of toolCatalog) {
    const app = String(t.app || "");
    const name = String(t.tool_name || "");
    if (!app || !name) continue;
    (byApp[app] ??= []).push(name);
  }
  return `
import { WorkerEntrypoint } from "cloudflare:workers";
import targetFn from "./target.js";
const TOOL_MAP = ${JSON.stringify(byApp)};
function createMcpfsProxy(bridge) {
  const root = {};
  for (const [app, tools] of Object.entries(TOOL_MAP)) {
    const ns = {};
    for (const tool of tools) ns[tool] = (args = {}) => bridge.callTool(app + "." + tool, args);
    root[app] = Object.freeze(ns);
  }
  root.$call = (fullName, args = {}) => bridge.callTool(fullName, args);
  return Object.freeze(root);
}
function createSafeConsole(bridge) {
  const fmt = (a) => a.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(" ");
  return { log: (...a) => bridge.log("log", fmt(a)), warn: (...a) => bridge.log("warn", fmt(a)), error: (...a) => bridge.log("error", fmt(a)) };
}
export default class IsolateRunner extends WorkerEntrypoint {
  async run(bridge, args) {
    const mcpfs = createMcpfsProxy(bridge);
    const console = createSafeConsole(bridge);
    ${invokeExpr}
  }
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

function assertIsolateInputs(loader, src, label) {
  if (!src.trim() || TEXT_ENC.encode(src).byteLength > CODEMODE_LIMITS.MAX_SCRIPT_BYTES) {
    const err = new Error(`${label} is missing or exceeds ${CODEMODE_LIMITS.MAX_SCRIPT_BYTES} byte ceiling`);
    err.errorClass = "invalid_args";
    throw err;
  }
  if (!loader || typeof loader.load !== "function") {
    const err = new Error("Dynamic Workers binding (env.LOADER) is unavailable");
    err.errorClass = "internal";
    throw err;
  }
}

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
  assertIsolateInputs(loader, src, "code");

  const boundedTimeout = Math.max(1000, Math.min(CODEMODE_LIMITS.MAX_TIMEOUT_MS, Number(timeoutMs) || CODEMODE_LIMITS.DEFAULT_TIMEOUT_MS));
  const bridge = new McpfsToolBridge({ invokeToolFn, maxCalls, depth: 0, redactionPatterns });
  const t0 = performance.now();

  const worker = loader.load({
    compatibilityDate: "2026-12-04",
    mainModule: "runner.js",
    modules: {
      "runner.js": buildRunnerModule(toolCatalog, "return await targetFn(mcpfs, console);"),
      "target.js": `export default async function(mcpfs, console) {\n${src}\n}\n`,
    },
    globalOutbound: null,
  });

  try {
    const rawResult = await runWithTimeout(worker.getEntrypoint().run(bridge, null), boundedTimeout);
    return {
      ok: true,
      result: boundJsonOutput(rawResult === undefined ? null : rawResult, redactionPatterns),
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
  assertIsolateInputs(loader, src, "bundled tool source");

  const bridge = new McpfsToolBridge({ invokeToolFn, maxCalls: 16, depth, redactionPatterns });
  const worker = loader.load({
    compatibilityDate: "2026-12-04",
    mainModule: "runner.js",
    modules: {
      "runner.js": buildRunnerModule(
        toolCatalog,
        `if (typeof targetFn !== "function") throw new Error("Bundled tool must default-export an async function(args, ctx)");
         return await targetFn(args ?? {}, { mcpfs, console });`
      ),
      "target.js": src,
    },
    globalOutbound: null,
  });

  const rawResult = await runWithTimeout(
    worker.getEntrypoint().run(bridge, args),
    Math.min(timeoutMs, CODEMODE_LIMITS.MAX_TIMEOUT_MS)
  );
  return boundJsonOutput(rawResult === undefined ? null : rawResult, redactionPatterns);
}
