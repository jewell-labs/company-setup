/**
 * Strict 4-tool Code Mode MCP JSON-RPC 2.0 handler & registered tool dispatcher.
 */

import { executeBundledTool, executeCodeMode } from "./codemode.js";
import {
  classifyError,
  readBoundedBodyText,
  readJsonBody,
  redactText,
  redactValue,
  resolveSafeEndpoint,
  sanitizeUntrustedText,
} from "./security.js";

const MCP_PROTOCOL_VERSION = "2024-11-05";
const MAX_MCP_BODY_BYTES = 256 * 1024;
const UPSTREAM_TIMEOUT_MS = 30_000;

export const CODE_MODE_TOOLS = [
  {
    name: "search_tools",
    description: "Search all live registered company and child-app MCP tools by keyword or app slug (linear-time, zero-bloat discovery).",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Space-separated search terms (optional)." },
        app: { type: "string", description: "Optional child app slug filter." },
        limit: { type: "integer", description: "Maximum tools to return (1-100, default 25)." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "describe_tool",
    description: "Return exact JSON input schema and mode for a registered tool (<app>.<tool>).",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", description: "Full namespaced tool name (<app>.<tool>)." },
      },
      required: ["name"],
      additionalProperties: false,
    },
  },
  {
    name: "call_tool",
    description: "Invoke a single registered tool (<app>.<tool>) with structured arguments and automatic secret redaction.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", description: "Full namespaced tool name (<app>.<tool>)." },
        arguments: { type: "object", description: "Tool arguments matching describe_tool schema." },
      },
      required: ["name"],
      additionalProperties: false,
    },
  },
  {
    name: "run_code",
    description:
      "Execute async JavaScript inside an ephemeral zero-egress Cloudflare Dynamic Worker (globalOutbound: null) with typed `mcpfs.<app>.<tool>(args)` RPC access to compose multi-tool workflows without prompt bloat.",
    inputSchema: {
      type: "object",
      properties: {
        code: { type: "string", description: "Async JS function body; use `await mcpfs.<app>.<tool>(args)` and `return` a JSON-serializable result." },
        timeout_ms: { type: "integer", description: "Optional execution timeout (1000-60000ms, default 30000)." },
        max_calls: { type: "integer", description: "Optional tool call budget (1-100, default 32)." },
      },
      required: ["code"],
      additionalProperties: false,
    },
  },
];

function extractCallerMeta(request, principal, requestId) {
  return {
    request_id: requestId,
    machine_id: principal.machine_id,
    worker_id: sanitizeUntrustedText(request.headers.get("x-mcpfs-worker") || "main", 64),
    repo: sanitizeUntrustedText(request.headers.get("x-mcpfs-repo") || "unknown", 128),
  };
}

async function invokeRemoteHttpTool({ stub, toolDef, args, caller, redactionPatterns }) {
  const cred = await stub.getAppCredential(toolDef.app);
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json",
    "X-Request-Id": caller.request_id,
    "X-MCPFS-Machine": caller.machine_id,
    "X-MCPFS-Worker": caller.worker_id,
  };

  let safeUrl;
  if (cred?.token) {
    if (!Array.isArray(cred.allowedHosts) || cred.allowedHosts.length === 0) {
      const err = new Error(`Vault credential for app '${toolDef.app}' lacks explicit allowedHosts (fail-closed)`);
      err.errorClass = "policy_denied";
      throw err;
    }
    safeUrl = resolveSafeEndpoint(toolDef.endpoint_url, cred.allowedHosts);
    headers.Authorization = `Bearer ${cred.token}`;
  } else {
    safeUrl = resolveSafeEndpoint(toolDef.endpoint_url, null);
  }

  const resp = await fetch(safeUrl.href, {
    method: "POST",
    headers,
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: caller.request_id,
      method: "tools/call",
      params: { name: toolDef.tool_name, arguments: args ?? {} },
    }),
    redirect: "manual",
    signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
  });

  if (resp.status >= 300 && resp.status < 400) {
    const err = new Error(`Upstream tool server returned disallowed redirect HTTP ${resp.status}`);
    err.errorClass = "policy_denied";
    throw err;
  }
  if (!resp.ok) {
    const err = new Error(`Upstream tool server returned HTTP ${resp.status}`);
    err.errorClass =
      resp.status >= 500
        ? "upstream_5xx"
        : resp.status === 429
          ? "rate_limited"
          : resp.status === 401 || resp.status === 403
            ? "auth_failed"
            : "upstream_4xx";
    throw err;
  }
  const parsed = JSON.parse(await readBoundedBodyText(resp, 512 * 1024));
  if (parsed?.error) {
    const err = new Error(redactText(parsed.error.message || "Upstream tool error", redactionPatterns));
    err.errorClass = "upstream_4xx";
    throw err;
  }
  return redactValue(parsed?.result?.structuredContent ?? parsed?.result ?? parsed, redactionPatterns);
}

/**
 * Execute a registered tool (`remote-http` or `bundled-ts`), record metadata-only audit log,
 * and scrub any registered or structural secrets from responses/errors.
 */
export async function executeRegisteredTool({ env, stub, fullName, args, caller, depth = 0, redactionPatterns }) {
  const t0 = performance.now();
  const toolDef = await stub.describeTool(fullName);
  const [appGuess = "mcpfs", toolGuess = String(fullName || "unknown")] = String(fullName || "").split(".");

  if (!toolDef) {
    await stub.recordCallsBatch([
      { ...caller, app: appGuess, tool: toolGuess, source: "remote-gateway", status: "error", error_class: "invalid_args", duration_ms: Math.round(performance.now() - t0) },
    ]);
    const err = new Error(`Unknown tool: ${fullName}`);
    err.errorClass = "invalid_args";
    throw err;
  }

  try {
    const result =
      toolDef.mode === "bundled-ts"
        ? await executeBundledTool({
            loader: env.LOADER,
            moduleSource: toolDef.bundled_source,
            args,
            toolCatalog: await stub.listAllToolsCompact(),
            depth,
            redactionPatterns,
            invokeToolFn: (nestedName, nestedArgs, nextDepth) =>
              executeRegisteredTool({ env, stub, fullName: nestedName, args: nestedArgs, caller, depth: nextDepth, redactionPatterns }),
          })
        : await invokeRemoteHttpTool({ stub, toolDef, args, caller, redactionPatterns });

    await stub.recordCallsBatch([
      { ...caller, app: toolDef.app, tool: toolDef.tool_name, source: "remote-gateway", status: "ok", error_class: null, duration_ms: Math.round(performance.now() - t0) },
    ]);
    return result;
  } catch (err) {
    const errorClass = classifyError(err);
    await stub.recordCallsBatch([
      { ...caller, app: toolDef.app, tool: toolDef.tool_name, source: "remote-gateway", status: "error", error_class: errorClass, duration_ms: Math.round(performance.now() - t0) },
    ]);
    const cleanErr = new Error(redactText(err?.message || "Tool execution failed", redactionPatterns));
    cleanErr.errorClass = errorClass;
    throw cleanErr;
  }
}

export async function handleMcpPost(request, env, stub, principal, requestId, jsonResponse) {
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  if (!ct.startsWith("application/json")) {
    return jsonResponse(requestId, { error: "Content-Type must be application/json" }, 415);
  }
  const parsed = await readJsonBody(request, MAX_MCP_BODY_BYTES);
  if (!parsed.ok) {
    return parsed.status === 413
      ? jsonResponse(requestId, { error: parsed.error }, 413)
      : jsonResponse(requestId, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }

  const msg = parsed.data;
  const reqId = msg?.id;
  const method = String(msg?.method || "");
  const params = msg?.params || {};
  if (reqId === undefined || reqId === null) {
    return new Response(null, { status: 202, headers: { "X-Request-Id": requestId } });
  }

  const ok = (result) => jsonResponse(requestId, { jsonrpc: "2.0", id: reqId, result });
  const rpcErr = (code, message) => jsonResponse(requestId, { jsonrpc: "2.0", id: reqId, error: { code, message } });

  if (method === "initialize") {
    return ok({
      protocolVersion: params.protocolVersion || MCP_PROTOCOL_VERSION,
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: env.APP_NAME || "mcpfs", version: env.APP_VERSION || "0.1.0" },
    });
  }
  if (method === "ping") return ok({});
  if (method === "tools/list") return ok({ tools: CODE_MODE_TOOLS });

  if (method !== "tools/call") {
    return rpcErr(-32601, `Method not found: ${method}`);
  }

  const toolName = String(params.name || "");
  const args = params.arguments || {};
  const caller = extractCallerMeta(request, principal, requestId);

  if (toolName === "search_tools") {
    const data = await stub.searchTools({ query: args.query, app: args.app, limit: args.limit });
    return ok({ content: [{ type: "text", text: JSON.stringify(data, null, 2) }], structuredContent: data, isError: false });
  }

  if (toolName === "describe_tool") {
    const def = await stub.describeTool(args.name);
    if (!def) {
      return ok({ content: [{ type: "text", text: `Tool not found: ${args.name}` }], isError: true });
    }
    const { bundled_source: _omit, ...publicDef } = def;
    return ok({ content: [{ type: "text", text: JSON.stringify(publicDef, null, 2) }], structuredContent: publicDef, isError: false });
  }

  if (toolName === "call_tool") {
    const redactionPatterns = await stub.getRedactionPatterns();
    try {
      const data = await executeRegisteredTool({
        env,
        stub,
        fullName: args.name,
        args: args.arguments || {},
        caller,
        depth: 0,
        redactionPatterns,
      });
      return ok({
        content: [{ type: "text", text: redactText(JSON.stringify(data, null, 2), redactionPatterns) }],
        structuredContent: data,
        isError: false,
      });
    } catch (err) {
      return ok({
        content: [{ type: "text", text: `Error (${err.errorClass || "internal"}): ${err.message}` }],
        isError: true,
      });
    }
  }

  if (toolName === "run_code") {
    const t0 = performance.now();
    const [compactCatalog, redactionPatterns] = await Promise.all([
      stub.listAllToolsCompact(),
      stub.getRedactionPatterns(),
    ]);
    const outcome = await executeCodeMode({
      loader: env.LOADER,
      code: args.code,
      toolCatalog: compactCatalog,
      timeoutMs: args.timeout_ms,
      maxCalls: args.max_calls,
      redactionPatterns,
      invokeToolFn: (nestedName, nestedArgs, depth) =>
        executeRegisteredTool({ env, stub, fullName: nestedName, args: nestedArgs, caller, depth, redactionPatterns }),
    });
    await stub.recordCallsBatch([
      {
        ...caller,
        app: "mcpfs",
        tool: "run_code",
        source: "remote-gateway",
        status: outcome.ok ? "ok" : "error",
        error_class: outcome.ok ? null : outcome.error_class,
        duration_ms: Math.round(performance.now() - t0),
      },
    ]);
    return ok({
      content: [{ type: "text", text: redactText(JSON.stringify(outcome, null, 2), redactionPatterns) }],
      structuredContent: outcome,
      isError: !outcome.ok,
    });
  }

  return rpcErr(-32602, `Unknown meta-tool: ${toolName}`);
}
