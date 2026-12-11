/**
 * Central Cloudflare Worker entrypoint for `mcp.<company.apex>`.
 *
 * Implements:
 *   - GET  /health                                (SemVer health + X-Request-Id)
 *   - GET  /.well-known/oauth-authorization-server
 *   - GET|POST /oauth/authorize, POST /oauth/token, POST /oauth/revoke
 *   - POST /mcp                                   (Strict 4-tool Code Mode JSON-RPC 2.0)
 *   - POST /api/telemetry/batch                   (omlx-local opt-in local call batch ingest)
 *   - POST /api/apps/sync                         (child-app atomic registration + catalog refresh)
 *   - GET  /api/apps, /api/stats, /api/activity, /api/machines, POST /api/machines/:id/revoke
 *   - GET  /api/events                            (Hibernatable WebSocket live stream)
 *   - queue(batch, env)                           (Cloudflare Artifacts cf.artifacts.repo.pushed)
 *   - Static Assets SPA fallback
 */

import { loadSnapshotFromBinding, reconcileArtifactsCatalog } from "./artifacts.js";
import { executeBundledTool, executeCodeMode } from "./codemode.js";
import {
  handleOAuthAuthorize,
  handleOAuthMetadata,
  handleOAuthRevoke,
  handleOAuthToken,
  resolveAuthenticatedOperatorEmail,
} from "./oauth.js";
import {
  classifyError,
  getRequestId,
  logJson,
  readBoundedBodyText,
  redactText,
  redactValue,
  resolveSafeEndpoint,
  sanitizeUntrustedText,
  timingSafeEqualStr,
} from "./security.js";

export { McpfsAccount } from "./account-do.js";

const MCP_PROTOCOL_VERSION = "2024-11-05";
const MAX_MCP_BODY_BYTES = 256 * 1024;
const UPSTREAM_TIMEOUT_MS = 30_000;

const CODE_MODE_TOOLS = [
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

function getAccountStub(env) {
  const orgKey = String(env?.COMPANY_DOMAIN || "default").toLowerCase();
  const id = env.ACCOUNTS.idFromName(orgKey);
  return env.ACCOUNTS.get(id);
}

function jsonResponse(requestId, payload, status = 200, extraHeaders = {}) {
  return Response.json(payload, {
    status,
    headers: {
      "X-Request-Id": requestId,
      ...extraHeaders,
    },
  });
}

async function authenticateRequest(request, env, stub) {
  // 1. Explicit non-cookie admin token for headless CI / operator CLI (`X-MCPFS-Admin-Token`)
  const configuredAdmin = String(env?.MCPFS_ADMIN_TOKEN || "").trim();
  const providedAdmin = (request.headers.get("x-mcpfs-admin-token") || "").trim();
  if (configuredAdmin && providedAdmin && timingSafeEqualStr(providedAdmin, configuredAdmin)) {
    return {
      ok: true,
      kind: "operator",
      authMethod: "admin_token",
      machine_id: "operator-cli",
      machine_name: "operator-cli",
      email: "operator-cli",
    };
  }

  // 2. Machine OAuth 2.1 Bearer access token
  const authHdr = request.headers.get("authorization") || "";
  if (authHdr.toLowerCase().startsWith("bearer ")) {
    const token = authHdr.slice(7).trim();
    const session = await stub.verifyAccessToken(token);
    if (session) {
      return {
        ok: true,
        kind: "machine",
        authMethod: "bearer",
        machine_id: session.machine_id,
        machine_name: session.machine_name,
        email: session.email,
      };
    }
    return { ok: false, status: 401, error: "Invalid, expired, or revoked Bearer access token" };
  }

  // 3. Cryptographically verified Cloudflare Access operator JWT (browser dashboard / admin APIs)
  const op = await resolveAuthenticatedOperatorEmail(request, env);
  if (op.ok) {
    return {
      ok: true,
      kind: "operator",
      authMethod: op.authMethod || "access_cookie",
      machine_id: "web-dashboard",
      machine_name: "web-dashboard",
      email: op.email,
    };
  }

  return { ok: false, status: 401, error: "Authentication required" };
}

/**
 * Enforce operator authorization + CSRF/Content-Type controls for state-changing API routes.
 */
function enforceCsrfAndContentType(request, principal, url, { requireJson = false } = {}) {
  if (requireJson) {
    const ct = (request.headers.get("content-type") || "").toLowerCase();
    if (!ct.startsWith("application/json")) {
      return { ok: false, status: 415, error: "Content-Type must be application/json" };
    }
  }
  if (principal.authMethod === "access_cookie") {
    const origin = request.headers.get("origin");
    if (origin && origin !== url.origin) {
      return { ok: false, status: 403, error: "Cross-origin request rejected" };
    }
    const fetchSite = (request.headers.get("sec-fetch-site") || "").toLowerCase();
    if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") {
      return { ok: false, status: 403, error: "Cross-site request rejected" };
    }
    if (!origin && !fetchSite) {
      return { ok: false, status: 403, error: "Missing Origin/Sec-Fetch-Site on browser session mutation" };
    }
  }
  return { ok: true };
}

function extractCallerMeta(request, principal, requestId) {
  return {
    request_id: requestId,
    machine_id: principal.machine_id,
    worker_id: sanitizeUntrustedText(request.headers.get("x-mcpfs-worker") || "main", 64),
    repo: sanitizeUntrustedText(request.headers.get("x-mcpfs-repo") || "unknown", 128),
  };
}

/**
 * Execute a registered tool (`remote-http` or `bundled-ts`), record metadata-only audit log,
 * and scrub any registered or structural secrets from responses/errors.
 */
async function executeRegisteredTool({ env, stub, fullName, args, caller, depth = 0, redactionPatterns }) {
  const t0 = performance.now();
  const toolDef = await stub.describeTool(fullName);
  const [appGuess = "mcpfs", toolGuess = String(fullName || "unknown")] = String(fullName || "").split(".");

  if (!toolDef) {
    const durationMs = Math.round(performance.now() - t0);
    await stub.recordCallsBatch([
      {
        ...caller,
        app: appGuess,
        tool: toolGuess,
        source: "remote",
        status: "error",
        error_class: "invalid_args",
        duration_ms: durationMs,
      },
    ]);
    const err = new Error(`Unknown tool: ${fullName}`);
    err.errorClass = "invalid_args";
    throw err;
  }

  try {
    let result;
    if (toolDef.mode === "bundled-ts") {
      const compactCatalog = await stub.listAllToolsCompact();
      result = await executeBundledTool({
        loader: env.LOADER,
        moduleSource: toolDef.bundled_source,
        args,
        toolCatalog: compactCatalog,
        depth,
        redactionPatterns,
        invokeToolFn: (nestedName, nestedArgs, nextDepth) =>
          executeRegisteredTool({
            env,
            stub,
            fullName: nestedName,
            args: nestedArgs,
            caller,
            depth: nextDepth,
            redactionPatterns,
          }),
      });
    } else {
      const cred = await stub.getAppCredential(toolDef.app);
      let safeUrl;
      const headers = {
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-Request-Id": caller.request_id,
        "X-MCPFS-Machine": caller.machine_id,
        "X-MCPFS-Worker": caller.worker_id,
      };
      if (cred?.token) {
        // Fail-closed: NEVER attach decrypted vault credentials without an explicit non-empty allowedHosts list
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
        err.errorClass = resp.status >= 500 ? "upstream_5xx" : resp.status === 429 ? "rate_limited" : resp.status === 401 || resp.status === 403 ? "auth_failed" : "upstream_4xx";
        throw err;
      }
      const bodyText = await readBoundedBodyText(resp, 512 * 1024);
      const parsed = JSON.parse(bodyText);
      if (parsed?.error) {
        const err = new Error(redactText(parsed.error.message || "Upstream tool error", redactionPatterns));
        err.errorClass = "upstream_4xx";
        throw err;
      }
      result = redactValue(parsed?.result?.structuredContent ?? parsed?.result ?? parsed, redactionPatterns);
    }

    const durationMs = Math.round(performance.now() - t0);
    await stub.recordCallsBatch([
      {
        ...caller,
        app: toolDef.app,
        tool: toolDef.tool_name,
        source: "remote",
        status: "ok",
        error_class: null,
        duration_ms: durationMs,
      },
    ]);
    return result;
  } catch (err) {
    const errorClass = classifyError(err);
    const durationMs = Math.round(performance.now() - t0);
    await stub.recordCallsBatch([
      {
        ...caller,
        app: toolDef.app,
        tool: toolDef.tool_name,
        source: "remote",
        status: "error",
        error_class: errorClass,
        duration_ms: durationMs,
      },
    ]);
    const cleanErr = new Error(redactText(err?.message || "Tool execution failed", redactionPatterns));
    cleanErr.errorClass = errorClass;
    throw cleanErr;
  }
}

async function handleMcpPost(request, env, stub, principal, requestId) {
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  if (!ct.startsWith("application/json")) {
    return jsonResponse(requestId, { error: "Content-Type must be application/json" }, 415);
  }
  let rawText;
  try {
    rawText = await readBoundedBodyText(request, MAX_MCP_BODY_BYTES);
  } catch (e) {
    return jsonResponse(requestId, { error: "Payload too large" }, e?.status || 413);
  }
  let msg;
  try {
    msg = JSON.parse(rawText);
  } catch {
    return jsonResponse(requestId, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }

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

  if (method === "tools/call") {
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
      return ok({
        content: [{ type: "text", text: JSON.stringify(publicDef, null, 2) }],
        structuredContent: publicDef,
        isError: false,
      });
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
          executeRegisteredTool({
            env,
            stub,
            fullName: nestedName,
            args: nestedArgs,
            caller,
            depth,
            redactionPatterns,
          }),
      });
      await stub.recordCallsBatch([
        {
          ...caller,
          app: "mcpfs",
          tool: "run_code",
          source: "remote",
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

  return rpcErr(-32601, `Method not found: ${method}`);
}

export default {
  async fetch(request, env) {
    const requestId = getRequestId(request);
    const service = env?.APP_NAME || "mcpfs";
    const url = new URL(request.url);
    const t0 = performance.now();

    try {
      // 1. Public health check (02-cloudflare-cd.md + 06-logging.md)
      if (request.method === "GET" && url.pathname === "/health") {
        return jsonResponse(requestId, {
          ok: true,
          name: service,
          version: env?.APP_VERSION || "0.1.0",
          commit: env?.APP_COMMIT || "dev",
        });
      }

      // 2. OAuth 2.1 Discovery & Authorization Server
      if (request.method === "GET" && url.pathname === "/.well-known/oauth-authorization-server") {
        return handleOAuthMetadata(request, requestId);
      }

      const stub = getAccountStub(env);

      if (url.pathname === "/oauth/authorize") {
        return await handleOAuthAuthorize(request, env, stub, requestId);
      }
      if (url.pathname === "/oauth/token") {
        return await handleOAuthToken(request, env, stub, requestId);
      }
      if (url.pathname === "/oauth/revoke") {
        return await handleOAuthRevoke(request, stub, requestId);
      }

      // 3. Authenticated API & MCP endpoints
      if (url.pathname === "/mcp" || url.pathname.startsWith("/api/")) {
        const principal = await authenticateRequest(request, env, stub);
        if (!principal.ok) {
          logJson("warn", requestId, service, "Unauthenticated request rejected", { path: url.pathname, statusCode: principal.status });
          return jsonResponse(requestId, { error: principal.error }, principal.status);
        }

        if (url.pathname === "/mcp" && request.method === "POST") {
          const resp = await handleMcpPost(request, env, stub, principal, requestId);
          logJson("info", requestId, service, "MCP request handled", {
            machineId: principal.machine_id,
            statusCode: resp.status,
            durationMs: Math.round(performance.now() - t0),
          });
          return resp;
        }

        if (url.pathname === "/api/events" && request.method === "GET") {
          if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
            return jsonResponse(requestId, { error: "WebSocket upgrade required" }, 426);
          }
          // CSWSH protection: validate Origin on browser / cookie-authenticated WebSocket upgrades
          const wsOrigin = request.headers.get("origin");
          if (wsOrigin && wsOrigin !== url.origin) {
            return jsonResponse(requestId, { error: "Cross-origin WebSocket rejected" }, 403);
          }
          if (principal.authMethod === "access_cookie" && wsOrigin !== url.origin) {
            return jsonResponse(requestId, { error: "Origin header required for browser WebSocket" }, 403);
          }
          const wsUrl = new URL(request.url);
          wsUrl.pathname = "/events";
          const wsHeaders = new Headers(request.headers);
          wsHeaders.set("x-internal-session-id", principal.machine_id);
          wsHeaders.set("x-internal-principal-kind", principal.kind);
          return await stub.fetch(new Request(wsUrl.href, { headers: wsHeaders }));
        }

        if (url.pathname === "/api/telemetry/batch" && request.method === "POST") {
          const check = enforceCsrfAndContentType(request, principal, url, { requireJson: true });
          if (!check.ok) return jsonResponse(requestId, { error: check.error }, check.status);
          let raw;
          try { raw = await readBoundedBodyText(request, 128 * 1024); } catch (e) {
            return jsonResponse(requestId, { error: "Payload too large" }, e?.status || 413);
          }
          let body;
          try { body = JSON.parse(raw); } catch { return jsonResponse(requestId, { error: "Invalid JSON" }, 400); }
          const events = (Array.isArray(body?.events) ? body.events : []).map((ev) => ({
            ...ev,
            machine_id: principal.machine_id,
            source: "local",
          }));
          const res = await stub.recordCallsBatch(events);
          return jsonResponse(requestId, res);
        }

        if (url.pathname === "/api/apps/sync" && request.method === "POST") {
          if (principal.kind !== "operator") {
            return jsonResponse(requestId, { error: "Operator authorization required to sync apps" }, 403);
          }
          const check = enforceCsrfAndContentType(request, principal, url, { requireJson: true });
          if (!check.ok) return jsonResponse(requestId, { error: check.error }, check.status);
          let raw;
          try { raw = await readBoundedBodyText(request, 512 * 1024); } catch (e) {
            return jsonResponse(requestId, { error: "Payload too large" }, e?.status || 413);
          }
          let body;
          try { body = JSON.parse(raw); } catch { return jsonResponse(requestId, { error: "Invalid JSON" }, 400); }
          const res = await stub.syncApp({
            app: body?.app,
            manifest: body?.manifest || {},
            tools: body?.tools || [],
          });
          if (!res.ok) return jsonResponse(requestId, res, 400);
          logJson("info", requestId, service, "Synced child app catalog", { app: res.app, toolCount: res.tool_count });
          return jsonResponse(requestId, res);
        }

        if (url.pathname === "/api/apps" && request.method === "GET") {
          return jsonResponse(requestId, await stub.listApps());
        }

        const delAppMatch = url.pathname.match(/^\/api\/apps\/([a-z0-9][a-z0-9-]{0,47})$/);
        if (delAppMatch && request.method === "DELETE") {
          if (principal.kind !== "operator") {
            return jsonResponse(requestId, { error: "Operator authorization required to delete apps" }, 403);
          }
          const check = enforceCsrfAndContentType(request, principal, url, { requireJson: false });
          if (!check.ok) return jsonResponse(requestId, { error: check.error }, check.status);
          const res = await stub.deleteApp(delAppMatch[1]);
          logJson("info", requestId, service, "Deleted child app from catalog", { app: delAppMatch[1] });
          return jsonResponse(requestId, res, res.ok ? 200 : 400);
        }

        if (url.pathname === "/api/tools" && request.method === "GET") {
          return jsonResponse(
            requestId,
            await stub.searchTools({
              query: url.searchParams.get("q") || "",
              app: url.searchParams.get("app") || "",
              limit: Number(url.searchParams.get("limit")) || 100,
            })
          );
        }

        if (url.pathname === "/api/artifacts/sync" && request.method === "POST") {
          if (principal.kind !== "operator") {
            return jsonResponse(requestId, { error: "Operator authorization required to reconcile catalog" }, 403);
          }
          const check = enforceCsrfAndContentType(request, principal, url, { requireJson: true });
          if (!check.ok) return jsonResponse(requestId, { error: check.error }, check.status);
          let raw;
          try { raw = await readBoundedBodyText(request, 1024 * 1024); } catch (e) {
            return jsonResponse(requestId, { error: "Payload too large" }, e?.status || 413);
          }
          let body;
          try { body = JSON.parse(raw); } catch { return jsonResponse(requestId, { error: "Invalid JSON" }, 400); }
          const pinnedRepo = String(env?.ARTIFACTS_CATALOG_REPO || "mcpfs-catalog").trim();
          const snapshot =
            body?.snapshot && typeof body.snapshot === "object"
              ? body.snapshot
              : await loadSnapshotFromBinding(env.ARTIFACTS, pinnedRepo, body?.ref || "main");
          if (!snapshot) {
            return jsonResponse(requestId, { error: "No catalog snapshot provided and ARTIFACTS binding unavailable" }, 400);
          }
          const res = await reconcileArtifactsCatalog({
            stub,
            snapshot,
            pruneMissing: Boolean(body?.prune_missing),
          });
          logJson("info", requestId, service, "Reconciled Artifacts catalog", {
            syncedCount: res.synced.length,
            deletedCount: res.deleted.length,
            errorCount: res.errors.length,
          });
          return jsonResponse(requestId, res, res.ok ? 200 : 400);
        }

        if (url.pathname === "/api/stats" && request.method === "GET") {
          if (principal.kind !== "operator") {
            return jsonResponse(requestId, { error: "Operator authorization required to view org-wide stats" }, 403);
          }
          const windowHours = Number(url.searchParams.get("window_hours")) || 24;
          return jsonResponse(requestId, await stub.getStats({ windowHours }));
        }

        if (url.pathname === "/api/activity" && request.method === "GET") {
          if (principal.kind !== "operator") {
            return jsonResponse(requestId, { error: "Operator authorization required to view org-wide activity" }, 403);
          }
          return jsonResponse(
            requestId,
            await stub.getActivity({
              machine: url.searchParams.get("machine") || "",
              app: url.searchParams.get("app") || "",
              status: url.searchParams.get("status") || "",
              limit: Number(url.searchParams.get("limit")) || 100,
            })
          );
        }

        if (url.pathname === "/api/machines" && request.method === "GET") {
          if (principal.kind !== "operator") {
            return jsonResponse(requestId, { error: "Operator authorization required to list machines" }, 403);
          }
          return jsonResponse(requestId, { machines: await stub.listMachines() });
        }

        const revokeMatch = url.pathname.match(/^\/api\/machines\/([A-Za-z0-9_-]+)\/revoke$/);
        if (revokeMatch && request.method === "POST") {
          if (principal.kind !== "operator") {
            return jsonResponse(requestId, { error: "Operator authorization required to revoke machines" }, 403);
          }
          const check = enforceCsrfAndContentType(request, principal, url, { requireJson: true });
          if (!check.ok) return jsonResponse(requestId, { error: check.error }, check.status);
          const res = await stub.revokeMachine(revokeMatch[1]);
          logJson("info", requestId, service, "Revoked machine session", { machineId: revokeMatch[1] });
          return jsonResponse(requestId, res);
        }

        return jsonResponse(requestId, { error: "Not Found" }, 404);
      }

      // 4. Static SPA fallback (Workers Static Assets)
      if (env.ASSETS) {
        const assetResp = await env.ASSETS.fetch(request);
        const withId = new Response(assetResp.body, assetResp);
        withId.headers.set("X-Request-Id", requestId);
        return withId;
      }
      return jsonResponse(requestId, { error: "Not Found" }, 404);
    } catch (err) {
      logJson("error", requestId, service, "Unhandled Worker error", { errorClass: classifyError(err) });
      return jsonResponse(requestId, { error: "Internal Server Error" }, 500);
    }
  },

  /**
   * Cloudflare Queues consumer for `cf.artifacts.repo.pushed` on `mcpfs-catalog`.
   * Triggers live catalog refresh on every Artifacts push (~300-600ms propagation).
   */
  async queue(batch, env) {
    const requestId = `QUEUE-${crypto.randomUUID()}`;
    const service = env?.APP_NAME || "mcpfs";
    const stub = getAccountStub(env);

    const pinnedRepo = String(env?.ARTIFACTS_CATALOG_REPO || "mcpfs-catalog").trim();
    const pinnedRef = String(env?.ARTIFACTS_CATALOG_REF || "refs/heads/main").trim();

    for (const msg of batch.messages) {
      try {
        const ev = msg.body || {};
        const eventRepo = String(ev.payload?.repo || "").trim();
        const eventRef = String(ev.payload?.ref || "").trim();
        logJson("info", requestId, service, "Received Artifacts push event", {
          eventType: ev.type || "cf.artifacts.repo.pushed",
          repo: eventRepo,
          ref: eventRef,
          after: ev.payload?.after || "",
        });

        // Strict fail-closed pinning: reconcile ONLY default-branch pushes on the configured catalog repo
        if (eventRepo !== pinnedRepo || eventRef !== pinnedRef) {
          logJson("info", requestId, service, "Ignored non-catalog or non-default-branch Artifacts push", {
            repo: eventRepo,
            ref: eventRef,
            expectedRepo: pinnedRepo,
            expectedRef: pinnedRef,
          });
          msg.ack();
          continue;
        }

        const snapshot =
          ev.payload?.snapshot && typeof ev.payload.snapshot === "object"
            ? ev.payload.snapshot
            : await loadSnapshotFromBinding(env.ARTIFACTS, pinnedRepo, ev.payload?.after || "main");
        if (snapshot) {
          const res = await reconcileArtifactsCatalog({
            stub,
            snapshot,
            pruneMissing: Boolean(ev.payload?.prune_missing ?? true),
          });
          logJson("info", requestId, service, "Artifacts queue projection applied", {
            syncedCount: res.synced.length,
            deletedCount: res.deleted.length,
            errorCount: res.errors.length,
          });
        }
        msg.ack();
      } catch (err) {
        logJson("error", requestId, service, "Failed processing Artifacts queue message", {
          errorClass: classifyError(err),
        });
        msg.retry();
      }
    }
  },
};
