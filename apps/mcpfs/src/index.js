/**
 * Central Cloudflare Worker entrypoint for `mcp.<company.apex>`.
 *
 * Routes:
 *   - GET  /health                                (SemVer health + X-Request-Id)
 *   - GET  /.well-known/oauth-authorization-server
 *   - GET|POST /oauth/authorize, POST /oauth/token, POST /oauth/revoke
 *   - POST /mcp                                   (Strict 4-tool Code Mode JSON-RPC 2.0)
 *   - POST /api/telemetry/batch                   (omlx-local opt-in local call batch ingest)
 *   - GET|POST|DELETE /api/apps*, /api/tools, /api/artifacts/sync
 *   - GET  /api/stats, /api/activity, /api/machines, POST /api/machines/:id/revoke
 *   - GET  /api/events                            (Hibernatable WebSocket live stream)
 *   - queue(batch, env)                           (Cloudflare Artifacts cf.artifacts.repo.pushed)
 *   - Static Assets SPA fallback
 */

import { loadSnapshotFromBinding, parseArtifactsPushEvent, reconcileArtifactsCatalog } from "./artifacts.js";
import { handleMcpPost } from "./mcp.js";
import {
  handleOAuthAuthorize,
  handleOAuthMetadata,
  handleOAuthProtectedResourceMetadata,
  handleOAuthRevoke,
  handleOAuthToken,
  hasScope,
  resolveAuthenticatedOperatorEmail,
} from "./oauth.js";
import {
  CLIENT_TELEMETRY_SOURCES,
  classifyError,
  getRequestId,
  logJson,
  normalizeCallSource,
  readJsonBody,
} from "./security.js";

export { McpfsAccount } from "./account-do.js";

function getAccountStub(env) {
  const orgKey = String(env?.COMPANY_DOMAIN || "default").toLowerCase();
  return env.ACCOUNTS.get(env.ACCOUNTS.idFromName(orgKey));
}

function jsonResponse(requestId, payload, status = 200, extraHeaders = {}) {
  return Response.json(payload, { status, headers: { "X-Request-Id": requestId, ...extraHeaders } });
}

async function authenticateRequest(request, env, stub) {
  const authHdr = request.headers.get("authorization") || "";
  if (authHdr.toLowerCase().startsWith("bearer ")) {
    const session = await stub.verifyAccessToken(authHdr.slice(7).trim());
    if (session) {
      return {
        ok: true,
        kind: "machine",
        authMethod: "bearer",
        machine_id: session.machine_id,
        machine_name: session.machine_name,
        email: session.email,
        scopes: Array.isArray(session.scopes) ? session.scopes : [],
      };
    }
    return { ok: false, status: 401, error: "Invalid, expired, or revoked Bearer access token" };
  }

  const op = await resolveAuthenticatedOperatorEmail(request, env);
  if (op.ok) {
    return { ok: true, kind: "operator", authMethod: op.authMethod || "access_cookie", machine_id: "web-dashboard", machine_name: "web-dashboard", email: op.email };
  }
  return { ok: false, status: 401, error: "Authentication required" };
}

function checkMutationGuards(request, principal, url, { requireJson = false } = {}) {
  if (requireJson && !(request.headers.get("content-type") || "").toLowerCase().startsWith("application/json")) {
    return { ok: false, status: 415, error: "Content-Type must be application/json" };
  }
  if (principal.authMethod === "access_cookie") {
    const origin = request.headers.get("origin");
    if (origin && origin !== url.origin) return { ok: false, status: 403, error: "Cross-origin request rejected" };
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

function guardOperator(request, principal, url, { action, mutate = false, requireJson = false } = {}) {
  if (principal.kind !== "operator") {
    return { ok: false, status: 403, error: `Operator authorization required to ${action}` };
  }
  return mutate ? checkMutationGuards(request, principal, url, { requireJson }) : { ok: true };
}

function guardCatalogWrite(request, principal, url, { requireJson = true } = {}) {
  if (principal.kind !== "operator" && !hasScope(principal, "catalog:write")) {
    return {
      ok: false,
      status: 403,
      error: "catalog:write scope required; run: bun ~/.agents/mcpfs/mcpfs-cli.js login --catalog-write",
    };
  }
  return checkMutationGuards(request, principal, url, { requireJson });
}

async function handleApiRequest(request, env, stub, principal, url, requestId, service, t0) {
  const { pathname } = url;
  const method = request.method;

  if (pathname === "/mcp" && method === "POST") {
    const resp = await handleMcpPost(request, env, stub, principal, requestId, jsonResponse);
    logJson("info", requestId, service, "MCP request handled", {
      machineId: principal.machine_id,
      statusCode: resp.status,
      durationMs: Math.round(performance.now() - t0),
    });
    return resp;
  }

  if (pathname === "/api/events" && method === "GET") {
    if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return jsonResponse(requestId, { error: "WebSocket upgrade required" }, 426);
    }
    const wsOrigin = request.headers.get("origin");
    if (wsOrigin && wsOrigin !== url.origin) return jsonResponse(requestId, { error: "Cross-origin WebSocket rejected" }, 403);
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

  if (pathname === "/api/telemetry/batch" && method === "POST") {
    const guard = checkMutationGuards(request, principal, url, { requireJson: true });
    if (!guard.ok) return jsonResponse(requestId, { error: guard.error }, guard.status);
    const body = await readJsonBody(request, 128 * 1024);
    if (!body.ok) return jsonResponse(requestId, { error: body.error }, body.status);
    const events = (Array.isArray(body.data?.events) ? body.data.events : [])
      .filter((ev) => ev && typeof ev === "object" && !Array.isArray(ev))
      .map((ev) => {
        const normalized = normalizeCallSource(ev.source, "local-stdio");
        const safeSource = CLIENT_TELEMETRY_SOURCES.has(normalized) ? normalized : "local-stdio";
        return { ...ev, machine_id: principal.machine_id, source: safeSource };
      });
    return jsonResponse(requestId, await stub.recordCallsBatch(events));
  }

  if (pathname === "/api/apps" && method === "GET") {
    return jsonResponse(requestId, await stub.listApps());
  }

  if (pathname === "/api/tools" && method === "GET") {
    return jsonResponse(
      requestId,
      await stub.searchTools({
        query: url.searchParams.get("q") || "",
        app: url.searchParams.get("app") || "",
        limit: Number(url.searchParams.get("limit")) || 100,
      })
    );
  }

  if (pathname === "/api/apps/sync" && method === "POST") {
    const guard = guardCatalogWrite(request, principal, url, { requireJson: true });
    if (!guard.ok) return jsonResponse(requestId, { error: guard.error }, guard.status);
    const body = await readJsonBody(request, 512 * 1024);
    if (!body.ok) return jsonResponse(requestId, { error: body.error }, body.status);
    const res = await stub.syncApp({ app: body.data?.app, manifest: body.data?.manifest || {}, tools: body.data?.tools || [] });
    if (!res.ok) return jsonResponse(requestId, res, 400);
    logJson("info", requestId, service, "Synced child app catalog", { app: res.app, toolCount: res.tool_count });
    return jsonResponse(requestId, res);
  }

  const delAppMatch = pathname.match(/^\/api\/apps\/([a-z0-9][a-z0-9-]{0,47})$/);
  if (delAppMatch && method === "DELETE") {
    const guard = guardOperator(request, principal, url, { action: "delete apps", mutate: true });
    if (!guard.ok) return jsonResponse(requestId, { error: guard.error }, guard.status);
    const res = await stub.deleteApp(delAppMatch[1]);
    logJson("info", requestId, service, "Deleted child app from catalog", { app: delAppMatch[1] });
    return jsonResponse(requestId, res, res.ok ? 200 : 400);
  }

  if (pathname === "/api/artifacts/sync" && method === "POST") {
    const guard = guardCatalogWrite(request, principal, url, { requireJson: true });
    if (!guard.ok) return jsonResponse(requestId, { error: guard.error }, guard.status);
    const body = await readJsonBody(request, 1024 * 1024);
    if (!body.ok) return jsonResponse(requestId, { error: body.error }, body.status);
    const pruneMissing = Boolean(body.data?.prune_missing);
    if (pruneMissing && principal.kind !== "operator") {
      return jsonResponse(requestId, { error: "Operator authorization required for prune_missing" }, 403);
    }
    const pinnedRepo = String(env?.ARTIFACTS_CATALOG_REPO || "mcpfs-catalog").trim();
    let snapshot = null;
    let snapshotComplete = true;
    if (body.data?.snapshot && typeof body.data.snapshot === "object") {
      snapshot = body.data.snapshot;
      snapshotComplete = true;
    } else {
      const loaded = await loadSnapshotFromBinding(env.ARTIFACTS, pinnedRepo, body.data?.ref || "main");
      if (loaded) {
        snapshot = loaded.filesMap;
        snapshotComplete = loaded.complete;
      }
    }
    if (!snapshot) {
      return jsonResponse(requestId, { error: "No catalog snapshot provided and ARTIFACTS binding unavailable" }, 400);
    }
    const res = await reconcileArtifactsCatalog({ stub, snapshot, pruneMissing, snapshotComplete });
    logJson("info", requestId, service, "Reconciled Artifacts catalog", {
      syncedCount: res.synced.length,
      deletedCount: res.deleted.length,
      errorCount: res.errors.length,
    });
    return jsonResponse(requestId, res, res.ok ? 200 : 400);
  }

  if (pathname === "/api/stats" && method === "GET") {
    const guard = guardOperator(request, principal, url, { action: "view org-wide stats" });
    if (!guard.ok) return jsonResponse(requestId, { error: guard.error }, guard.status);
    return jsonResponse(requestId, await stub.getStats({ windowHours: Number(url.searchParams.get("window_hours")) || 24 }));
  }

  if (pathname === "/api/activity" && method === "GET") {
    const guard = guardOperator(request, principal, url, { action: "view org-wide activity" });
    if (!guard.ok) return jsonResponse(requestId, { error: guard.error }, guard.status);
    return jsonResponse(
      requestId,
      await stub.getActivity({
        machine: url.searchParams.get("machine") || "",
        app: url.searchParams.get("app") || "",
        source: url.searchParams.get("source") || "",
        status: url.searchParams.get("status") || "",
        limit: Number(url.searchParams.get("limit")) || 100,
      })
    );
  }

  if (pathname === "/api/machines" && method === "GET") {
    const guard = guardOperator(request, principal, url, { action: "list machines" });
    if (!guard.ok) return jsonResponse(requestId, { error: guard.error }, guard.status);
    return jsonResponse(requestId, { machines: await stub.listMachines() });
  }

  const revokeMatch = pathname.match(/^\/api\/machines\/([A-Za-z0-9_-]+)\/revoke$/);
  if (revokeMatch && method === "POST") {
    const guard = guardOperator(request, principal, url, { action: "revoke machines", mutate: true, requireJson: true });
    if (!guard.ok) return jsonResponse(requestId, { error: guard.error }, guard.status);
    const res = await stub.revokeMachine(revokeMatch[1]);
    logJson("info", requestId, service, "Revoked machine session", { machineId: revokeMatch[1] });
    return jsonResponse(requestId, res);
  }

  return jsonResponse(requestId, { error: "Not Found" }, 404);
}

export default {
  async fetch(request, env) {
    const requestId = getRequestId(request);
    const service = env?.APP_NAME || "mcpfs";
    const url = new URL(request.url);
    const t0 = performance.now();

    try {
      if (request.method === "GET" && url.pathname === "/health") {
        return jsonResponse(requestId, {
          ok: true,
          name: service,
          version: env?.APP_VERSION || "0.1.0",
          commit: env?.APP_COMMIT || "dev",
        });
      }

      if (
        request.method === "GET" &&
        (url.pathname === "/.well-known/oauth-protected-resource" ||
          url.pathname === "/.well-known/oauth-protected-resource/mcp")
      ) {
        return handleOAuthProtectedResourceMetadata(request, requestId);
      }

      if (request.method === "GET" && url.pathname === "/.well-known/oauth-authorization-server") {
        return handleOAuthMetadata(request, requestId);
      }

      const stub = getAccountStub(env);
      if (url.pathname === "/oauth/authorize") return await handleOAuthAuthorize(request, env, stub, requestId);
      if (url.pathname === "/oauth/token") return await handleOAuthToken(request, env, stub, requestId);
      if (url.pathname === "/oauth/revoke") return await handleOAuthRevoke(request, stub, requestId);

      if (url.pathname === "/mcp" || url.pathname.startsWith("/api/")) {
        const principal = await authenticateRequest(request, env, stub);
        if (!principal.ok) {
          logJson("warn", requestId, service, "Unauthenticated request rejected", { path: url.pathname, statusCode: principal.status });
          const extraHeaders =
            url.pathname === "/mcp" && principal.status === 401
              ? { "WWW-Authenticate": `Bearer resource_metadata="${url.origin}/.well-known/oauth-protected-resource"` }
              : {};
          return jsonResponse(requestId, { error: principal.error }, principal.status, extraHeaders);
        }
        return await handleApiRequest(request, env, stub, principal, url, requestId, service, t0);
      }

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

  async queue(batch, env) {
    const requestId = `QUEUE-${crypto.randomUUID()}`;
    const service = env?.APP_NAME || "mcpfs";
    const stub = getAccountStub(env);
    const pinnedRepo = String(env?.ARTIFACTS_CATALOG_REPO || "mcpfs-catalog").trim();
    const pinnedNamespace = String(env?.ARTIFACTS_CATALOG_NAMESPACE || "mcpfs").trim();
    const pinnedRef = String(env?.ARTIFACTS_CATALOG_REF || "refs/heads/main").trim();

    for (const msg of batch.messages) {
      try {
        const ev = msg.body || {};
        const parsed = parseArtifactsPushEvent(ev, { pinnedRepo, pinnedNamespace, pinnedRef });
        logJson("info", requestId, service, "Received Artifacts push event", {
          eventType: parsed.eventType,
          namespace: parsed.namespace,
          repo: parsed.repo,
          ref: parsed.ref,
          after: parsed.after,
        });

        if (!parsed.matched) {
          logJson("info", requestId, service, "Ignored non-catalog or non-default-branch Artifacts push", {
            eventType: parsed.eventType,
            namespace: parsed.namespace,
            repo: parsed.repo,
            ref: parsed.ref,
            expectedNamespace: pinnedNamespace,
            expectedRepo: pinnedRepo,
            expectedRef: pinnedRef,
          });
          msg.ack();
          continue;
        }

        const loaded = await loadSnapshotFromBinding(env.ARTIFACTS, pinnedRepo, parsed.after || "main");
        if (loaded) {
          const res = await reconcileArtifactsCatalog({
            stub,
            snapshot: loaded.filesMap,
            pruneMissing: Boolean(ev.payload?.prune_missing ?? false),
            snapshotComplete: loaded.complete,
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
