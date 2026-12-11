/**
 * Fail-closed Streamable HTTP MCP transport (`POST /mcp` + `GET /health`) for `omlx-local`.
 */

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

export function startHttpTransport({ host, port, serverName, serverVersion, serverCommit, handleRpc, logServer }) {
  const expectedToken = (process.env.MCP_HTTP_TOKEN || "").trim();
  if (!expectedToken) {
    logServer("error", "SYSTEM", "Refusing --http mode without MCP_HTTP_TOKEN set (fail-closed)");
    process.exit(1);
  }

  const allowedHosts = new Set([`${host}:${port}`, `127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`]);
  const allowedOrigins = new Set(
    String(process.env.MCP_ALLOWED_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean)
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
        return jsonWithReqId(requestId, { ok: true, name: serverName, version: serverVersion, commit: serverCommit });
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
          msg = JSON.parse(await readBoundedBodyText(req, MAX_HTTP_BODY_BYTES));
        } catch (e) {
          if (e?.status === 413) return jsonWithReqId(requestId, { error: "Payload too large" }, 413);
          return jsonWithReqId(requestId, { jsonrpc: "2.0", id: null, error: { code: -32700, message: String(e) } }, 400);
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
