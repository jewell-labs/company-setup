/**
 * OAuth 2.1 Authorization Server (PKCE S256 + strict refresh-token rotation).
 *
 * Authentication model:
 *   - 1-time manual browser login per machine behind Cloudflare Access
 *     (`Cf-Access-Authenticated-User-Email`), checked against explicit
 *     `env.ALLOWED_EMAILS` (THREAT-MODEL.md I14 — never domain-only matching).
 *   - Local dev tests may supply `X-Dev-Auth-Email` ONLY when
 *     `env.ALLOW_DEV_OAUTH_BYPASS === "true"` (never set in production wrangler.jsonc).
 *   - Redirect URIs are strictly limited to loopback `http://127.0.0.1:<port>/callback`
 *     (RFC 8252 native CLI loopback) to prevent open-redirect code theft.
 *   - Refresh-token rotation immediately revokes the entire token family on reuse.
 */

import { readBoundedBodyText, sanitizeUntrustedText, sha256Base64Url, timingSafeEqualStr } from "./security.js";

const MAX_OAUTH_BODY_BYTES = 16 * 1024;

export function parseAllowedEmails(env) {
  return String(env?.ALLOWED_EMAILS || "")
    .split(",")
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);
}

export function resolveAuthenticatedOperatorEmail(request, env) {
  const cfEmail = (request.headers.get("cf-access-authenticated-user-email") || "").trim().toLowerCase();
  const devEmail =
    env?.ALLOW_DEV_OAUTH_BYPASS === "true"
      ? (request.headers.get("x-dev-auth-email") || "").trim().toLowerCase()
      : "";
  const email = cfEmail || devEmail;
  if (!email) return { ok: false, email: "", reason: "unauthenticated" };

  const allowed = parseAllowedEmails(env);
  if (allowed.length === 0) {
    return { ok: false, email, reason: "allowed_emails_unconfigured" };
  }
  const matched = allowed.some((a) => timingSafeEqualStr(a, email));
  if (!matched) {
    return { ok: false, email, reason: "email_not_allowlisted" };
  }
  return { ok: true, email, reason: "ok" };
}

function isAllowedLoopbackRedirect(rawUri) {
  try {
    const u = new URL(String(rawUri || ""));
    if (u.protocol !== "http:" || u.hostname !== "127.0.0.1") return false;
    const port = Number(u.port);
    if (!Number.isInteger(port) || port < 1024 || port > 65535) return false;
    if (u.pathname !== "/callback" || u.hash || u.username || u.password) return false;
    return true;
  } catch {
    return false;
  }
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function oauthError(requestId, error, description, status = 400) {
  return Response.json(
    { error, error_description: description },
    {
      status,
      headers: {
        "Cache-Control": "no-store",
        Pragma: "no-cache",
        "X-Request-Id": requestId,
      },
    }
  );
}

export function handleOAuthMetadata(request, requestId) {
  const origin = new URL(request.url).origin;
  return Response.json(
    {
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/oauth/token`,
      revocation_endpoint: `${origin}/oauth/revoke`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
    },
    { headers: { "X-Request-Id": requestId } }
  );
}

export async function handleOAuthAuthorize(request, env, stub, requestId) {
  const auth = resolveAuthenticatedOperatorEmail(request, env);
  if (!auth.ok) {
    return oauthError(
      requestId,
      "access_denied",
      auth.reason === "allowed_emails_unconfigured"
        ? "Server ALLOWED_EMAILS is not configured (fail-closed)"
        : "Operator email is not authenticated or not in ALLOWED_EMAILS",
      auth.reason === "unauthenticated" ? 401 : 403
    );
  }

  const url = new URL(request.url);
  if (request.method === "GET") {
    const responseType = url.searchParams.get("response_type");
    const clientId = sanitizeUntrustedText(url.searchParams.get("client_id") || "mcpfs-cli", 64);
    const redirectUri = url.searchParams.get("redirect_uri") || "";
    const state = sanitizeUntrustedText(url.searchParams.get("state") || "", 128);
    const codeChallenge = url.searchParams.get("code_challenge") || "";
    const codeChallengeMethod = url.searchParams.get("code_challenge_method") || "";
    const machineName = sanitizeUntrustedText(url.searchParams.get("machine_name") || "unnamed-machine", 64);

    if (responseType !== "code") return oauthError(requestId, "unsupported_response_type", "response_type must be code");
    if (!isAllowedLoopbackRedirect(redirectUri)) {
      return oauthError(requestId, "invalid_request", "redirect_uri must be http://127.0.0.1:<port>/callback");
    }
    if (codeChallengeMethod !== "S256" || !/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge)) {
      return oauthError(requestId, "invalid_request", "PKCE S256 code_challenge is required");
    }

    const csrfToken = await stub.createConsentCsrf(auth.email);
    const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Authorize Machine — mcpfs</title>
<style>body{font-family:system-ui,sans-serif;background:#0b0d10;color:#e6edf3;display:grid;place-items:center;min-height:100vh;margin:0}
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:1.5rem 2rem;max-width:440px;width:90%}
button{background:#238636;color:#fff;border:0;border-radius:6px;padding:.65rem 1.25rem;font-size:1rem;cursor:pointer;width:100%}
code{background:#0b0d10;padding:.15rem .35rem;border-radius:4px}</style></head>
<body><div class="card">
  <h2>Authorize Machine</h2>
  <p>Signed in as <code>${escapeHtml(auth.email)}</code></p>
  <p>Machine: <code>${escapeHtml(machineName)}</code> (client: <code>${escapeHtml(clientId)}</code>)</p>
  <form method="POST" action="/oauth/authorize">
    <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
    <input type="hidden" name="client_id" value="${escapeHtml(clientId)}">
    <input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}">
    <input type="hidden" name="state" value="${escapeHtml(state)}">
    <input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge)}">
    <input type="hidden" name="machine_name" value="${escapeHtml(machineName)}">
    <button type="submit">Approve Machine OAuth Session</button>
  </form>
</div></body></html>`;

    return new Response(html, {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
        "X-Request-Id": requestId,
      },
    });
  }

  if (request.method === "POST") {
    let rawBody;
    try {
      rawBody = await readBoundedBodyText(request, MAX_OAUTH_BODY_BYTES);
    } catch (e) {
      return oauthError(requestId, "invalid_request", "Payload too large", e?.status || 413);
    }
    const ct = (request.headers.get("content-type") || "").toLowerCase();
    let fields;
    if (ct.includes("application/json")) {
      try { fields = JSON.parse(rawBody); } catch { return oauthError(requestId, "invalid_request", "Invalid JSON"); }
    } else {
      fields = Object.fromEntries(new URLSearchParams(rawBody).entries());
    }

    const csrfToken = String(fields.csrf_token || "");
    const redirectUri = String(fields.redirect_uri || "");
    const state = sanitizeUntrustedText(fields.state || "", 128);
    const clientId = sanitizeUntrustedText(fields.client_id || "mcpfs-cli", 64);
    const codeChallenge = String(fields.code_challenge || "");
    const machineName = sanitizeUntrustedText(fields.machine_name || "unnamed-machine", 64);

    if (!isAllowedLoopbackRedirect(redirectUri)) {
      return oauthError(requestId, "invalid_request", "redirect_uri must be http://127.0.0.1:<port>/callback");
    }
    if (!/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge)) {
      return oauthError(requestId, "invalid_request", "Invalid PKCE code_challenge");
    }

    const issued = await stub.issueAuthCode({
      email: auth.email,
      csrfToken,
      clientId,
      redirectUri,
      codeChallenge,
      machineName,
    });
    if (!issued.ok) {
      return oauthError(requestId, "invalid_request", issued.error || "Invalid CSRF token", 403);
    }

    const cb = new URL(redirectUri);
    cb.searchParams.set("code", issued.code);
    if (state) cb.searchParams.set("state", state);

    return new Response(null, {
      status: 302,
      headers: {
        Location: cb.href,
        "Cache-Control": "no-store",
        "X-Request-Id": requestId,
      },
    });
  }

  return oauthError(requestId, "invalid_request", "Method not allowed", 405);
}

export async function handleOAuthToken(request, env, stub, requestId) {
  if (request.method !== "POST") return oauthError(requestId, "invalid_request", "POST required", 405);
  let rawBody;
  try {
    rawBody = await readBoundedBodyText(request, MAX_OAUTH_BODY_BYTES);
  } catch (e) {
    return oauthError(requestId, "invalid_request", "Payload too large", e?.status || 413);
  }

  const ct = (request.headers.get("content-type") || "").toLowerCase();
  let params;
  if (ct.includes("application/json")) {
    try { params = JSON.parse(rawBody); } catch { return oauthError(requestId, "invalid_request", "Invalid JSON"); }
  } else {
    params = Object.fromEntries(new URLSearchParams(rawBody).entries());
  }

  const grantType = String(params.grant_type || "");
  const accessTtl = Math.max(60, Math.min(3600, Number(env?.ACCESS_TOKEN_TTL_SECS) || 900));
  const refreshTtl = Math.max(3600, Math.min(7776000, Number(env?.REFRESH_TOKEN_TTL_SECS) || 2592000));

  if (grantType === "authorization_code") {
    const code = String(params.code || "");
    const redirectUri = String(params.redirect_uri || "");
    const codeVerifier = String(params.code_verifier || "");
    if (!code || !redirectUri || !/^[A-Za-z0-9._~-]{43,128}$/.test(codeVerifier)) {
      return oauthError(requestId, "invalid_request", "code, redirect_uri, and valid PKCE code_verifier are required");
    }
    const computedChallenge = await sha256Base64Url(codeVerifier);
    const res = await stub.exchangeAuthCode({
      code,
      redirectUri,
      computedChallenge,
      accessTtlSecs: accessTtl,
      refreshTtlSecs: refreshTtl,
    });
    if (!res.ok) return oauthError(requestId, "invalid_grant", res.error || "Invalid authorization code", 400);
    return Response.json(
      {
        token_type: "Bearer",
        access_token: res.access_token,
        expires_in: accessTtl,
        refresh_token: res.refresh_token,
        machine_id: res.machine_id,
      },
      { headers: { "Cache-Control": "no-store", Pragma: "no-cache", "X-Request-Id": requestId } }
    );
  }

  if (grantType === "refresh_token") {
    const refreshToken = String(params.refresh_token || "");
    if (!refreshToken) return oauthError(requestId, "invalid_request", "refresh_token is required");
    const res = await stub.rotateRefreshToken({
      refreshToken,
      accessTtlSecs: accessTtl,
      refreshTtlSecs: refreshTtl,
    });
    if (!res.ok) {
      return oauthError(requestId, "invalid_grant", res.error || "Refresh token invalid or revoked", 400);
    }
    return Response.json(
      {
        token_type: "Bearer",
        access_token: res.access_token,
        expires_in: accessTtl,
        refresh_token: res.refresh_token,
        machine_id: res.machine_id,
      },
      { headers: { "Cache-Control": "no-store", Pragma: "no-cache", "X-Request-Id": requestId } }
    );
  }

  return oauthError(requestId, "unsupported_grant_type", `Unsupported grant_type: ${grantType}`);
}

export async function handleOAuthRevoke(request, stub, requestId) {
  if (request.method !== "POST") return oauthError(requestId, "invalid_request", "POST required", 405);
  let rawBody;
  try {
    rawBody = await readBoundedBodyText(request, MAX_OAUTH_BODY_BYTES);
  } catch (e) {
    return oauthError(requestId, "invalid_request", "Payload too large", e?.status || 413);
  }
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  let params;
  if (ct.includes("application/json")) {
    try { params = JSON.parse(rawBody); } catch { return oauthError(requestId, "invalid_request", "Invalid JSON"); }
  } else {
    params = Object.fromEntries(new URLSearchParams(rawBody).entries());
  }
  const token = String(params.token || "");
  if (token) {
    await stub.revokeToken(token);
  }
  return Response.json({ ok: true }, { headers: { "Cache-Control": "no-store", "X-Request-Id": requestId } });
}
