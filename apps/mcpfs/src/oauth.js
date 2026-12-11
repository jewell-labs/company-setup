/**
 * OAuth 2.1 Authorization Server (PKCE S256 + strict refresh-token rotation).
 *
 * Authentication model:
 *   - 1-time manual browser login per machine behind Cloudflare Access:
 *     cryptographically verifies `Cf-Access-Jwt-Assertion` (RS256 via team JWKS
 *     at `https://<CF_ACCESS_TEAM_DOMAIN>/cdn-cgi/access/certs`, validating `aud`,
 *     `iss`, `exp`, `nbf`), extracts `email` ONLY from the verified JWT payload,
 *     and checks explicit `env.ALLOWED_EMAILS` (THREAT-MODEL.md I14).
 *   - NEVER trusts raw `Cf-Access-Authenticated-User-Email` without a verified JWT.
 *   - Local dev tests may supply `X-Dev-Auth-Email` ONLY when
 *     `env.ALLOW_DEV_OAUTH_BYPASS === "true"` (never set in production wrangler.jsonc).
 *   - Redirect URIs are strictly limited to loopback `http://127.0.0.1:<port>/callback`.
 *   - Refresh-token rotation immediately revokes the entire token family on reuse.
 */

import { readBoundedBodyText, sanitizeUntrustedText, sha256Base64Url, timingSafeEqualStr } from "./security.js";

const MAX_OAUTH_BODY_BYTES = 16 * 1024;
const JWKS_CACHE_TTL_MS = 5 * 60 * 1000;
const TEAM_DOMAIN_RE = /^[a-z0-9][a-z0-9.-]{1,126}\.cloudflareaccess\.com$/i;
const jwksCache = new Map(); // teamDomain -> { keys, fetchedAt }

export function parseAllowedEmails(env) {
  return String(env?.ALLOWED_EMAILS || "")
    .split(",")
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);
}

function base64UrlToBytes(b64u) {
  const norm = String(b64u || "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
  const bin = atob(norm + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function decodeJwtJsonPart(part) {
  const bytes = base64UrlToBytes(part);
  return JSON.parse(new TextDecoder().decode(bytes));
}

async function fetchTeamJwks(teamDomain, forceRefresh = false) {
  const domain = String(teamDomain || "").trim().toLowerCase();
  if (!TEAM_DOMAIN_RE.test(domain)) {
    throw new Error("Invalid CF_ACCESS_TEAM_DOMAIN");
  }
  const cached = jwksCache.get(domain);
  if (!forceRefresh && cached && Date.now() - cached.fetchedAt < JWKS_CACHE_TTL_MS) {
    return cached.keys;
  }
  const resp = await fetch(`https://${domain}/cdn-cgi/access/certs`, {
    method: "GET",
    headers: { Accept: "application/json" },
    redirect: "manual",
    signal: AbortSignal.timeout(5000),
  });
  if (!resp.ok) {
    throw new Error(`Failed to fetch Cloudflare Access certs (HTTP ${resp.status})`);
  }
  const raw = await readBoundedBodyText(resp, 64 * 1024);
  const parsed = JSON.parse(raw);
  const keys = Array.isArray(parsed?.keys) ? parsed.keys : [];
  jwksCache.set(domain, { keys, fetchedAt: Date.now() });
  return keys;
}

/**
 * Cryptographically verify a Cloudflare Access JWT (`Cf-Access-Jwt-Assertion`) using RS256.
 * Accepts an optional `jwksOverride` array for offline deterministic unit testing.
 */
export async function verifyCloudflareAccessJwt(token, { teamDomain, expectedAud, jwksOverride = null } = {}) {
  const raw = String(token || "").trim();
  const parts = raw.split(".");
  if (parts.length !== 3) return { ok: false, reason: "malformed_jwt" };

  let header;
  let payload;
  let signature;
  try {
    header = decodeJwtJsonPart(parts[0]);
    payload = decodeJwtJsonPart(parts[1]);
    signature = base64UrlToBytes(parts[2]);
  } catch {
    return { ok: false, reason: "malformed_jwt" };
  }

  if (header?.alg !== "RS256" || !header?.kid) {
    return { ok: false, reason: "unsupported_jwt_alg" };
  }

  const cleanDomain = String(teamDomain || "").trim().toLowerCase();
  const cleanAud = String(expectedAud || "").trim();
  if (!TEAM_DOMAIN_RE.test(cleanDomain) || !cleanAud) {
    return { ok: false, reason: "access_config_missing" };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(Number(payload?.exp)) || Number(payload.exp) <= nowSec) {
    return { ok: false, reason: "jwt_expired" };
  }
  if (payload?.nbf !== undefined && Number(payload.nbf) > nowSec + 30) {
    return { ok: false, reason: "jwt_not_yet_valid" };
  }
  if (!timingSafeEqualStr(String(payload?.iss || "").toLowerCase(), `https://${cleanDomain}`)) {
    return { ok: false, reason: "jwt_issuer_mismatch" };
  }

  const audList = Array.isArray(payload?.aud) ? payload.aud : [payload?.aud];
  if (!audList.some((a) => timingSafeEqualStr(String(a || ""), cleanAud))) {
    return { ok: false, reason: "jwt_audience_mismatch" };
  }

  let keys = Array.isArray(jwksOverride) ? jwksOverride : await fetchTeamJwks(cleanDomain, false);
  let jwk = keys.find((k) => k?.kid === header.kid && k?.kty === "RSA");
  if (!jwk && !jwksOverride) {
    keys = await fetchTeamJwks(cleanDomain, true);
    jwk = keys.find((k) => k?.kid === header.kid && k?.kty === "RSA");
  }
  if (!jwk) {
    return { ok: false, reason: "jwt_key_not_found" };
  }

  const cryptoKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  const validSig = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", cryptoKey, signature, signingInput);
  if (!validSig) {
    return { ok: false, reason: "jwt_signature_invalid" };
  }

  const email = String(payload?.email || "").trim().toLowerCase();
  if (!email || !email.includes("@")) {
    return { ok: false, reason: "jwt_missing_email" };
  }
  return { ok: true, email, payload };
}

function extractAccessJwt(request) {
  const hdr = (request.headers.get("cf-access-jwt-assertion") || "").trim();
  if (hdr) return hdr;
  const cookie = request.headers.get("cookie") || "";
  const m = cookie.match(/(?:^|;\s*)CF_Authorization=([^;]+)/);
  return m ? decodeURIComponent(m[1].trim()) : "";
}

export async function resolveAuthenticatedOperatorEmail(request, env) {
  const allowed = parseAllowedEmails(env);
  if (allowed.length === 0) {
    return { ok: false, email: "", reason: "allowed_emails_unconfigured", authMethod: null };
  }

  // 1. Cryptographically verified Cloudflare Access JWT (NEVER trust raw Cf-Access-Authenticated-User-Email header)
  const accessJwt = extractAccessJwt(request);
  if (accessJwt) {
    try {
      const verified = await verifyCloudflareAccessJwt(accessJwt, {
        teamDomain: env?.CF_ACCESS_TEAM_DOMAIN,
        expectedAud: env?.CF_ACCESS_AUD,
      });
      if (!verified.ok) {
        return { ok: false, email: "", reason: verified.reason, authMethod: null };
      }
      if (!allowed.some((a) => timingSafeEqualStr(a, verified.email))) {
        return { ok: false, email: verified.email, reason: "email_not_allowlisted", authMethod: null };
      }
      return { ok: true, email: verified.email, reason: "ok", authMethod: "access_cookie" };
    } catch {
      return { ok: false, email: "", reason: "jwt_verify_error", authMethod: null };
    }
  }

  // 2. Explicit local dev bypass ONLY when env.ALLOW_DEV_OAUTH_BYPASS === "true"
  if (env?.ALLOW_DEV_OAUTH_BYPASS === "true") {
    const devEmail = (request.headers.get("x-dev-auth-email") || "").trim().toLowerCase();
    if (devEmail) {
      if (!allowed.some((a) => timingSafeEqualStr(a, devEmail))) {
        return { ok: false, email: devEmail, reason: "email_not_allowlisted", authMethod: null };
      }
      return { ok: true, email: devEmail, reason: "ok", authMethod: "dev_bypass" };
    }
  }

  return { ok: false, email: "", reason: "unauthenticated", authMethod: null };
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
  const auth = await resolveAuthenticatedOperatorEmail(request, env);
  if (!auth.ok) {
    return oauthError(
      requestId,
      "access_denied",
      auth.reason === "allowed_emails_unconfigured"
        ? "Server ALLOWED_EMAILS is not configured (fail-closed)"
        : "Operator identity is not verified via Cloudflare Access JWT or not in ALLOWED_EMAILS",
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
