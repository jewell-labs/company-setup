/**
 * Security, CORS, auth, bounded body reading, SSRF endpoint resolution, and linear-time
 * pattern matching primitives for `apps/evals-bench`.
 */

export const MAX_REGEX_LEN = 200;
export const MAX_INGEST_BYTES = 256 * 1024;
export const MAX_INGEST_BATCH = 100;
export const MAX_SSE_SUBSCRIBERS = 100;
export const MAX_UPSTREAM_BYTES = 1024 * 1024;
export const OUTBOUND_TIMEOUT_MS = 30_000;

function escapeRegex(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function corsHeadersFor(request, env) {
  const base = {
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type, authorization, x-request-id",
    vary: "Origin",
  };
  const origin = request?.headers?.get("origin");
  if (!origin) return base;

  const selfOrigin = new URL(request.url).origin;
  const domain = (env?.COMPANY_DOMAIN || "").trim().toLowerCase();
  const domainRe = domain ? new RegExp(`^https://([a-z0-9-]+\\.)?${escapeRegex(domain)}$`, "i") : null;
  const isLocalDev = /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin);

  if (origin === selfOrigin || isLocalDev || (domainRe && domainRe.test(origin))) {
    base["access-control-allow-origin"] = origin;
  }
  return base;
}

export function getRequestId(request) {
  const raw =
    request?.headers?.get("x-request-id") ||
    request?.headers?.get("request-id") ||
    request?.headers?.get("x-correlation-id") ||
    "";
  const cleaned = raw.replace(/[^A-Za-z0-9._:-]/g, "").slice(0, 80);
  return cleaned || crypto.randomUUID();
}

export function json(data, status = 200, corsHeaders = {}, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...corsHeaders, ...extraHeaders },
  });
}

export function safeJsonParse(str, fallback) {
  try {
    return JSON.parse(str);
  } catch {
    return fallback;
  }
}

export function timingSafeEqualStr(a, b) {
  const enc = new TextEncoder();
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  if (ba.byteLength !== bb.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < ba.byteLength; i++) diff |= ba[i] ^ bb[i];
  return diff === 0;
}

export function checkIngestAuth(request, env) {
  const expected = (env?.EVALS_INGEST_TOKEN || "").trim();
  if (!expected) return env?.ALLOW_UNAUTHENTICATED_DEV === "true";
  return timingSafeEqualStr(request.headers.get("authorization") || "", `Bearer ${expected}`);
}

export function checkReadAuth(request, env) {
  return checkIngestAuth(request, env) || env?.PUBLIC_READ === "true";
}

export async function readBoundedBodyText(msg, maxBytes = MAX_UPSTREAM_BYTES) {
  const contentLength = Number(msg.headers?.get?.("content-length"));
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    return { ok: false, status: 413, error: `Payload exceeds ${maxBytes} bytes` };
  }
  if (!msg.body) return { ok: true, text: "" };
  const reader = msg.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch {}
        return { ok: false, status: 413, error: `Payload exceeds ${maxBytes} bytes` };
      }
      chunks.push(value);
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: new TextDecoder().decode(combined) };
}

export async function readBoundedJson(request, maxBytes = MAX_INGEST_BYTES) {
  const bounded = await readBoundedBodyText(request, maxBytes);
  if (!bounded.ok) return bounded;
  if (!bounded.text.trim()) return { ok: true, data: {} };
  const parsed = safeJsonParse(bounded.text, null);
  if (!parsed || typeof parsed !== "object") {
    return { ok: false, status: 400, error: "Invalid JSON payload" };
  }
  return { ok: true, data: parsed };
}

export function isPrivateOrDisallowedHost(hostname) {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!h || h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) {
    return true;
  }
  if (h.includes(":") || !h.includes(".")) return true;
  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return true;
    }
  }
  return false;
}

export function resolveSafeEndpoint(customUrl, defaultUrl, customApiKey, defaultApiKey, env = {}) {
  const cleanDefault = String(defaultUrl).replace(/\/+$/, "");
  const cleanCustom = customUrl ? String(customUrl).trim().replace(/\/+$/, "") : "";
  if (!cleanCustom) {
    return { ok: true, url: cleanDefault, apiKey: String(customApiKey || defaultApiKey || "") };
  }

  let parsedCustom;
  let parsedDefault;
  try {
    parsedCustom = new URL(cleanCustom);
    parsedDefault = new URL(cleanDefault);
  } catch {
    return { ok: false, error: "Invalid endpoint_url" };
  }

  if (parsedCustom.protocol !== "https:") return { ok: false, error: "Custom endpoint_url must use https://" };
  if (parsedCustom.username || parsedCustom.password) return { ok: false, error: "Custom endpoint_url must not contain embedded credentials" };
  if (parsedCustom.search || parsedCustom.hash) return { ok: false, error: "Custom endpoint_url must not contain query parameters or fragments" };
  if (isPrivateOrDisallowedHost(parsedCustom.hostname)) return { ok: false, error: "Custom endpoint_url targets a disallowed/private host" };

  const normCustomPath = parsedCustom.pathname.replace(/\/+$/, "");
  const normDefaultPath = parsedDefault.pathname.replace(/\/+$/, "");
  if (parsedCustom.origin === parsedDefault.origin) {
    if (normCustomPath !== normDefaultPath) {
      return { ok: false, error: "Same-origin custom endpoint_url cannot override configured base path" };
    }
    return { ok: true, url: `${parsedDefault.origin}${normDefaultPath}`, apiKey: String(customApiKey || defaultApiKey || "") };
  }

  const allowedOrigins = String(env?.ALLOWED_ENDPOINT_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
  if (!allowedOrigins.includes(parsedCustom.origin)) {
    return { ok: false, error: "Custom endpoint_url origin is not in ALLOWED_ENDPOINT_ORIGINS" };
  }
  return { ok: true, url: `${parsedCustom.origin}${normCustomPath}`, apiKey: String(customApiKey || "") };
}

export function compileSafeMatcher(pattern) {
  if (!pattern) {
    return { ok: true, label: "<non-empty>", test: (content) => /\S/.test(String(content).slice(0, 8192)) };
  }
  if (pattern.length > MAX_REGEX_LEN) return { ok: false, error: `expected_regex exceeds ${MAX_REGEX_LEN} chars` };
  const terms = pattern.split("|").map((t) => t.trim().toLowerCase()).filter(Boolean);
  if (terms.length === 0 || terms.length > 16) {
    return { ok: false, error: "expected_regex must contain 1..16 non-empty literal terms" };
  }
  return {
    ok: true,
    label: terms.join(" | "),
    test: (content) => {
      const hay = String(content).slice(0, 8192).toLowerCase();
      return terms.some((term) => hay.includes(term));
    },
  };
}
