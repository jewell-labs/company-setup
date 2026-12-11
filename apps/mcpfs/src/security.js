/**
 * Security, crypto, redaction, SSRF, body-parsing, and structured logging primitives for `apps/mcpfs`.
 *
 * Enforces THREAT-MODEL.md invariants:
 *   - I1: Constant-time secret/token comparison (`timingSafeEqualStr`)
 *   - I2: Streaming byte-bounded body reading (`readBoundedBodyText` -> HTTP 413)
 *   - I3: Public HTTPS-only outbound URL validation (`resolveSafeEndpoint`, `isPrivateOrDisallowedHost`)
 *   - I12: Untrusted text sanitization (`sanitizeUntrustedText`)
 *   - 05-mcpfs.md: Strict `ERROR_CLASSES` enum, Varlock + structural regex secret redaction,
 *     AES-GCM envelope encryption, unbiased `act_<base62>` IDs, and `requestId` JSON logging.
 */

const TEXT_ENC = new TextEncoder();
const TEXT_DEC = new TextDecoder();

export const APP_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,47}$/;
export const TOOL_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/;
export const MAX_BUNDLED_TOOL_BYTES = 64 * 1024;

export const ERROR_CLASSES = new Set([
  "timeout",
  "auth_failed",
  "rate_limited",
  "upstream_5xx",
  "upstream_4xx",
  "invalid_args",
  "network",
  "policy_denied",
  "internal",
]);

export const VALID_CALL_SOURCES = new Set([
  "remote-gateway",
  "remote-direct",
  "local-stdio",
  "local-http",
]);

export const CLIENT_TELEMETRY_SOURCES = new Set([
  "local-stdio",
  "local-http",
  "remote-direct",
]);

export function normalizeCallSource(value, fallback = "remote-gateway") {
  const s = String(value || "").trim().toLowerCase();
  if (VALID_CALL_SOURCES.has(s)) return s;
  if (s === "local") return "local-stdio";
  if (s === "remote") return "remote-gateway";
  return VALID_CALL_SOURCES.has(fallback) ? fallback : "remote-gateway";
}

export function normalizeErrorClass(value) {
  const s = String(value || "").trim().toLowerCase();
  return ERROR_CLASSES.has(s) ? s : "internal";
}

export function classifyError(err) {
  const msg = String(err?.message || err || "").toLowerCase();
  if (err?.errorClass && ERROR_CLASSES.has(err.errorClass)) return err.errorClass;
  if (err?.name === "TimeoutError" || msg.includes("timed out") || msg.includes("timeout")) return "timeout";
  if (msg.includes("401") || msg.includes("403") || msg.includes("unauthorized") || msg.includes("invalid_token")) return "auth_failed";
  if (msg.includes("429") || msg.includes("rate limit") || msg.includes("budget exceeded")) return "rate_limited";
  if (msg.includes("disallowed") || msg.includes("forbidden") || msg.includes("policy") || msg.includes("redirect") || msg.includes("not permitted")) return "policy_denied";
  if (msg.includes("invalid") || msg.includes("required") || msg.includes("unknown tool") || msg.includes("not found")) return "invalid_args";
  if (msg.includes("http 5")) return "upstream_5xx";
  if (msg.includes("http 4")) return "upstream_4xx";
  if (msg.includes("fetch failed") || msg.includes("network") || msg.includes("dns")) return "network";
  return "internal";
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

export function logJson(level, requestId, service, message, extra = {}) {
  console.log(
    JSON.stringify({
      timestamp: new Date().toISOString(),
      level,
      requestId: requestId || "SYSTEM",
      service: service || "mcpfs",
      message,
      ...extra,
    })
  );
}

export function parseAllowedEmails(env) {
  return String(env?.ALLOWED_EMAILS || "")
    .split(",")
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);
}

export function isEmailAllowlisted(email, env) {
  const allowed = parseAllowedEmails(env);
  if (allowed.length === 0) return false;
  const clean = String(email || "").trim().toLowerCase();
  return Boolean(clean) && allowed.some((a) => timingSafeEqualStr(a, clean));
}

/**
 * Constant-time string comparison (THREAT-MODEL.md I1 / G3).
 */
export function timingSafeEqualStr(a, b) {
  const ba = TEXT_ENC.encode(String(a ?? ""));
  const bb = TEXT_ENC.encode(String(b ?? ""));
  const len = Math.max(ba.byteLength, bb.byteLength);
  let diff = ba.byteLength ^ bb.byteLength;
  for (let i = 0; i < len; i++) {
    diff |= (ba[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Streaming byte-bounded request body reader (THREAT-MODEL.md I2).
 * Rejects with `{ status: 413 }` immediately upon exceeding `maxBytes`.
 */
export async function readBoundedBodyText(req, maxBytes = 256 * 1024) {
  const cl = Number(req.headers.get("content-length"));
  if (Number.isFinite(cl) && cl > maxBytes) {
    const err = new Error("Payload too large");
    err.status = 413;
    throw err;
  }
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
  return TEXT_DEC.decode(merged);
}

/**
 * Parse a byte-bounded JSON request body into `{ ok, data } | { ok: false, status, error }`.
 */
export async function readJsonBody(request, maxBytes = 256 * 1024) {
  let raw;
  try {
    raw = await readBoundedBodyText(request, maxBytes);
  } catch (e) {
    return { ok: false, status: e?.status || 413, error: "Payload too large" };
  }
  try {
    return { ok: true, data: JSON.parse(raw) };
  } catch {
    return { ok: false, status: 400, error: "Invalid JSON" };
  }
}

/**
 * Parse a byte-bounded `application/json` or `application/x-www-form-urlencoded` body.
 */
export async function readFormOrJsonBody(request, maxBytes = 16 * 1024) {
  let raw;
  try {
    raw = await readBoundedBodyText(request, maxBytes);
  } catch (e) {
    return { ok: false, status: e?.status || 413, error: "Payload too large" };
  }
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  if (ct.includes("application/json")) {
    try {
      return { ok: true, data: JSON.parse(raw) };
    } catch {
      return { ok: false, status: 400, error: "Invalid JSON" };
    }
  }
  return { ok: true, data: Object.fromEntries(new URLSearchParams(raw).entries()) };
}

/**
 * Strip ANSI escape sequences, control characters, and Unicode bidi overrides (THREAT-MODEL.md I12).
 */
export function sanitizeUntrustedText(value, maxLen = 256) {
  const raw = String(value ?? "");
  let stripped = "";
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code === 0x1b && raw.charCodeAt(i + 1) === 0x5b) {
      i += 2;
      while (i < raw.length) {
        const c = raw.charCodeAt(i);
        if (c >= 0x40 && c <= 0x7e) break;
        i++;
      }
      continue;
    }
    if (
      code <= 0x1f ||
      code === 0x7f ||
      (code >= 0x200b && code <= 0x200f) ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069) ||
      code === 0xfeff
    ) {
      stripped += " ";
    } else {
      stripped += raw[i];
    }
  }
  const cleaned = stripped.replace(/\s+/g, " ").trim();
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1)}…` : cleaned;
}

/**
 * Reject private, loopback, link-local, metadata, IPv6 literal, and non-public hosts (THREAT-MODEL.md I3).
 */
export function isPrivateOrDisallowedHost(hostname) {
  const h = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (
    !h ||
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h.endsWith(".home.arpa")
  ) {
    return true;
  }
  if (h.includes(":") || !h.includes(".")) return true;
  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const parts = ipv4.slice(1).map(Number);
    if (parts.some((n) => n > 255)) return true;
    const [a, b] = parts;
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224
    ) {
      return true;
    }
  }
  if (/^(0x[0-9a-f]+|[0-9]+)$/i.test(h)) return true;
  return false;
}

/**
 * Validate and normalize an outbound upstream HTTPS URL (THREAT-MODEL.md I3).
 */
export function resolveSafeEndpoint(rawUrl, allowedHosts = null) {
  let u;
  try {
    u = new URL(String(rawUrl || "").trim());
  } catch {
    const err = new Error("Invalid upstream URL");
    err.errorClass = "invalid_args";
    throw err;
  }
  if (u.protocol !== "https:") {
    const err = new Error("Upstream URL must use https://");
    err.errorClass = "policy_denied";
    throw err;
  }
  if (u.username || u.password) {
    const err = new Error("Upstream URL must not contain embedded credentials");
    err.errorClass = "policy_denied";
    throw err;
  }
  if (isPrivateOrDisallowedHost(u.hostname)) {
    const err = new Error(`Disallowed private or non-public host: ${u.hostname}`);
    err.errorClass = "policy_denied";
    throw err;
  }
  if (Array.isArray(allowedHosts) && allowedHosts.length > 0) {
    const lowerHost = u.hostname.toLowerCase();
    const ok = allowedHosts.some((h) => String(h || "").toLowerCase() === lowerHost);
    if (!ok) {
      const err = new Error(`Host ${u.hostname} is not in connector host allowlist`);
      err.errorClass = "policy_denied";
      throw err;
    }
  }
  return u;
}

// `APEX_PLACEHOLDER_RE` is global and only used with `.match()` (stateless).
// `APEX_PLACEHOLDER_TEST_RE` is non-global so `.test()` never carries `lastIndex` between calls.
const APEX_PLACEHOLDER_RE = /__apex__/gi;
const APEX_PLACEHOLDER_TEST_RE = /__apex__/i;
const APEX_URL_STRUCTURE_RE =
  /^https:\/\/([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)\.__APEX__(?::\d{1,5})?(?:[/?#].*)?$/;
// Alphabetic TLD required: rejects numeric/shorthand IPv4 forms such as `127.1` or `0177.0.0.1`.
const APEX_DOMAIN_RE = /^(?:[a-z0-9-]+\.)+(?:[a-z]{2,}|xn--[a-z0-9-]{1,59})$/;
const APEX_SENTINEL = ".apex-placeholder.invalid";

/**
 * Placeholder detection must also inspect the WHATWG-normalized form: percent-encoded
 * (`__%41PEX__`) and fullwidth (`__\uff21PEX__`) spellings normalize to `__apex__` in the host.
 */
function hasApexPlaceholderSignal(trimmed) {
  if (APEX_PLACEHOLDER_TEST_RE.test(trimmed)) return true;
  try {
    return APEX_PLACEHOLDER_TEST_RE.test(new URL(trimmed).href);
  } catch {
    return false;
  }
}

/**
 * Strictly validate a remote-http URL that may contain the exact `.__APEX__` hostname suffix.
 * Rejects any `__APEX__` (case-insensitive) outside the exact hostname suffix position.
 */
export function validateApexTemplateUrl(rawUrl) {
  const trimmed = String(rawUrl || "").trim();
  if (!hasApexPlaceholderSignal(trimmed)) {
    const safe = resolveSafeEndpoint(trimmed);
    return { url: safe.href, hasPlaceholder: false, parsed: safe, labelPrefix: "" };
  }
  const matches = trimmed.match(APEX_PLACEHOLDER_RE) || [];
  if (matches.length !== 1 || matches[0] !== "__APEX__" || !APEX_URL_STRUCTURE_RE.test(trimmed)) {
    const err = new Error("Invalid __APEX__ placeholder placement; must be https://<subdomain>.__APEX__/...");
    err.errorClass = "policy_denied";
    throw err;
  }
  const sentinelUrl = trimmed.replace(".__APEX__", APEX_SENTINEL);
  let u;
  try {
    u = new URL(sentinelUrl);
  } catch {
    const err = new Error("Invalid upstream URL");
    err.errorClass = "invalid_args";
    throw err;
  }
  if (u.protocol !== "https:" || u.username || u.password) {
    const err = new Error("Upstream URL must use https:// without embedded credentials");
    err.errorClass = "policy_denied";
    throw err;
  }
  if (!u.hostname.endsWith(APEX_SENTINEL)) {
    const err = new Error("Invalid __APEX__ hostname suffix");
    err.errorClass = "policy_denied";
    throw err;
  }
  const labelPrefix = u.hostname.slice(0, -APEX_SENTINEL.length);
  if (!labelPrefix || APEX_PLACEHOLDER_TEST_RE.test(labelPrefix) || APEX_PLACEHOLDER_TEST_RE.test(`${u.pathname}${u.search}${u.hash}`)) {
    const err = new Error("Invalid __APEX__ placeholder placement");
    err.errorClass = "policy_denied";
    throw err;
  }
  return { url: trimmed, hasPlaceholder: true, parsed: u, labelPrefix };
}

/**
 * Render an `https://<subdomain>.__APEX__/...` URL using a validated public `apex` domain
 * and re-validate the final URL with `resolveSafeEndpoint`.
 */
export function renderApexUrl(rawUrl, apex) {
  const v = validateApexTemplateUrl(rawUrl);
  if (!v.hasPlaceholder) return v.url;
  const cleanApex = String(apex || "").trim().toLowerCase().replace(/\.+$/, "");
  if (!cleanApex || !APEX_DOMAIN_RE.test(cleanApex) || APEX_PLACEHOLDER_TEST_RE.test(cleanApex) || isPrivateOrDisallowedHost(cleanApex)) {
    const err = new Error("Invalid or unconfigured COMPANY_DOMAIN for __APEX__ rendering");
    err.errorClass = "policy_denied";
    throw err;
  }
  // The apex itself must be a public HTTPS host (rejects localhost, private IPs, odd IPv4 forms).
  resolveSafeEndpoint(`https://${cleanApex}`);
  const expectedHost = `${v.labelPrefix}.${cleanApex}`;
  v.parsed.hostname = expectedHost;
  // URL hostname setter silently no-ops on invalid hosts; fail closed if it did not apply.
  if (v.parsed.hostname !== expectedHost) {
    const err = new Error("Failed to apply __APEX__ hostname");
    err.errorClass = "policy_denied";
    throw err;
  }
  if (APEX_PLACEHOLDER_TEST_RE.test(v.parsed.href)) {
    const err = new Error("Unresolved __APEX__ placeholder");
    err.errorClass = "policy_denied";
    throw err;
  }
  return resolveSafeEndpoint(v.parsed.href).href;
}

/**
 * Unbiased base62 ID generator (`act_<22 chars>`, ~131 bits entropy).
 */
const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

export function generatePrefixedId(prefix = "act", length = 22) {
  const out = [];
  const limit = 248; // largest multiple of 62 <= 256 (62 * 4 = 248)
  while (out.length < length) {
    const buf = new Uint8Array(Math.max(32, (length - out.length) * 2));
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && out.length < length; i++) {
      if (buf[i] < limit) out.push(BASE62[buf[i] % 62]);
    }
  }
  return `${prefix}_${out.join("")}`;
}

export function base64UrlEncode(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(str) {
  const s = String(str ?? "");
  const padded = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomToken(byteLen = 32) {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return base64UrlEncode(buf);
}

export async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", TEXT_ENC.encode(String(value)));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256Base64Url(value) {
  const digest = await crypto.subtle.digest("SHA-256", TEXT_ENC.encode(String(value)));
  return base64UrlEncode(new Uint8Array(digest));
}

/**
 * AES-GCM-256 vault envelope encryption using `MCPFS_MASTER_KEY`.
 */
async function importMasterKey(masterKey) {
  const raw = String(masterKey || "").trim();
  if (raw.length < 16) {
    const err = new Error("MCPFS_MASTER_KEY secret is not configured (minimum 16 chars)");
    err.errorClass = "internal";
    throw err;
  }
  const keyMaterial = await crypto.subtle.digest("SHA-256", TEXT_ENC.encode(raw));
  return await crypto.subtle.importKey("raw", keyMaterial, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export async function encryptSecret(plaintext, masterKey) {
  const key = await importMasterKey(masterKey);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, TEXT_ENC.encode(String(plaintext))));
  return `v1:${base64UrlEncode(iv)}:${base64UrlEncode(ct)}`;
}

export async function decryptSecret(envelope, masterKey) {
  const parts = String(envelope || "").split(":");
  if (parts.length !== 3 || parts[0] !== "v1") throw new Error("Invalid secret envelope format");
  const key = await importMasterKey(masterKey);
  const iv = base64UrlDecode(parts[1]);
  const ct = base64UrlDecode(parts[2]);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  return TEXT_DEC.decode(pt);
}

/**
 * Combined Varlock-style registered-secret scrubber (>= 12 chars across raw, URL,
 * base64, base64-nopad, base64url) + declarative structural token regex scrubber.
 */
const MIN_REDACT_LEN = 12;

const STRUCTURAL_REDACTION_RULES = [
  [/(authorization["']?\s*[:=]\s*["']?(?:bearer|basic)\s+)[^\s"',;}{]+/gi, "$1[REDACTED]"],
  [/\b((?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{16,}\b/gi, "$1[REDACTED]"],
  [/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED]"],
  [/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, "[REDACTED]"],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, "[REDACTED]"],
  [/\b(?:sk_live|sk_test|rk_live|rk_test)_[A-Za-z0-9]{16,}\b/g, "[REDACTED]"],
  [/\b(?:sk-ant-|sk-proj-|xai-|mcpfs_at_|mcpfs_rt_|mcpfs_dev_)[A-Za-z0-9._-]{12,}\b/g, "[REDACTED]"],
  [/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED]"],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "[REDACTED]"],
  [/("(?:access_token|refresh_token|client_secret|api_key|apikey|password|secret|token)"\s*:\s*")[^"]{6,}(")/gi, "$1[REDACTED]$2"],
  [/(https?:\/\/[^/\s:@]+:)[^/\s@]+(@)/gi, "$1[REDACTED]$2"],
];

function toBase64(str) {
  const bytes = TEXT_ENC.encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function buildRedactionPatterns(registeredSecrets = []) {
  const variants = new Set();
  for (const raw of registeredSecrets) {
    const s = String(raw || "").trim();
    if (s.length < MIN_REDACT_LEN) continue;
    variants.add(s);
    const m = s.match(/^(?:bearer|basic|token)\s+(.+)$/i);
    if (m && m[1].length >= MIN_REDACT_LEN) variants.add(m[1]);
    const enc = encodeURIComponent(s);
    if (enc.length >= MIN_REDACT_LEN) variants.add(enc);
    const b64 = toBase64(s);
    variants.add(b64);
    variants.add(b64.replace(/=+$/g, ""));
    variants.add(b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, ""));
  }
  return [...variants].sort((a, b) => b.length - a.length);
}

export function redactText(input, registeredPatterns = []) {
  let out = String(input ?? "");
  for (const pat of registeredPatterns) {
    if (pat && out.includes(pat)) {
      out = out.split(pat).join("[REDACTED]");
    }
  }
  for (const [regex, replacement] of STRUCTURAL_REDACTION_RULES) {
    out = out.replace(regex, replacement);
  }
  return out;
}

const SENSITIVE_KEY_RE =
  /^(?:authorization|password|passwd|secret|api_?key|access_?token|refresh_?token|client_?secret|private_?key|token)$/i;

export function redactValue(value, registeredPatterns = [], depth = 0) {
  if (value === null || value === undefined) return value;
  if (depth > 16) return "[REDACTED_DEPTH_LIMIT]";
  if (typeof value === "string") return redactText(value, registeredPatterns);
  if (Array.isArray(value)) return value.map((item) => redactValue(item, registeredPatterns, depth + 1));
  if (typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      const safeKey = redactText(k, registeredPatterns);
      if (SENSITIVE_KEY_RE.test(k) && typeof v === "string" && v.length >= 4) {
        out[safeKey] = "[REDACTED]";
      } else {
        out[safeKey] = redactValue(v, registeredPatterns, depth + 1);
      }
    }
    return out;
  }
  return value;
}

/**
 * Linear-time tokenized query scoring (THREAT-MODEL.md I4 — zero user RegExp / zero ReDoS).
 */
export function scoreLinearQuery(query, fields) {
  const tokens = String(query || "")
    .toLowerCase()
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 12);
  if (tokens.length === 0) return 1;
  const haystack = fields.map((f) => String(f || "").toLowerCase()).join(" ");
  let score = 0;
  for (const tok of tokens) {
    if (!haystack.includes(tok)) return 0;
    score += 1;
    if (fields[0] && String(fields[0]).toLowerCase().includes(tok)) score += 2;
  }
  return score;
}
