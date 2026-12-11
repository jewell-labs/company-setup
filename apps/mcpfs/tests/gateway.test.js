import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  buildRedactionPatterns,
  decryptSecret,
  encryptSecret,
  generatePrefixedId,
  isPrivateOrDisallowedHost,
  redactText,
  redactValue,
  renderApexUrl,
  resolveSafeEndpoint,
  sanitizeUntrustedText,
  scoreLinearQuery,
  sha256Base64Url,
  timingSafeEqualStr,
  validateApexTemplateUrl,
} from "../src/security.js";
import { validateApexTemplateUrl as cliValidateApexTemplateUrl } from "../client/mcpfs-cli.js";
import { verifyCloudflareAccessJwt } from "../src/oauth.js";

const APP_DIR = resolve(import.meta.dir, "..");
const TEST_PORT = 18842;
const BASE_URL = `http://127.0.0.1:${TEST_PORT}`;

// ---------------------------------------------------------------------------
// 1. High-Signal Security & Invariant Tests (THREAT-MODEL.md I1-I4, I12, 05-mcpfs)
// ---------------------------------------------------------------------------

describe("security primitives & invariants", () => {
  test("constant-time string comparison", () => {
    expect(timingSafeEqualStr("secret-abc", "secret-abc")).toBe(true);
    expect(timingSafeEqualStr("secret-abc", "secret-abd")).toBe(false);
    expect(timingSafeEqualStr("short", "much-longer-string")).toBe(false);
  });

  test("SSRF & private host rejection (I3)", () => {
    const blocked = [
      "http://example.org/mcp",
      "https://user:pass@example.com/mcp",
      "https://localhost/mcp",
      "https://127.0.0.1/mcp",
      "https://169.254.169.254/latest/meta-data",
      "https://10.0.0.5/mcp",
      "https://172.16.0.1/mcp",
      "https://192.168.1.1/mcp",
      "https://100.64.0.1/mcp",
      "https://[::1]/mcp",
      "https://foo.internal/mcp",
    ];
    for (const u of blocked) {
      expect(() => resolveSafeEndpoint(u)).toThrow();
    }
    expect(isPrivateOrDisallowedHost("2130706433")).toBe(true);
    expect(resolveSafeEndpoint("https://api.github.com/graphql", ["api.github.com"]).hostname).toBe("api.github.com");
    expect(() => resolveSafeEndpoint("https://evil.example.org/steal", ["api.github.com"])).toThrow();
  });

  test("AES-GCM vault encryption roundtrip & tamper rejection", async () => {
    const masterKey = "test-master-key-at-least-32-chars-long";
    const env1 = await encryptSecret("top-secret-oauth-token-999", masterKey);
    const env2 = await encryptSecret("top-secret-oauth-token-999", masterKey);
    expect(env1).not.toBe(env2); // fresh random IV every time
    expect(await decryptSecret(env1, masterKey)).toBe("top-secret-oauth-token-999");
    await expect(decryptSecret(env1, "wrong-master-key-at-least-32-chars")).rejects.toThrow();
  });

  test("15-case secret redaction (Varlock >=12-char expansion + structural regex)", () => {
    const registered = ["sup3r-s3cret-val+123/==", "short11chr!"];
    const pats = buildRedactionPatterns(registered);
    const b64 = btoa("sup3r-s3cret-val+123/==");
    const b64NoPad = b64.replace(/=+$/g, "");
    const b64Url = b64NoPad.replace(/\+/g, "-").replace(/\//g, "_");
    const urlEnc = encodeURIComponent("sup3r-s3cret-val+123/==");

    const synthGhPat = ["ghp", "1234567890abcdefghij1234567890"].join("_");
    const synthStripe = ["sk", "live", "abcdefghijklmnop123456"].join("_");
    const synthAnthropic = ["sk", "ant", "api03", "abcdefghijklmnop123456"].join("-");
    const synthAws = ["AKIA", "IOSFODNN7EXAMPLE"].join("");

    const cases = [
      ["raw registered", `leak=${registered[0]}`, registered[0]],
      ["url-encoded registered", `q=${urlEnc}`, urlEnc],
      ["base64 registered", `b=${b64}`, b64],
      ["base64-nopad registered", `b=${b64NoPad}`, b64NoPad],
      ["base64url registered", `b=${b64Url}`, b64Url],
      ["Bearer header", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef1234567890", "abcdef1234567890"],
      ["Basic header", "Authorization: Basic dXNlcjpwYXNzd29yZDEyMzQ1Njc4OTA=", "dXNlcjpwYXNzd29yZDEyMzQ1Njc4OTA="],
      ["JWT", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"],
      ["GitHub PAT", synthGhPat, synthGhPat],
      ["Stripe live key", synthStripe, synthStripe],
      ["Anthropic key", synthAnthropic, synthAnthropic],
      ["mcpfs access token", "mcpfs_at_abcdefghijklmnopqrstuvwxyz0123", "mcpfs_at_abcdefghijklmnopqrstuvwxyz0123"],
      ["AWS key", synthAws, synthAws],
      ["JSON access_token", '{"access_token":"secret_json_val_999"}', "secret_json_val_999"],
      ["URL creds", "https://alice:superpass123@example.org/db", "superpass123"],
    ];

    for (const [label, input, leaked] of cases) {
      const scrubbed = redactText(input, pats);
      expect(scrubbed, `failed case: ${label}`).not.toContain(leaked);
      expect(scrubbed, `expected [REDACTED] for ${label}`).toContain("[REDACTED]");
    }
    // Short (<12 char) non-structural strings must not be over-redacted
    expect(redactText("short11chr!", pats)).toBe("short11chr!");

    // Structured object redaction: keys, sensitive field names, and depth > 16 fail-closed
    let deep = { leaf: registered[0] };
    for (let i = 0; i < 20; i++) deep = { nested: deep };
    const scrubbedObj = redactValue(
      { [registered[0]]: "val", api_key: "opaque-upstream-secret", deep },
      pats
    );
    expect(Object.keys(scrubbedObj)).toContain("[REDACTED]");
    expect(scrubbedObj.api_key).toBe("[REDACTED]");
    expect(JSON.stringify(scrubbedObj)).not.toContain(registered[0]);
    expect(JSON.stringify(scrubbedObj)).toContain("[REDACTED_DEPTH_LIMIT]");
  });

  test("Cloudflare Access JWT RS256 cryptographic verification rejects forged/expired/wrong-aud tokens", async () => {
    const kp = await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true,
      ["sign", "verify"]
    );
    const pubJwk = { ...(await crypto.subtle.exportKey("jwk", kp.publicKey)), kid: "test-kid-1", alg: "RS256" };
    const b64u = (obj) => {
      const bytes = obj instanceof Uint8Array ? obj : new TextEncoder().encode(JSON.stringify(obj));
      let bin = "";
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    };
    async function signJwt(payload, kid = "test-kid-1") {
      const head = b64u({ alg: "RS256", kid });
      const body = b64u(payload);
      const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", kp.privateKey, new TextEncoder().encode(`${head}.${body}`));
      return `${head}.${body}.${b64u(new Uint8Array(sig))}`;
    }

    const now = Math.floor(Date.now() / 1000);
    const goodJwt = await signJwt({
      email: "alice@acme.example",
      aud: ["aud-tag-123"],
      iss: "https://acme.cloudflareaccess.com",
      exp: now + 300,
    });
    const ok = await verifyCloudflareAccessJwt(goodJwt, {
      teamDomain: "acme.cloudflareaccess.com",
      expectedAud: "aud-tag-123",
      jwksOverride: [pubJwk],
    });
    expect(ok.ok).toBe(true);
    expect(ok.email).toBe("alice@acme.example");

    // Wrong audience fails closed
    const badAud = await verifyCloudflareAccessJwt(goodJwt, {
      teamDomain: "acme.cloudflareaccess.com",
      expectedAud: "wrong-aud",
      jwksOverride: [pubJwk],
    });
    expect(badAud.ok).toBe(false);

    // Tampered payload fails signature check
    const parts = goodJwt.split(".");
    const forgedPayload = b64u({
      email: "admin@acme.example",
      aud: ["aud-tag-123"],
      iss: "https://acme.cloudflareaccess.com",
      exp: now + 300,
    });
    const forged = await verifyCloudflareAccessJwt(`${parts[0]}.${forgedPayload}.${parts[2]}`, {
      teamDomain: "acme.cloudflareaccess.com",
      expectedAud: "aud-tag-123",
      jwksOverride: [pubJwk],
    });
    expect(forged.ok).toBe(false);
    expect(forged.reason).toBe("jwt_signature_invalid");
  });

  test("untrusted text sanitization (I12) & linear-time search (I4)", () => {
    const dirty = "\x1b[31mEvil\x1b[0m\u202e\n\tTool\u200b   Name";
    expect(sanitizeUntrustedText(dirty, 50)).toBe("Evil Tool Name");
    expect(scoreLinearQuery("billing invoice", ["billing.get_invoice", "Fetch invoice PDF"])).toBeGreaterThan(0);
    expect(scoreLinearQuery("(a+)+$", ["billing.get_invoice", "Fetch invoice PDF"])).toBe(0);
    expect(generatePrefixedId("act", 22)).toMatch(/^act_[0-9A-Za-z]{22}$/);
  });

  test("strict __APEX__ template URL validation & rendering blocks host/path/cred injection (Worker & CLI parity)", () => {
    expect(renderApexUrl("https://bench.__APEX__/mcp", "acme.example")).toBe("https://bench.acme.example/mcp");
    expect(renderApexUrl("https://api.v2.__APEX__/mcp?x=1", "ACME.EXAMPLE")).toBe("https://api.v2.acme.example/mcp?x=1");
    expect(cliValidateApexTemplateUrl("https://bench.__APEX__/mcp").url).toBe("https://bench.__APEX__/mcp");

    const badUrls = [
      "https://bench.__APEX__.evil.example.com/mcp",
      "https://__APEX__@example.com/mcp",
      "https://evil.example.com/__APEX__",
      "http://bench.__APEX__/mcp",
      "https://__APEX__evil.example.com/mcp",
      "https://bench.__apex__/mcp",
      "https://bench.__APEX__/mcp?q=__apex__",
      "https://user:pass@bench.__APEX__/mcp",
      "https://__APEX__/mcp",
    ];
    for (const u of badUrls) {
      expect(() => validateApexTemplateUrl(u), `worker should reject ${u}`).toThrow();
      expect(() => cliValidateApexTemplateUrl(u), `cli should reject ${u}`).toThrow();
      expect(() => renderApexUrl(u, "acme.example"), `render should reject ${u}`).toThrow();
    }

    for (const badApex of ["", "localhost", "127.0.0.1", "foo.internal", "__APEX__.com", "127.1", "10.1", "0177.0.0.1"]) {
      expect(() => renderApexUrl("https://bench.__APEX__/mcp", badApex), `bad apex ${badApex}`).toThrow();
    }
  });

  test("__APEX__ placeholder cannot hide behind percent-encoding or fullwidth Unicode (Worker & CLI parity)", () => {
    const evasions = [
      "https://bench.__%41PEX__/mcp",
      "https://bench.%5f%5fAPEX%5f%5f/mcp",
      "https://bench.__\uff21PEX__/mcp",
      "https://bench.__APE%58__/mcp",
    ];
    for (const u of evasions) {
      expect(() => validateApexTemplateUrl(u), `worker should reject ${u}`).toThrow();
      expect(() => cliValidateApexTemplateUrl(u), `cli should reject ${u}`).toThrow();
      expect(() => renderApexUrl(u, "acme.example"), `render should reject ${u}`).toThrow();
    }
  });

  test("CLI rejects private/loopback/metadata upstream hosts for plain URLs (Worker parity)", () => {
    for (const u of [
      "https://127.0.0.1/mcp",
      "https://127.1/mcp",
      "https://localhost/mcp",
      "https://169.254.169.254/latest/meta-data/",
      "https://[::1]/mcp",
      "https://intranet/mcp",
      "https://metadata.google.internal/mcp",
    ]) {
      expect(() => cliValidateApexTemplateUrl(u), `cli should reject ${u}`).toThrow();
      expect(() => resolveSafeEndpoint(u), `worker should reject ${u}`).toThrow();
    }
    expect(cliValidateApexTemplateUrl("https://api.github.com/mcp").url).toBe("https://api.github.com/mcp");
  });

  test("__APEX__ rendering is stateless across calls and rejects numeric/shorthand apex hosts", () => {
    // Repeated .test() on a global regex used to alternate results via lastIndex.
    for (let i = 0; i < 4; i++) {
      expect(renderApexUrl("https://bench.__APEX__/mcp", "acme.example")).toBe("https://bench.acme.example/mcp");
    }
    for (const badApex of ["127.1", "10.1", "0177.0.0.1", "2130706433"]) {
      expect(() => renderApexUrl("https://bench.__APEX__/mcp", badApex), `bad apex ${badApex}`).toThrow();
    }
  });
});

// ---------------------------------------------------------------------------
// 2. Real-Runtime Cloudflare `workerd` E2E Tests (`wrangler dev`)
// ---------------------------------------------------------------------------

describe("central mcpfs gateway real-runtime E2E (wrangler dev)", () => {
  let wranglerProc;
  let persistDir;

  beforeAll(async () => {
    persistDir = mkdtempSync(join(tmpdir(), "mcpfs-wrangler-state-"));
    wranglerProc = Bun.spawn(
      [
        "bunx",
        "wrangler",
        "dev",
        "--port",
        String(TEST_PORT),
        "--inspector-port",
        "0",
        "--ip",
        "127.0.0.1",
        "--persist-to",
        persistDir,
        "--var",
        "ALLOWED_EMAILS:alice@acme.example",
        "--var",
        "ALLOW_DEV_OAUTH_BYPASS:true",
        "--var",
        "MCPFS_MASTER_KEY:test-master-key-for-wrangler-dev-only-0123456789",
      ],
      { cwd: APP_DIR, stdout: "pipe", stderr: "pipe" }
    );

    let ready = false;
    for (let i = 0; i < 80; i++) {
      try {
        const r = await fetch(`${BASE_URL}/health`, { headers: { "X-Request-Id": "boot-probe" } });
        if (r.ok) {
          ready = true;
          break;
        }
      } catch {}
      await Bun.sleep(150);
    }
    if (!ready) throw new Error("wrangler dev failed to become ready on port " + TEST_PORT);
  }, 20000);

  afterAll(() => {
    try { wranglerProc?.kill(); } catch {}
    if (persistDir) rmSync(persistDir, { recursive: true, force: true });
  });

  async function doOAuthLogin(machineName = "mac-studio", scope = "") {
    const verifier = "v".repeat(48) + Math.random().toString(36).slice(2, 10);
    const challenge = await sha256Base64Url(verifier);
    const redirectUri = "http://127.0.0.1:43210/callback";

    // Step 1: GET /oauth/authorize consent page (with allowed operator email)
    const scopeParam = scope ? `&scope=${encodeURIComponent(scope)}` : "";
    const authUrl = `${BASE_URL}/oauth/authorize?response_type=code&client_id=mcpfs-cli&redirect_uri=${encodeURIComponent(redirectUri)}&state=st-1&code_challenge=${challenge}&code_challenge_method=S256&machine_name=${encodeURIComponent(machineName)}${scopeParam}`;
    const getResp = await fetch(authUrl, {
      headers: {
        "X-Dev-Auth-Email": "alice@acme.example",
        Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Sec-Fetch-Mode": "navigate",
      },
    });
    expect(getResp.status).toBe(200);
    expect(getResp.headers.get("content-security-policy")).toContain("form-action 'self' http://127.0.0.1:43210");
    const html = await getResp.text();
    const csrfMatch = html.match(/name="csrf_token" value="([^"]+)"/);
    expect(csrfMatch).not.toBeNull();
    if (scope.includes("catalog:write")) {
      expect(html).toContain("Requested permission: publish child-app catalog");
      expect(html).toContain("catalog:write");
    }

    // Step 2: POST /oauth/authorize -> 302 with single-use auth code
    const formParams = new URLSearchParams({
      csrf_token: csrfMatch[1],
      client_id: "mcpfs-cli",
      redirect_uri: redirectUri,
      state: "st-1",
      code_challenge: challenge,
      machine_name: machineName,
    });
    if (scope) formParams.set("scope", scope);
    const postResp = await fetch(`${BASE_URL}/oauth/authorize`, {
      method: "POST",
      redirect: "manual",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Dev-Auth-Email": "alice@acme.example",
      },
      body: formParams,
    });
    expect(postResp.status).toBe(302);
    const loc = new URL(postResp.headers.get("location"));
    const code = loc.searchParams.get("code");
    expect(code).toBeTruthy();
    expect(loc.searchParams.get("iss")).toBe(BASE_URL);

    // Step 3: POST /oauth/token with PKCE code_verifier
    const tokResp = await fetch(`${BASE_URL}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      }),
    });
    expect(tokResp.status).toBe(200);
    return await tokResp.json();
  }

  test("GET /health SemVer + X-Request-Id + SPA routes (02-cloudflare-cd.md)", async () => {
    const r = await fetch(`${BASE_URL}/health`, { headers: { "X-Request-Id": "req-health-1" } });
    expect(r.status).toBe(200);
    expect(r.headers.get("x-request-id")).toBe("req-health-1");
    expect(await r.json()).toEqual({ ok: true, name: "acme-mcpfs", version: "0.1.0", commit: "dev" });

    const spaRoot = await fetch(`${BASE_URL}/`);
    expect(spaRoot.status).toBe(200);
    expect(await spaRoot.text()).toContain("mcpfs Central Gateway");

    const spaFallback = await fetch(`${BASE_URL}/activity/live`);
    expect(spaFallback.status).toBe(200);
    expect(await spaFallback.text()).toContain("mcpfs Central Gateway");
  });

  test("MCP 2026-07-28 OAuth discovery (PRM, AS iss support, 401 WWW-Authenticate)", async () => {
    for (const path of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]) {
      const prmResp = await fetch(`${BASE_URL}${path}`, { headers: { "X-Request-Id": "req-prm-1" } });
      expect(prmResp.status).toBe(200);
      expect(prmResp.headers.get("x-request-id")).toBe("req-prm-1");
      expect(await prmResp.json()).toEqual({
        resource: `${BASE_URL}/mcp`,
        authorization_servers: [BASE_URL],
        bearer_methods_supported: ["header"],
      });
    }

    const asResp = await fetch(`${BASE_URL}/.well-known/oauth-authorization-server`);
    expect(asResp.status).toBe(200);
    const asMeta = await asResp.json();
    expect(asMeta.issuer).toBe(BASE_URL);
    expect(asMeta.scopes_supported).toEqual(["catalog:write"]);
    expect(asMeta.authorization_response_iss_parameter_supported).toBe(true);

    const unauthMcp = await fetch(`${BASE_URL}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Request-Id": "req-unauth-1" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
    });
    expect(unauthMcp.status).toBe(401);
    expect(unauthMcp.headers.get("x-request-id")).toBe("req-unauth-1");
    expect(unauthMcp.headers.get("www-authenticate")).toBe(
      `Bearer resource_metadata="${BASE_URL}/.well-known/oauth-protected-resource"`
    );
  });

  test("OAuth 2.1 enforces verified JWT (rejects spoofed Cf-Access-Authenticated-User-Email), ALLOWED_EMAILS (I14), PKCE, and multi-rotation reuse revocation", async () => {
    // Raw spoofed Cf-Access-Authenticated-User-Email header without JWT MUST be rejected (401)
    const spoofed = await fetch(
      `${BASE_URL}/oauth/authorize?response_type=code&redirect_uri=${encodeURIComponent("http://127.0.0.1:43210/callback")}&code_challenge=${"a".repeat(44)}&code_challenge_method=S256`,
      { headers: { "Cf-Access-Authenticated-User-Email": "alice@acme.example" } }
    );
    expect(spoofed.status).toBe(401);

    // Unlisted email rejected (403)
    const denied = await fetch(
      `${BASE_URL}/oauth/authorize?response_type=code&redirect_uri=${encodeURIComponent("http://127.0.0.1:43210/callback")}&code_challenge=${"a".repeat(44)}&code_challenge_method=S256`,
      { headers: { "X-Dev-Auth-Email": "intruder@acme.example" } }
    );
    expect(denied.status).toBe(403);

    // Non-loopback redirect rejected
    const badRedir = await fetch(
      `${BASE_URL}/oauth/authorize?response_type=code&redirect_uri=${encodeURIComponent("https://evil.example.org/cb")}&code_challenge=${"a".repeat(44)}&code_challenge_method=S256`,
      { headers: { "X-Dev-Auth-Email": "alice@acme.example" } }
    );
    expect(badRedir.status).toBe(400);

    // Happy-path PKCE login + DOUBLE rotation (R1 -> R2 -> R3)
    const tok1 = await doOAuthLogin("rotation-mac");
    expect(tok1.access_token.startsWith("mcpfs_at_")).toBe(true);
    expect(tok1.refresh_token.startsWith("mcpfs_rt_")).toBe(true);

    const tok2 = await (
      await fetch(`${BASE_URL}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ grant_type: "refresh_token", refresh_token: tok1.refresh_token }),
      })
    ).json();
    expect(tok2.access_token).not.toBe(tok1.access_token);

    const tok3 = await (
      await fetch(`${BASE_URL}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ grant_type: "refresh_token", refresh_token: tok2.refresh_token }),
      })
    ).json();
    expect(tok3.access_token).not.toBe(tok2.access_token);

    // Reusing OLD R1 even AFTER two rotations revokes the entire machine family via refresh_token_history!
    const reuseResp = await fetch(`${BASE_URL}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_type: "refresh_token", refresh_token: tok1.refresh_token }),
    });
    expect(reuseResp.status).toBe(400);

    // Even the newest tok3 is now rejected with 401
    const afterRevoke = await fetch(`${BASE_URL}/api/apps`, {
      headers: { Authorization: `Bearer ${tok3.access_token}` },
    });
    expect(afterRevoke.status).toBe(401);
  });

  test("4-tool Code Mode, child-app sync (bundled-ts + collision rejection), zero-egress run_code, telemetry, WS & 1-click revoke", async () => {
    const session = await doOAuthLogin("studio-e2e");
    const authHeaders = {
      Authorization: `Bearer ${session.access_token}`,
      "Content-Type": "application/json",
      "X-MCPFS-Worker": "worker-e2e-1",
      "X-MCPFS-Repo": "company-setup",
    };

    // Streaming >256 KiB body -> HTTP 413 (I2)
    const big = JSON.stringify({ jsonrpc: "2.0", id: 99, method: "ping", params: { pad: "x".repeat(280 * 1024) } });
    const r413 = await fetch(`${BASE_URL}/mcp`, {
      method: "POST",
      headers: authHeaders,
      body: new ReadableStream({
        start(c) {
          c.enqueue(new TextEncoder().encode(big));
          c.close();
        },
      }),
    });
    expect(r413.status).toBe(413);

    // tools/list returns strictly 4 Code Mode tools
    const listResp = await fetch(`${BASE_URL}/mcp`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    const listJson = await listResp.json();
    expect(listJson.result.tools.map((t) => t.name)).toEqual([
      "search_tools",
      "describe_tool",
      "call_tool",
      "run_code",
    ]);

    const opHeaders = {
      "X-Dev-Auth-Email": "alice@acme.example",
      "Content-Type": "application/json",
    };

    // Machine Bearer tokens are strictly forbidden from mutating catalog or managing machines (403)
    const machineSyncBlocked = await fetch(`${BASE_URL}/api/apps/sync`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ app: "billing", tools: [] }),
    });
    expect(machineSyncBlocked.status).toBe(403);
    const machineListBlocked = await fetch(`${BASE_URL}/api/machines`, { headers: authHeaders });
    expect(machineListBlocked.status).toBe(403);

    // Non-JSON text/plain CSRF POST rejected with 415
    const csrfContentTypeBlocked = await fetch(`${BASE_URL}/api/apps/sync`, {
      method: "POST",
      headers: { "X-Dev-Auth-Email": "alice@acme.example", "Content-Type": "text/plain" },
      body: JSON.stringify({ app: "billing", tools: [] }),
    });
    expect(csrfContentTypeBlocked.status).toBe(415);

    // Intra-app collision rejected atomically (operator authorized)
    const dupSync = await fetch(`${BASE_URL}/api/apps/sync`, {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({
        app: "billing",
        tools: [
          { name: "calc", mode: "bundled-ts", bundled_source: "export default async () => 1;" },
          { name: "calc", mode: "bundled-ts", bundled_source: "export default async () => 2;" },
        ],
      }),
    });
    expect(dupSync.status).toBe(400);

    // Valid child-app sync with bundled-ts tool (operator authorized)
    const okSync = await fetch(`${BASE_URL}/api/apps/sync`, {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({
        app: "billing",
        tools: [
          {
            name: "sum_invoices",
            mode: "bundled-ts",
            description: "Sum invoice amounts in cents",
            inputSchema: { type: "object", properties: { items: { type: "array" } } },
            bundled_source: `export default async function(args) {
              const items = Array.isArray(args.items) ? args.items : [];
              return { total_cents: items.reduce((a, b) => a + Number(b || 0), 0), count: items.length };
            }`,
          },
        ],
      }),
    });
    expect(okSync.status).toBe(200);

    // Cross-origin WebSocket upgrade rejected with 403 (CSWSH protection)
    const badWs = await fetch(`${BASE_URL}/api/events`, {
      headers: {
        Authorization: `Bearer ${session.access_token}`,
        Upgrade: "websocket",
        Origin: "https://evil.example.com",
      },
    });
    expect(badWs.status).toBe(403);

    // Connect Hibernatable WebSocket to observe live call stream + ping/pong
    const ws = new WebSocket(`ws://127.0.0.1:${TEST_PORT}/api/events`, {
      headers: { Authorization: `Bearer ${session.access_token}` },
    });
    const wsMsgs = [];
    let pongSeen = false;
    let closeCode = 0;
    await new Promise((resolveOpen, rejectOpen) => {
      ws.addEventListener("open", () => {
        ws.send("ping");
        resolveOpen();
      });
      ws.addEventListener("error", rejectOpen);
      ws.addEventListener("message", (ev) => {
        if (ev.data === "pong") { pongSeen = true; return; }
        try { wsMsgs.push(JSON.parse(ev.data)); } catch {}
      });
      ws.addEventListener("close", (ev) => { closeCode = ev.code; });
    });

    // 1. Live search_tools finds billing.sum_invoices immediately
    const searchResp = await fetch(`${BASE_URL}/mcp`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "search_tools", arguments: { query: "invoice" } },
      }),
    });
    const searchJson = await searchResp.json();
    expect(searchJson.result.structuredContent.tools[0].full_name).toBe("billing.sum_invoices");

    // 2. run_code composes mcpfs.billing.sum_invoices() inside zero-egress Dynamic Worker
    const runResp = await fetch(`${BASE_URL}/mcp`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "run_code",
          arguments: {
            code: `
              console.log("computing total");
              const res = await mcpfs.billing.sum_invoices({ items: [100, 250, 50] });
              return { doubled: res.total_cents * 2, count: res.count };
            `,
          },
        },
      }),
    });
    const runJson = await runResp.json();
    expect(runJson.result.isError).toBe(false);
    expect(runJson.result.structuredContent.result).toEqual({ doubled: 800, count: 3 });
    expect(runJson.result.structuredContent.tool_calls).toBe(1);

    // 3. run_code strictly blocks outbound fetch() (globalOutbound: null)
    const egressResp = await fetch(`${BASE_URL}/mcp`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "run_code",
          arguments: { code: `await fetch("https://example.com"); return "escaped";` },
        },
      }),
    });
    const egressJson = await egressResp.json();
    expect(egressJson.result.isError).toBe(true);
    expect(egressJson.result.structuredContent.error_class).toBe("policy_denied");

    // 4. Local omlx-local telemetry batch ingest (including far-future timestamp that MUST be clamped)
    const farFutureTs = Date.now() + 365 * 24 * 3_600_000;
    const telResp = await fetch(`${BASE_URL}/api/telemetry/batch`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        events: [
          { request_id: "loc-1", app: "omlx-local", tool: "run_local_coder", source: "local-stdio", status: "ok", duration_ms: 42 },
          { request_id: "loc-2", ts: farFutureTs, app: "omlx-local", tool: "list_local_models", source: "remote-gateway", status: "ok", duration_ms: 8 },
          { request_id: "dir-1", app: "user-Cloudflare", tool: "whoami", source: "remote-direct", status: "ok", duration_ms: 95 },
        ],
      }),
    });
    expect(telResp.status).toBe(200);

    // Machine Bearer token cannot read org-wide stats or activity (403)
    expect((await fetch(`${BASE_URL}/api/stats?window_hours=24`, { headers: authHeaders })).status).toBe(403);
    expect((await fetch(`${BASE_URL}/api/activity?limit=10`, { headers: authHeaders })).status).toBe(403);

    // 5. Verify stats rollups (local_first_pct + total_calls) & activity feed (metadata-only, clamped ts, source filtering) as operator
    const stats = await (await fetch(`${BASE_URL}/api/stats?window_hours=24`, { headers: opHeaders })).json();
    expect(stats.total_calls).toBeGreaterThanOrEqual(6);
    // Spoofed remote-gateway on /api/telemetry/batch is clamped to local-stdio, so 2 local + 1 remote-direct
    expect(stats.local_calls).toBe(2);
    expect(stats.local_first_pct).toBeGreaterThan(0);

    const activity = await (await fetch(`${BASE_URL}/api/activity?limit=10`, { headers: opHeaders })).json();
    expect(activity.calls.length).toBeGreaterThanOrEqual(6);
    expect(activity.calls[0].id).toMatch(/^act_[0-9A-Za-z]{22}$/);
    expect("payload" in activity.calls[0]).toBe(false);
    expect(activity.calls.every((c) => c.ts <= Date.now() + 5 * 60_000)).toBe(true);

    const localOnly = await (await fetch(`${BASE_URL}/api/activity?source=local-stdio&limit=10`, { headers: opHeaders })).json();
    expect(localOnly.calls.length).toBe(2);
    expect(localOnly.calls.every((c) => c.source === "local-stdio")).toBe(true);

    const directOnly = await (await fetch(`${BASE_URL}/api/activity?source=remote-direct&limit=10`, { headers: opHeaders })).json();
    expect(directOnly.calls.length).toBe(1);
    expect(directOnly.calls[0].app).toBe("user-Cloudflare");

    // Confirm WS received pong + live call.recorded events
    await Bun.sleep(150);
    expect(pongSeen).toBe(true);
    expect(wsMsgs.some((m) => m.type === "call.recorded")).toBe(true);

    // 6. 1-click machine revocation closes WS with 4401 and rejects subsequent requests with 401
    const revokeResp = await fetch(`${BASE_URL}/api/machines/${session.machine_id}/revoke`, {
      method: "POST",
      headers: { "X-Dev-Auth-Email": "alice@acme.example", "Content-Type": "application/json" },
      body: "{}",
    });
    expect(revokeResp.status).toBe(200);
    await Bun.sleep(150);
    expect(closeCode).toBe(4401);

    const postRevoke = await fetch(`${BASE_URL}/api/apps`, { headers: authHeaders });
    expect(postRevoke.status).toBe(401);
  });

  test("OAuth catalog:write scope, refresh preservation, static admin token removal, and __APEX__ rendering", async () => {
    // (a) Unknown scope rejected with 400 invalid_scope on both GET and POST /oauth/authorize
    const badScopeResp = await fetch(
      `${BASE_URL}/oauth/authorize?response_type=code&redirect_uri=${encodeURIComponent("http://127.0.0.1:43210/callback")}&code_challenge=${"a".repeat(44)}&code_challenge_method=S256&scope=bogus`,
      { headers: { "X-Dev-Auth-Email": "alice@acme.example" } }
    );
    expect(badScopeResp.status).toBe(400);
    const badScopeJson = await badScopeResp.json();
    expect(badScopeJson.error).toBe("invalid_scope");

    const badPostScope = await fetch(`${BASE_URL}/oauth/authorize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Dev-Auth-Email": "alice@acme.example",
      },
      body: new URLSearchParams({
        csrf_token: "dummy",
        client_id: "mcpfs-cli",
        redirect_uri: "http://127.0.0.1:43210/callback",
        code_challenge: "a".repeat(44),
        scope: "bogus",
      }),
    });
    expect(badPostScope.status).toBe(400);
    expect((await badPostScope.json()).error).toBe("invalid_scope");

    // Scope tampering between GET consent (unscoped) and POST (catalog:write) rejected by CSRF scope binding
    const unscopedGetHtml = await (
      await fetch(
        `${BASE_URL}/oauth/authorize?response_type=code&redirect_uri=${encodeURIComponent("http://127.0.0.1:43210/callback")}&code_challenge=${"a".repeat(44)}&code_challenge_method=S256`,
        { headers: { "X-Dev-Auth-Email": "alice@acme.example" } }
      )
    ).text();
    const unscopedCsrf = unscopedGetHtml.match(/name="csrf_token" value="([^"]+)"/)[1];
    const tamperedPost = await fetch(`${BASE_URL}/oauth/authorize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Dev-Auth-Email": "alice@acme.example",
      },
      body: new URLSearchParams({
        csrf_token: unscopedCsrf,
        client_id: "mcpfs-cli",
        redirect_uri: "http://127.0.0.1:43210/callback",
        code_challenge: "a".repeat(44),
        scope: "catalog:write",
      }),
    });
    expect(tamperedPost.status).toBe(403);

    // (d) Static X-MCPFS-Admin-Token header does NOT authenticate
    const staticAdminResp = await fetch(`${BASE_URL}/api/apps/sync`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-MCPFS-Admin-Token": "any-static-token-value",
      },
      body: JSON.stringify({ app: "evals-bench", tools: [] }),
    });
    expect(staticAdminResp.status).toBe(401);

    // (c) Default login has empty scope (never granted by default) -> 403 mentioning catalog:write
    const unscopedTok = await doOAuthLogin("unscoped-mac");
    expect(unscopedTok.scope).toBe("");
    const unscopedSync = await fetch(`${BASE_URL}/api/apps/sync`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${unscopedTok.access_token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ app: "evals-bench", tools: [] }),
    });
    expect(unscopedSync.status).toBe(403);
    const unscopedErr = await unscopedSync.json();
    expect(unscopedErr.error).toContain("catalog:write");

    // (b) Login with scope=catalog:write -> token has scope "catalog:write" and sync succeeds
    // (f) remote-http url https://bench.__APEX__/mcp renders COMPANY_DOMAIN (acme.example)
    const scopedTok = await doOAuthLogin("scoped-mac", "catalog:write");
    expect(scopedTok.scope).toBe("catalog:write");
    const syncPayload = {
      app: "evals-bench",
      manifest: { $schema_version: "2.0", app: "evals-bench" },
      tools: [
        {
          name: "get_routing_summary",
          mode: "remote-http",
          endpoint_url: "https://bench.__APEX__/mcp",
          description: "Fetch routing summary",
          inputSchema: { type: "object", properties: {} },
        },
      ],
    };
    const scopedSync = await fetch(`${BASE_URL}/api/apps/sync`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${scopedTok.access_token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(syncPayload),
    });
    expect(scopedSync.status).toBe(200);

    // Verify __APEX__ was rendered to acme.example via describe_tool
    const descResp = await fetch(`${BASE_URL}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${scopedTok.access_token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: { name: "describe_tool", arguments: { name: "evals-bench.get_routing_summary" } },
      }),
    });
    expect(descResp.status).toBe(200);
    const descJson = await descResp.json();
    expect(descJson.result.structuredContent.endpoint_url).toBe("https://bench.acme.example/mcp");

    // (e) Refresh rotation preserves catalog:write scope
    const refreshedResp = await fetch(`${BASE_URL}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_type: "refresh_token", refresh_token: scopedTok.refresh_token }),
    });
    expect(refreshedResp.status).toBe(200);
    const refreshedTok = await refreshedResp.json();
    expect(refreshedTok.scope).toBe("catalog:write");

    const postRefreshSync = await fetch(`${BASE_URL}/api/apps/sync`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${refreshedTok.access_token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(syncPayload),
    });
    expect(postRefreshSync.status).toBe(200);

    // Non-operator machine with catalog:write CANNOT use prune_missing on /api/artifacts/sync (403, no apps deleted)
    const pruneBlocked = await fetch(`${BASE_URL}/api/artifacts/sync`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${refreshedTok.access_token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ snapshot: {}, prune_missing: true }),
    });
    expect(pruneBlocked.status).toBe(403);
    expect((await pruneBlocked.json()).error).toBe("Operator authorization required for prune_missing");

    const appsStillPresent = await (
      await fetch(`${BASE_URL}/api/apps`, { headers: { Authorization: `Bearer ${refreshedTok.access_token}` } })
    ).json();
    expect(appsStillPresent.apps.some((a) => a.app === "evals-bench")).toBe(true);

    // Same request without prune_missing succeeds for catalog:write machine
    const noPruneOk = await fetch(`${BASE_URL}/api/artifacts/sync`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${refreshedTok.access_token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ snapshot: {} }),
    });
    expect(noPruneOk.status).toBe(200);
  });
});
