#!/usr/bin/env bun
/**
 * Lean `mcpfs` operator CLI (pure Bun JS, zero dependencies, typed NDJSON output).
 *
 * Commands:
 *   login    [--gateway <url>] [--machine <name>] [--catalog-write] [--no-open]
 *            1-time manual browser OAuth 2.1 (PKCE S256) login -> writes 0600 oauth.json & starts broker
 *   broker   [--daemon]
 *            Start the local 0600 Unix socket auth broker (~/.agents/mcpfs/broker.sock)
 *   status   Show machine_id, gateway, broker health & expiry (never prints tokens)
 *   logout   Revoke machine session on gateway, stop broker, and remove oauth.json
 *   sync-app [--repo <dir>] [--gateway <url>] [--artifacts-dir <dir>] [--dry-run]
 *            Validate <repo>/.agents/mcpfs.json v2.0 + bundled-ts tools via fail-closed
 *            `-z` Git enumeration, symlink confinement (I11/I17), secret hygiene scan,
 *            atomic flat `<app>.<tool>` collision check, and sync to gateway / Artifacts
 */

import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, extname, join, resolve, sep } from "node:path";
import { probeBrokerHealth, spawnBrokerDetached, startBroker } from "./broker.js";
import {
  computePkceChallenge,
  defaultMachineName,
  emitEvent,
  ensureSafeMcpfsDir,
  generatePkceVerifier,
  getBrokerSocketPath,
  getMcpfsDir,
  getOAuthFilePath,
  isSocketPath,
  readOAuthState,
  resolveGatewayOrigin,
  writeOAuthStateAtomic,
} from "./common.js";
import { fetchBrokerHeaders } from "./headers-helper.js";

const APP_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,47}$/;
const TOOL_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/;
const MAX_BUNDLED_TOOL_BYTES = 64 * 1024;
// Mirrors apps/mcpfs/src/security.js (client bundle is standalone; keep in sync).
const APEX_PLACEHOLDER_RE = /__apex__/gi;
const APEX_PLACEHOLDER_TEST_RE = /__apex__/i;
const APEX_URL_STRUCTURE_RE =
  /^https:\/\/([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)\.__APEX__(?::\d{1,5})?(?:[/?#].*)?$/;
const APEX_SENTINEL = ".apex-placeholder.invalid";

// Port of src/security.js isPrivateOrDisallowedHost (client bundle is standalone).
function isPrivateOrDisallowedHost(hostname) {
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

function hasApexPlaceholderSignal(trimmed) {
  if (APEX_PLACEHOLDER_TEST_RE.test(trimmed)) return true;
  try {
    return APEX_PLACEHOLDER_TEST_RE.test(new URL(trimmed).href);
  } catch {
    return false;
  }
}

export function validateApexTemplateUrl(rawUrl) {
  const trimmed = String(rawUrl || "").trim();
  if (!hasApexPlaceholderSignal(trimmed)) {
    let u;
    try { u = new URL(trimmed); } catch {
      throw new Error("Invalid upstream URL");
    }
    if (u.protocol !== "https:" || u.username || u.password) {
      throw new Error("Upstream URL must use https:// without embedded credentials");
    }
    if (isPrivateOrDisallowedHost(u.hostname)) {
      throw new Error("Disallowed private or non-public upstream host");
    }
    return { url: u.href, hasPlaceholder: false };
  }
  const matches = trimmed.match(APEX_PLACEHOLDER_RE) || [];
  if (matches.length !== 1 || matches[0] !== "__APEX__" || !APEX_URL_STRUCTURE_RE.test(trimmed)) {
    throw new Error("Invalid __APEX__ placeholder placement; must be https://<subdomain>.__APEX__/...");
  }
  let u;
  try { u = new URL(trimmed.replace(".__APEX__", APEX_SENTINEL)); } catch {
    throw new Error("Invalid upstream URL");
  }
  if (u.protocol !== "https:" || u.username || u.password || !u.hostname.endsWith(APEX_SENTINEL)) {
    throw new Error("Upstream URL must use https:// without embedded credentials");
  }
  const labelPrefix = u.hostname.slice(0, -APEX_SENTINEL.length);
  if (!labelPrefix || APEX_PLACEHOLDER_TEST_RE.test(labelPrefix) || APEX_PLACEHOLDER_TEST_RE.test(`${u.pathname}${u.search}${u.hash}`)) {
    throw new Error("Invalid __APEX__ placeholder placement");
  }
  return { url: trimmed, hasPlaceholder: true };
}

const SECRET_SCAN_RULES = [
  { id: "private-key", regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  {
    id: "api-token",
    regex: /\b(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{16,}|sk_test_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-ant-[A-Za-z0-9-]{16,}|mcpfs_(?:at|rt|dev)_[A-Za-z0-9._-]{12,})\b/,
  },
];

function parseFlags(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq !== -1) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
        flags[arg.slice(2)] = argv[++i];
      } else {
        flags[arg.slice(2)] = true;
      }
    } else {
      positional.push(arg);
    }
  }
  return { cmd: positional[0] || "", args: positional.slice(1), flags };
}

function isSubpath(parent, child) {
  return child === parent || child.startsWith(parent + sep);
}

function assertConfinedFile(repoRootReal, candidatePath) {
  const abs = resolve(repoRootReal, candidatePath);
  if (!isSubpath(repoRootReal, abs)) {
    throw new Error(`Path escapes repository root: ${candidatePath}`);
  }
  if (!existsSync(abs)) {
    throw new Error(`File not found: ${candidatePath}`);
  }
  const lst = lstatSync(abs);
  if (lst.isSymbolicLink()) {
    throw new Error(`Refusing symlinked file inside repo: ${candidatePath}`);
  }
  const real = realpathSync(abs);
  if (!isSubpath(repoRootReal, real)) {
    throw new Error(`Resolved path escapes repository root: ${candidatePath}`);
  }
  if (!statSync(real).isFile()) {
    throw new Error(`Not a regular file: ${candidatePath}`);
  }
  return real;
}

function scanForSecrets(label, content) {
  for (const rule of SECRET_SCAN_RULES) {
    if (rule.regex.test(content)) {
      throw new Error(`Secret scan failed (${rule.id}) in ${label} — refusing to sync`);
    }
  }
}

function parseBundledToolMetadata(filePath, content) {
  const baseName = basename(filePath, extname(filePath)).replace(/[^a-zA-Z0-9_-]/g, "_");
  const descMatch = content.match(/^\s*(?:\/\/|\*)\s*@description\s+(.+)$/m);
  const schemaMatch = content.match(/^\s*(?:\/\/|\*)\s*@schema\s+(\{.+\})$/m);
  let inputSchema = { type: "object", properties: {} };
  if (schemaMatch) {
    try { inputSchema = JSON.parse(schemaMatch[1]); } catch {
      throw new Error(`Invalid @schema JSON in ${filePath}`);
    }
  }
  return {
    name: baseName,
    description: descMatch ? descMatch[1].trim() : `Bundled tool ${baseName}`,
    inputSchema,
  };
}

function listRepoFilesFailClosed(repoRoot) {
  if (!existsSync(join(repoRoot, ".git"))) return null;
  const r = Bun.spawnSync(["git", "-C", repoRoot, "ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
    stdout: "pipe",
    stderr: "pipe",
  });
  if (r.exitCode !== 0) {
    throw new Error(`git ls-files -z failed (fail-closed): ${new TextDecoder().decode(r.stderr).trim()}`);
  }
  return new TextDecoder().decode(r.stdout).split("\0").filter(Boolean);
}

/**
 * Validate and stage a child repository's `<repo>/.agents/mcpfs.json` v2.0 manifest
 * + bundled-ts tools cleanly (atomic staging, zero partial writes, fail-closed).
 */
export async function stageChildApp(repoDir) {
  const repoRootReal = realpathSync(resolve(repoDir || process.cwd()));
  const manifestReal = assertConfinedFile(repoRootReal, ".agents/mcpfs.json");
  const manifestRaw = readFileSync(manifestReal, "utf8");
  scanForSecrets(".agents/mcpfs.json", manifestRaw);

  let manifest;
  try {
    manifest = JSON.parse(manifestRaw);
  } catch (err) {
    throw new Error(`Invalid JSON in .agents/mcpfs.json: ${err.message}`);
  }

  if (manifest.$schema_version !== "2.0") {
    throw new Error(`Unsupported .agents/mcpfs.json $schema_version '${manifest.$schema_version}' (expected "2.0")`);
  }
  const app = String(manifest.app || "").trim().toLowerCase();
  if (!APP_SLUG_RE.test(app)) {
    throw new Error(`Invalid app slug '${app}' in .agents/mcpfs.json`);
  }
  if (!manifest.servers || typeof manifest.servers !== "object") {
    throw new Error(".agents/mcpfs.json missing servers object");
  }

  const gitFiles = listRepoFilesFailClosed(repoRootReal);
  const stagedTools = [];
  const seenNames = new Set();

  for (const [serverKey, srv] of Object.entries(manifest.servers)) {
    if (!srv || typeof srv !== "object") continue;
    if (srv.token || srv.api_key || srv.secret || srv.authorization) {
      throw new Error(`Inline credential field prohibited in server '${serverKey}' of .agents/mcpfs.json`);
    }
    if (srv.mode === "local-stdio" || srv.scope === "local-only") {
      continue;
    }

    if (srv.mode === "remote-http") {
      let validated;
      try { validated = validateApexTemplateUrl(srv.url); } catch (err) {
        throw new Error(`remote-http server '${serverKey}' invalid URL: ${err.message}`);
      }
      const endpointUrl = validated.url;
      const declared = Array.isArray(srv.tools) ? srv.tools : [];
      for (const t of declared) {
        const name = String(t?.name || "").trim();
        if (!TOOL_NAME_RE.test(name)) throw new Error(`Invalid tool name '${name}' in server '${serverKey}'`);
        if (seenNames.has(name)) throw new Error(`Intra-app tool collision detected: '${app}.${name}'`);
        seenNames.add(name);
        stagedTools.push({
          name,
          mode: "remote-http",
          endpoint_url: endpointUrl,
          description: String(t?.description || ""),
          inputSchema: t?.inputSchema || { type: "object", properties: {} },
        });
      }
      continue;
    }

    if (srv.mode === "bundled-ts") {
      const entryGlob = String(srv.entry || ".agents/tools/*.ts");
      const entryDirRel = dirname(entryGlob).replace(/^\.\//, "");
      const candidateFiles = gitFiles
        ? gitFiles.filter((rel) => rel.startsWith(`${entryDirRel}/`) && /\.(js|mjs|ts)$/.test(rel))
        : (() => {
            const absDir = resolve(repoRootReal, entryDirRel);
            if (!isSubpath(repoRootReal, absDir) || !existsSync(absDir)) return [];
            const glob = new Bun.Glob("*.{js,mjs,ts}");
            return [...glob.scanSync({ cwd: absDir })].map((f) => `${entryDirRel}/${f}`);
          })();

      for (const rel of candidateFiles.sort()) {
        const realToolPath = assertConfinedFile(repoRootReal, rel);
        const rawSrc = readFileSync(realToolPath, "utf8");
        scanForSecrets(rel, rawSrc);
        if (new TextEncoder().encode(rawSrc).byteLength > MAX_BUNDLED_TOOL_BYTES) {
          throw new Error(`Bundled tool ${rel} exceeds ${MAX_BUNDLED_TOOL_BYTES} byte limit`);
        }

        // Transpile TypeScript -> clean ESM JS using Bun.Transpiler so Cloudflare Dynamic Workers execute it directly
        let jsSource = rawSrc;
        if (rel.endsWith(".ts")) {
          const transpiler = new Bun.Transpiler({ loader: "ts" });
          jsSource = transpiler.transformSync(rawSrc);
        }

        const meta = parseBundledToolMetadata(rel, rawSrc);
        if (!TOOL_NAME_RE.test(meta.name)) {
          throw new Error(`Invalid bundled tool name '${meta.name}' from ${rel}`);
        }
        if (seenNames.has(meta.name)) {
          throw new Error(`Intra-app tool collision detected: '${app}.${meta.name}'`);
        }
        seenNames.add(meta.name);
        stagedTools.push({
          name: meta.name,
          mode: "bundled-ts",
          description: meta.description,
          inputSchema: meta.inputSchema,
          bundled_source: jsSource,
        });
      }
      continue;
    }

    throw new Error(`Unsupported server mode '${srv.mode}' in .agents/mcpfs.json`);
  }

  return { app, manifest, tools: stagedTools };
}

async function cmdLogin(flags) {
  const dir = getMcpfsDir();
  ensureSafeMcpfsDir(dir);
  const gatewayOrigin = resolveGatewayOrigin(flags.gateway);
  const machineName = String(flags.machine || defaultMachineName()).slice(0, 64);
  const verifier = generatePkceVerifier();
  const challenge = await computePkceChallenge(verifier);
  const state = generatePkceVerifier().slice(0, 32);

  emitEvent("start", { cmd: "login", gateway: gatewayOrigin, machineName });

  let resolveCallback;
  let rejectCallback;
  const callbackPromise = new Promise((res, rej) => {
    resolveCallback = res;
    rejectCallback = rej;
  });

  const cbServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req) {
      const u = new URL(req.url);
      if (u.pathname !== "/callback") return new Response("Not Found", { status: 404 });
      const err = u.searchParams.get("error");
      const code = u.searchParams.get("code");
      const retState = u.searchParams.get("state");
      if (err) {
        rejectCallback(new Error(`OAuth login denied: ${err}`));
        return new Response("Authorization denied. You may close this tab.", { status: 400 });
      }
      if (!code || retState !== state) {
        rejectCallback(new Error("Invalid OAuth callback state or missing code"));
        return new Response("Invalid OAuth state. You may close this tab.", { status: 400 });
      }
      resolveCallback(code);
      return new Response("Machine authorized! You may close this browser tab.", {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    },
  });

  const redirectUri = `http://127.0.0.1:${cbServer.port}/callback`;
  const authUrl = new URL(`${gatewayOrigin}/oauth/authorize`);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", "mcpfs-cli");
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("code_challenge", challenge);
  authUrl.searchParams.set("code_challenge_method", "S256");
  authUrl.searchParams.set("machine_name", machineName);
  if (flags["catalog-write"]) {
    authUrl.searchParams.set("scope", "catalog:write");
  }

  emitEvent("step", { step: "open_browser", authorizeUrl: authUrl.href });
  if (!flags["no-open"] && process.platform === "darwin") {
    Bun.spawn(["open", authUrl.href], { stdout: "ignore", stderr: "ignore" });
  }

  let code;
  let timeoutId;
  try {
    code = await Promise.race([
      callbackPromise,
      new Promise((_, rej) => {
        timeoutId = setTimeout(() => rej(new Error("OAuth login timed out after 5 minutes")), 5 * 60 * 1000);
      }),
    ]);
  } finally {
    clearTimeout(timeoutId);
    cbServer.stop();
  }

  const tokResp = await fetch(`${gatewayOrigin}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Request-Id": crypto.randomUUID() },
    body: JSON.stringify({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      code_verifier: verifier,
    }),
    redirect: "manual",
    signal: AbortSignal.timeout(10_000),
  });
  if (!tokResp.ok) {
    throw new Error(`Token exchange failed (HTTP ${tokResp.status})`);
  }
  const tok = await tokResp.json();
  writeOAuthStateAtomic(
    {
      gateway: gatewayOrigin,
      machine_id: tok.machine_id,
      machine_name: machineName,
      access_token: tok.access_token,
      refresh_token: tok.refresh_token,
      access_expires_at: Date.now() + (Number(tok.expires_in) || 900) * 1000,
      updated_at: Date.now(),
    },
    dir
  );

  spawnBrokerDetached(dir, getBrokerSocketPath(dir));

  emitEvent("done", { cmd: "login", ok: true, machine_id: tok.machine_id, machine_name: machineName, gateway: gatewayOrigin });
}

async function cmdStatus() {
  const dir = getMcpfsDir();
  const socketPath = getBrokerSocketPath(dir);
  emitEvent("start", { cmd: "status", dir, socketPath });
  const state = readOAuthState(dir);
  const health = await probeBrokerHealth(socketPath);
  emitEvent("done", {
    cmd: "status",
    authenticated: Boolean(state?.refresh_token),
    machine_id: state?.machine_id || null,
    machine_name: state?.machine_name || null,
    gateway: state?.gateway || null,
    broker_running: Boolean(health?.ok),
    broker_pid: health?.pid || null,
    expires_in_secs: state?.access_expires_at
      ? Math.max(0, Math.round((state.access_expires_at - Date.now()) / 1000))
      : 0,
  });
}

async function cmdLogout() {
  const dir = getMcpfsDir();
  const socketPath = getBrokerSocketPath(dir);
  emitEvent("start", { cmd: "logout" });

  let state = null;
  try { state = readOAuthState(dir); } catch {}

  if (state?.gateway && state?.refresh_token) {
    try {
      await fetch(`${state.gateway}/oauth/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Request-Id": crypto.randomUUID() },
        body: JSON.stringify({ token: state.refresh_token }),
        redirect: "manual",
        signal: AbortSignal.timeout(5000),
      });
    } catch {}
  }

  if (isSocketPath(socketPath)) {
    try {
      await fetch("http://localhost/shutdown", {
        method: "POST",
        headers: { "X-MCPFS-Broker": "1" },
        unix: socketPath,
        signal: AbortSignal.timeout(1000),
      });
    } catch {}
  }

  const oauthPath = getOAuthFilePath(dir);
  if (existsSync(oauthPath) && !lstatSync(oauthPath).isSymbolicLink()) {
    unlinkSync(oauthPath);
  }
  emitEvent("done", { cmd: "logout", ok: true });
}

async function cmdSyncApp(flags) {
  const repoDir = String(flags.repo || process.cwd());
  emitEvent("start", { cmd: "sync-app", repoDir, dryRun: Boolean(flags["dry-run"]) });

  const staged = await stageChildApp(repoDir);
  emitEvent("step", {
    step: "staged",
    app: staged.app,
    toolCount: staged.tools.length,
    tools: staged.tools.map((t) => `${staged.app}.${t.name}`),
  });

  if (flags["artifacts-dir"]) {
    const artDir = resolve(String(flags["artifacts-dir"]));
    const appOutDir = join(artDir, "apps", staged.app);
    mkdirSync(join(appOutDir, "tools"), { recursive: true });
    writeFileSync(join(appOutDir, "manifest.json"), JSON.stringify(staged.manifest, null, 2) + "\n", "utf8");
    for (const t of staged.tools) {
      if (t.mode === "bundled-ts" && t.bundled_source) {
        writeFileSync(join(appOutDir, "tools", `${t.name}.js`), t.bundled_source, "utf8");
      }
    }
    emitEvent("step", { step: "artifacts_written", appOutDir });

    if (flags.commit || flags.push) {
      const addRes = Bun.spawnSync(["git", "-C", artDir, "add", `apps/${staged.app}`], { stdout: "pipe", stderr: "pipe" });
      if (addRes.exitCode !== 0) {
        throw new Error(`git add failed in artifacts repo: ${new TextDecoder().decode(addRes.stderr).trim()}`);
      }
      const diffRes = Bun.spawnSync(["git", "-C", artDir, "diff", "--cached", "--quiet"], { stdout: "pipe", stderr: "pipe" });
      if (diffRes.exitCode !== 0) {
        const msg = `chore(mcpfs): sync ${staged.app} (${staged.tools.length} tools)`;
        const cRes = Bun.spawnSync(["git", "-C", artDir, "commit", "-m", msg], { stdout: "pipe", stderr: "pipe" });
        if (cRes.exitCode !== 0) {
          throw new Error(`git commit failed in artifacts repo: ${new TextDecoder().decode(cRes.stderr).trim()}`);
        }
        emitEvent("step", { step: "artifacts_committed", app: staged.app });
      }
      if (flags.push) {
        const pRes = Bun.spawnSync(
          ["git", "-C", artDir, "push", "--atomic", "--force-with-lease", "--force-if-includes"],
          { stdout: "pipe", stderr: "pipe" }
        );
        if (pRes.exitCode !== 0) {
          throw new Error(`git push failed in artifacts repo: ${new TextDecoder().decode(pRes.stderr).trim()}`);
        }
        emitEvent("step", { step: "artifacts_pushed", app: staged.app });
      }
    }
  }

  if (flags["dry-run"]) {
    emitEvent("done", { cmd: "sync-app", ok: true, dryRun: true, app: staged.app, toolCount: staged.tools.length });
    return;
  }

  const { gateway, headers } = await fetchBrokerHeaders({ forceRefresh: false });
  const origin = flags.gateway ? resolveGatewayOrigin(flags.gateway) : gateway;
  const syncHeaders = { "Content-Type": "application/json", ...headers };
  const resp = await fetch(`${origin}/api/apps/sync`, {
    method: "POST",
    headers: syncHeaders,
    body: JSON.stringify(staged),
    redirect: "manual",
    signal: AbortSignal.timeout(15_000),
  });
  const body = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const errText = String(body?.error || "unknown");
    if (resp.status === 403 && (/catalog:write|scope/i.test(errText))) {
      throw new Error(
        errText.includes("login --catalog-write")
          ? errText
          : `catalog:write scope required; run: bun ~/.agents/mcpfs/mcpfs-cli.js login --catalog-write`
      );
    }
    throw new Error(`Gateway /api/apps/sync failed (HTTP ${resp.status}): ${errText}`);
  }
  emitEvent("done", { cmd: "sync-app", ok: true, ...body });
}

async function main() {
  const { cmd, flags } = parseFlags(process.argv.slice(2));
  if (cmd === "login") return await cmdLogin(flags);
  if (cmd === "broker") {
    if (flags.daemon) {
      const dir = getMcpfsDir();
      const child = spawnBrokerDetached(dir, getBrokerSocketPath(dir));
      emitEvent("done", { cmd: "broker", daemon: true, pid: child.pid });
      return;
    }
    await startBroker({ quiet: false });
    return;
  }
  if (cmd === "status") return await cmdStatus();
  if (cmd === "logout") return await cmdLogout();
  if (cmd === "sync-app") return await cmdSyncApp(flags);

  emitEvent("error", { message: "Usage: mcpfs-cli.js <login|broker|status|logout|sync-app>" });
  process.exit(1);
}

if (import.meta.main) {
  try {
    await main();
  } catch (err) {
    emitEvent("error", { message: String(err?.message || err) });
    process.exit(1);
  }
}
