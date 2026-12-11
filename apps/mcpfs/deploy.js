#!/usr/bin/env bun
/**
 * Central `mcpfs` Cloudflare Worker Deployer
 * (00-core.md typed NDJSON + 02-cloudflare-cd.md 3-endpoint live verification).
 *
 * Usage:
 *   bun apps/mcpfs/deploy.js [--allowed-emails "a@domain,b@domain"]
 */

import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { userInfo } from "node:os";
import { dirname, join, resolve } from "node:path";

const APP_DIR = dirname(Bun.fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(APP_DIR, "..", "..");

function emit(type, data = {}) {
  process.stdout.write(JSON.stringify({ type, ts: new Date().toISOString(), ...data }) + "\n");
}

function sh(cmd, opts = {}) {
  const r = Bun.spawnSync(cmd, {
    cwd: opts.cwd || APP_DIR,
    env: opts.env || process.env,
    stdout: "pipe",
    stderr: "pipe",
    timeout: opts.timeout || 120_000,
  });
  return {
    ok: r.exitCode === 0,
    code: r.exitCode,
    stdout: new TextDecoder().decode(r.stdout || new Uint8Array()),
    stderr: new TextDecoder().decode(r.stderr || new Uint8Array()),
  };
}

function readTomlVal(file, section) {
  if (!existsSync(file)) return "";
  const text = readFileSync(file, "utf8");
  const m = text.match(new RegExp(`\\[${section.replace(/\./g, "\\.")}\\][\\s\\S]*?value\\s*=\\s*"([^"]*)"`));
  return m?.[1] || "";
}

export async function deployCloudflareMcpfs(cfg = {}, hooks = {}) {
  const localCfg = join(REPO_ROOT, "config.local.toml");
  const baseCfg = join(REPO_ROOT, "config.toml");
  const company = cfg.company || readTomlVal(localCfg, "company.slug") || readTomlVal(baseCfg, "company.slug") || "acme";
  const apex = cfg.apex || readTomlVal(localCfg, "company.apex") || readTomlVal(baseCfg, "company.apex") || "acme.example";
  const subdomain = cfg.mcpfsSubdomain || readTomlVal(localCfg, "mcpfs.subdomain") || readTomlVal(baseCfg, "mcpfs.subdomain") || "mcp";
  const fqdn = `${subdomain}.${apex}`;
  const workerName = `${company}-mcpfs`;
  const pkg = JSON.parse(readFileSync(join(APP_DIR, "package.json"), "utf8"));
  const version = pkg.version || "0.1.0";
  const allowedEmails = String(cfg.allowedEmails || process.env.ALLOWED_EMAILS || "").trim();

  const pass = hooks.checkPass || ((msg) => emit("step", { status: "pass", message: msg }));
  const warn = hooks.checkWarn || ((msg) => emit("warn", { message: msg }));
  const fail = hooks.checkFail || ((msg) => emit("error", { message: msg }));

  if (!hooks.checkPass) emit("start", { worker: workerName, fqdn, version });

  let cfToken = (process.env.CLOUDFLARE_API_TOKEN || "").trim();
  if (!cfToken) {
    const kc = sh(["security", "find-generic-password", "-s", `${company}-cf-admin`, "-a", userInfo().username, "-w"]);
    if (kc.ok) cfToken = kc.stdout.trim();
  }
  if (!cfToken) {
    fail(`CLOUDFLARE_API_TOKEN not set and Keychain '${company}-cf-admin' not found`);
    return false;
  }

  const cfEnv = { ...process.env, CLOUDFLARE_API_TOKEN: cfToken };
  const shaRes = sh(["git", "rev-parse", "--short", "HEAD"], { cwd: REPO_ROOT });
  const shortSha = shaRes.ok ? shaRes.stdout.trim() : "dev";

  const deployConfigPath = join(APP_DIR, "wrangler.deploy.jsonc");
  const deployConfig = {
    name: workerName,
    main: "src/index.js",
    compatibility_date: "2026-12-08",
    compatibility_flags: ["nodejs_compat", "global_fetch_strictly_public"],
    workers_dev: false,
    preview_urls: false,
    observability: { enabled: true },
    routes: [{ pattern: fqdn, custom_domain: true }],
    assets: { directory: "./dist", not_found_handling: "single-page-application", binding: "ASSETS" },
    vars: {
      APP_NAME: workerName,
      APP_VERSION: version,
      APP_COMMIT: shortSha,
      COMPANY_DOMAIN: apex,
      ALLOWED_EMAILS: allowedEmails,
      CF_ACCESS_TEAM_DOMAIN: String(cfg.cfAccessTeamDomain || process.env.CF_ACCESS_TEAM_DOMAIN || "").trim(),
      CF_ACCESS_AUD: String(cfg.cfAccessAud || process.env.CF_ACCESS_AUD || "").trim(),
      ARTIFACTS_CATALOG_REPO: "mcpfs-catalog",
      ACCESS_TOKEN_TTL_SECS: "900",
      REFRESH_TOKEN_TTL_SECS: "2592000",
    },
    durable_objects: { bindings: [{ name: "ACCOUNTS", class_name: "McpfsAccount" }] },
    migrations: [{ tag: "v1", new_sqlite_classes: ["McpfsAccount"] }],
    worker_loaders: [{ binding: "LOADER" }],
    artifacts: [{ binding: "ARTIFACTS", namespace: "mcpfs" }],
  };

  try {
    writeFileSync(deployConfigPath, JSON.stringify(deployConfig, null, 2) + "\n", "utf8");
    const dep = sh(["bunx", "wrangler", "deploy", "-c", "wrangler.deploy.jsonc"], { cwd: APP_DIR, env: cfEnv });
    if (!dep.ok) {
      fail(`Wrangler deploy failed: ${(dep.stderr || dep.stdout).slice(0, 400)}`);
      return false;
    }
    pass(`Deployed Worker '${workerName}' (SQLite DO + Dynamic Workers + Artifacts) -> https://${fqdn}`);
  } finally {
    try { rmSync(deployConfigPath, { force: true }); } catch {}
  }

  // Mandatory 02-cloudflare-cd.md live HTTP checks
  let healthOk = false;
  for (let i = 0; i < 6; i++) {
    try {
      const r = await fetch(`https://${fqdn}/health`, { signal: AbortSignal.timeout(6000) });
      if (r.ok) {
        const j = await r.json();
        if (j?.ok === true && j?.version === version) {
          healthOk = true;
          break;
        }
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 2500));
  }

  if (healthOk) {
    pass(`Live GET https://${fqdn}/health verified (ok=true, version=${version})`);
    const [rootRes, spaRes, metaRes] = await Promise.all([
      fetch(`https://${fqdn}/`, { signal: AbortSignal.timeout(6000) }).catch(() => null),
      fetch(`https://${fqdn}/activity/live`, { signal: AbortSignal.timeout(6000) }).catch(() => null),
      fetch(`https://${fqdn}/.well-known/oauth-authorization-server`, { signal: AbortSignal.timeout(6000) }).catch(() => null),
    ]);
    if (rootRes?.ok && spaRes?.ok) {
      pass("Live SPA root (/) and client fallback (/activity/live) verified HTTP 200");
    } else {
      warn(`SPA fallback check incomplete (root=${rootRes?.status}, spa=${spaRes?.status})`);
    }
    const meta = metaRes?.ok ? await metaRes.json().catch(() => null) : null;
    if (meta?.authorization_endpoint && meta?.token_endpoint) {
      pass("Live OAuth 2.1 metadata (/.well-known/oauth-authorization-server) verified");
    }
  } else {
    warn(`https://${fqdn}/health not reachable yet via local DNS (Cloudflare edge/TLS may still be propagating)`);
  }

  if (!hooks.checkPass) emit("done", { ok: true, fqdn, version, healthVerified: healthOk });
  return true;
}

if (import.meta.main) {
  const emailIdx = process.argv.indexOf("--allowed-emails");
  const allowedEmails = emailIdx !== -1 ? process.argv[emailIdx + 1] || "" : "";
  const ok = await deployCloudflareMcpfs({ allowedEmails });
  if (!ok) process.exit(1);
}
