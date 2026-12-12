#!/usr/bin/env bun
/**
 * Central `mcpfs` Cloudflare Worker Deployer
 * (00-core.md typed NDJSON `{ type, ts, data }` + 02-cloudflare-cd.md live verification).
 *
 * Automatically reads company settings from `config.local.toml` (falling back to
 * `config.toml`), provisions idempotent Cloudflare Access apps for browser SSO
 * (`/` + `/oauth/authorize`) and machine-endpoint bypass (`/health`, `/.well-known/*`,
 * `/oauth/token`, `/oauth/revoke`, `/mcp`, `/api/telemetry/batch`), injects
 * `ALLOWED_EMAILS`, `CF_ACCESS_TEAM_DOMAIN`, and `CF_ACCESS_AUD`, deploys the
 * Worker, and verifies live endpoints.
 *
 * Usage:
 *   bun apps/mcpfs/deploy.js [--allowed-emails "a@domain,b@domain"] [--skip-access]
 */

import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { userInfo } from "node:os";
import { dirname, join, resolve } from "node:path";

const APP_DIR = dirname(Bun.fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(APP_DIR, "..", "..");
const CF_API_BASE = "https://api.cloudflare.com/client/v4";
const ACCESS_SESSION = "720h";

function emit(type, data = {}) {
  process.stdout.write(JSON.stringify({ type, ts: new Date().toISOString(), data }) + "\n");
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

function loadToml(file) {
  if (!existsSync(file)) return {};
  try {
    return Bun.TOML.parse(readFileSync(file, "utf8")) || {};
  } catch {
    return {};
  }
}

function cfgVal(localObj, baseObj, group, key, fallback = "") {
  const lv = localObj?.[group]?.[key]?.value;
  if (lv !== undefined && lv !== "" && !(Array.isArray(lv) && lv.length === 0)) return lv;
  const bv = baseObj?.[group]?.[key]?.value;
  if (bv !== undefined && bv !== "" && !(Array.isArray(bv) && bv.length === 0)) return bv;
  return fallback;
}

async function cfApi(token, method, path, body = undefined) {
  const resp = await fetch(CF_API_BASE + path, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(30_000),
  });
  const payload = await resp.json().catch(() => ({ success: false, errors: [{ message: `HTTP ${resp.status}` }] }));
  return { status: resp.status, payload };
}

async function listAccessApps(token, accountId) {
  const qAcct = encodeURIComponent(accountId);
  const all = [];
  let page = 1;
  while (true) {
    const { status, payload } = await cfApi(token, "GET", `/accounts/${qAcct}/access/apps?per_page=50&page=${page}`);
    if (status === 0 || status >= 400 || !payload?.success) {
      const msg = payload?.errors?.[0]?.message || `HTTP ${status}`;
      throw new Error(`list Access apps failed: ${msg}`);
    }
    const items = payload.result || [];
    all.push(...items);
    const totalPages = payload?.result_info?.total_pages || 1;
    if (page >= totalPages || items.length === 0) break;
    page += 1;
  }
  return all;
}

async function ensureMcpfsAccessApps({ token, accountId, fqdn, company, emails, emailDomain }) {
  const qAcct = encodeURIComponent(accountId);
  const apps = await listAccessApps(token, accountId);

  const include = [];
  if (emailDomain) include.push({ email_domain: { domain: emailDomain } });
  for (const email of emails) {
    if (email.includes("@")) include.push({ email: { email } });
  }
  if (include.length === 0) {
    throw new Error("Cannot provision Cloudflare Access app: no allowed emails or email domain configured");
  }

  // 1. Root self-hosted Access app protecting dashboard (/) and OAuth consent (/oauth/authorize)
  let rootApp = apps.find((a) => {
    const domains = new Set(a?.self_hosted_domains || []);
    if (a?.domain) domains.add(a.domain);
    return domains.has(fqdn);
  });

  let rootState = "present";
  if (!rootApp) {
    const { status, payload } = await cfApi(token, "POST", `/accounts/${qAcct}/access/apps`, {
      name: `${company}-mcpfs`,
      domain: fqdn,
      type: "self_hosted",
      session_duration: ACCESS_SESSION,
      enable_binding_cookie: false,
      app_launcher_visible: true,
      auto_redirect_to_identity: true,
      http_only_cookie_attribute: true,
      policies: [
        {
          name: "allow-company",
          decision: "allow",
          precedence: 1,
          include,
        },
      ],
    });
    if (status === 0 || status >= 400 || !payload?.success) {
      throw new Error(`create Access app ${company}-mcpfs failed: ${payload?.errors?.[0]?.message || status}`);
    }
    rootApp = payload.result;
    rootState = "created";
  }

  // 2. Bypass Access app for machine/public endpoints so OAuth token exchange, /mcp Bearer, and /health work directly
  const bypassDomains = [
    `${fqdn}/health`,
    `${fqdn}/.well-known/oauth-authorization-server`,
    `${fqdn}/.well-known/oauth-protected-resource`,
    `${fqdn}/.well-known/oauth-protected-resource/mcp`,
    `${fqdn}/oauth/token`,
    `${fqdn}/oauth/revoke`,
    `${fqdn}/mcp`,
    `${fqdn}/api/telemetry/batch`,
    `${fqdn}/api/apps/sync`,
    `${fqdn}/api/artifacts/sync`,
  ];
  const bypassPolicies = [
    {
      name: "bypass-machine-endpoints",
      decision: "bypass",
      precedence: 1,
      include: [{ everyone: {} }],
    },
  ];
  const bypassName = `${company}-mcpfs-machine-bypass`;
  const existingBypass = apps.find(
    (a) => a?.name === bypassName || a?.domain === bypassDomains[0] || (a?.self_hosted_domains || []).includes(bypassDomains[0])
  );

  let bypassState = "present";
  if (!existingBypass) {
    const { status, payload } = await cfApi(token, "POST", `/accounts/${qAcct}/access/apps`, {
      name: bypassName,
      domain: bypassDomains[0],
      self_hosted_domains: bypassDomains,
      type: "self_hosted",
      app_launcher_visible: false,
      policies: bypassPolicies,
    });
    if (status === 0 || status >= 400 || !payload?.success) {
      throw new Error(`create Access bypass app failed: ${payload?.errors?.[0]?.message || status}`);
    }
    bypassState = "created";
  } else {
    const curSet = new Set(existingBypass.self_hosted_domains || []);
    if (existingBypass.domain) curSet.add(existingBypass.domain);
    const missing = bypassDomains.filter((d) => !curSet.has(d));
    if (missing.length > 0) {
      const { status, payload } = await cfApi(token, "PUT", `/accounts/${qAcct}/access/apps/${encodeURIComponent(existingBypass.id)}`, {
        name: existingBypass.name || bypassName,
        domain: bypassDomains[0],
        self_hosted_domains: bypassDomains,
        type: "self_hosted",
        app_launcher_visible: false,
        policies: bypassPolicies,
      });
      if (status === 0 || status >= 400 || !payload?.success) {
        throw new Error(`update Access bypass app failed: ${payload?.errors?.[0]?.message || status}`);
      }
      bypassState = "updated";
    }
  }

  return { aud: String(rootApp?.aud || "").trim(), rootState, bypassState };
}

async function discoverAccountId(token, company) {
  const { status, payload } = await cfApi(token, "GET", "/accounts?per_page=5");
  if (status === 0 || status >= 400 || !payload?.success) return "";
  const accounts = Array.isArray(payload.result) ? payload.result : [];
  if (accounts.length === 1) return String(accounts[0]?.id || "").trim();
  const target = String(company || "").trim().toLowerCase();
  if (target && accounts.length > 1) {
    const normTarget = target.replace(/[^a-z0-9]/g, "");
    const match = accounts.find((a) => {
      const name = String(a?.name || "").trim().toLowerCase();
      return name === target || name.includes(target) || (normTarget && name.replace(/[^a-z0-9]/g, "").includes(normTarget));
    });
    if (match?.id) return String(match.id).trim();
  }
  return "";
}

export async function deployCloudflareMcpfs(cfg = {}, hooks = {}) {
  const localCfg = loadToml(join(REPO_ROOT, "config.local.toml"));
  const baseCfg = loadToml(join(REPO_ROOT, "config.toml"));

  const company = String(cfg.company || cfgVal(localCfg, baseCfg, "company", "slug", "acme"));
  const apex = String(cfg.apex || cfgVal(localCfg, baseCfg, "company", "apex", "acme.example"));
  const team = String(cfg.team || cfgVal(localCfg, baseCfg, "company", "team", company));
  let accountId = String(cfg.accountId || process.env.ACCOUNT_ID || cfgVal(localCfg, baseCfg, "company", "account_id", "")).trim();
  const subdomain = String(cfg.mcpfsSubdomain || cfgVal(localCfg, baseCfg, "mcpfs", "subdomain", "mcp"));
  const fqdn = `${subdomain}.${apex}`;
  const workerName = `${company}-mcpfs`;
  const pkg = JSON.parse(readFileSync(join(APP_DIR, "package.json"), "utf8"));
  const version = pkg.version || "0.1.0";

  const cfgEmails = cfgVal(localCfg, baseCfg, "company", "allowed_emails", []);
  const rawEmails = String(cfg.allowedEmails || process.env.ALLOWED_EMAILS || "").trim();
  const emailList = rawEmails
    ? rawEmails.split(",").map((e) => e.trim().toLowerCase()).filter(Boolean)
    : Array.isArray(cfgEmails)
      ? cfgEmails.map((e) => String(e).trim().toLowerCase()).filter(Boolean)
      : [];
  const allowedEmails = emailList.join(",");
  const emailDomain = String(cfg.emailDomain || cfgVal(localCfg, baseCfg, "company", "allowed_email_domain", "")).trim();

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
    const kcFallback = sh(["security", "find-generic-password", "-s", `${company}-cf-admin`, "-w"]);
    if (kcFallback.ok) cfToken = kcFallback.stdout.trim();
  }
  if (!cfToken) {
    fail(`CLOUDFLARE_API_TOKEN not set and Keychain '${company}-cf-admin' not found`);
    return false;
  }

  if (!accountId && !cfg.skipAccess) {
    try {
      accountId = await discoverAccountId(cfToken, company);
      if (accountId) pass(`Auto-discovered Cloudflare account ID (${accountId.slice(0, 8)}...)`);
    } catch (err) {
      warn(`Cloudflare account auto-discovery failed: ${err.message}`);
    }
  }

  let cfAccessTeamDomain = String(cfg.cfAccessTeamDomain || process.env.CF_ACCESS_TEAM_DOMAIN || (team ? `${team}.cloudflareaccess.com` : "")).trim();
  let cfAccessAud = String(cfg.cfAccessAud || process.env.CF_ACCESS_AUD || "").trim();

  if (!cfg.skipAccess && accountId && emailList.length > 0) {
    try {
      const accessRes = await ensureMcpfsAccessApps({
        token: cfToken,
        accountId,
        fqdn,
        company,
        emails: emailList,
        emailDomain,
      });
      if (accessRes.aud) cfAccessAud = accessRes.aud;
      pass(`Cloudflare Access configured for https://${fqdn} (root=${accessRes.rootState}, bypass=${accessRes.bypassState}, aud=${cfAccessAud.slice(0, 12)}...)`);
    } catch (err) {
      warn(`Cloudflare Access auto-provisioning skipped/failed: ${err.message}`);
    }
  } else if (!allowedEmails) {
    warn("ALLOWED_EMAILS is empty — /oauth/authorize will fail closed until configured via config.local.toml or --allowed-emails");
  }

  const cfEnv = { ...process.env, CLOUDFLARE_API_TOKEN: cfToken };
  const shaRes = sh(["git", "rev-parse", "--short", "HEAD"], { cwd: REPO_ROOT });
  const shortSha = shaRes.ok ? shaRes.stdout.trim() : "dev";

  // Derive deploy config directly from canonical wrangler.jsonc so bindings never drift
  const baseWrangler = JSON.parse(readFileSync(join(APP_DIR, "wrangler.jsonc"), "utf8"));
  const deployConfigPath = join(APP_DIR, "wrangler.deploy.jsonc");
  const deployConfig = {
    ...baseWrangler,
    name: workerName,
    routes: [{ pattern: fqdn, custom_domain: true }],
    vars: {
      ...baseWrangler.vars,
      APP_NAME: workerName,
      APP_VERSION: version,
      APP_COMMIT: shortSha,
      COMPANY_DOMAIN: apex,
      ALLOWED_EMAILS: allowedEmails,
      CF_ACCESS_TEAM_DOMAIN: cfAccessTeamDomain,
      CF_ACCESS_AUD: cfAccessAud,
    },
  };
  delete deployConfig.$schema;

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

  if (accountId && !cfg.skipAccess) {
    try {
      const subs = await cfApi(cfToken, `/accounts/${accountId}/event_subscriptions/subscriptions`);
      const list = Array.isArray(subs) ? subs : [];
      const queueName = "mcpfs-artifacts-events";
      const repoName = String(baseWrangler?.vars?.ARTIFACTS_CATALOG_REPO || "mcpfs-catalog").trim();
      const namespace = String(baseWrangler?.vars?.ARTIFACTS_CATALOG_NAMESPACE || "mcpfs").trim();
      const existingSub = list.find(
        (s) =>
          s?.source?.type === "artifacts.repo" &&
          (s?.source?.namespace === namespace || s?.source?.source_namespace === namespace) &&
          (s?.source?.repo_name === repoName || s?.source?.repoName === repoName) &&
          s?.destination?.queue_name === queueName,
      );
      if (existingSub) {
        pass(`Artifacts event subscription verified (${existingSub.name || existingSub.id} -> ${queueName})`);
      } else {
        const subRes = sh(
          [
            "bunx",
            "wrangler",
            "queues",
            "subscription",
            "create",
            queueName,
            "--source",
            "artifacts.repo",
            "--source-namespace",
            namespace,
            "--source-repo-name",
            repoName,
            "--events",
            "pushed",
            "--name",
            "mcpfs-catalog-pushed",
          ],
          { cwd: APP_DIR, env: cfEnv },
        );
        if (subRes.ok) {
          pass(`Created Artifacts event subscription (${namespace}/${repoName} pushed -> ${queueName})`);
        } else {
          warn(`Artifacts event subscription creation skipped/failed: ${(subRes.stderr || subRes.stdout).slice(0, 220)}`);
        }
      }
    } catch (err) {
      warn(`Artifacts event subscription check skipped/failed: ${err.message}`);
    }
  }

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
    await Bun.sleep(2500);
  }

  if (healthOk) {
    pass(`Live GET https://${fqdn}/health verified (ok=true, version=${version})`);
    const [rootRes, authRes, metaRes] = await Promise.all([
      fetch(`https://${fqdn}/`, { redirect: "manual", signal: AbortSignal.timeout(6000) }).catch(() => null),
      fetch(`https://${fqdn}/oauth/authorize`, { redirect: "manual", signal: AbortSignal.timeout(6000) }).catch(() => null),
      fetch(`https://${fqdn}/.well-known/oauth-authorization-server`, { signal: AbortSignal.timeout(6000) }).catch(() => null),
    ]);
    const isCfRedirect = (res) =>
      res?.status === 302 && /cloudflareaccess\.com\/cdn-cgi\/access\/login/i.test(res.headers.get("location") || "");
    if (isCfRedirect(rootRes) && isCfRedirect(authRes)) {
      pass("Live Cloudflare Access SSO protection verified on / and /oauth/authorize (HTTP 302 -> Access login)");
    } else if (rootRes?.ok) {
      pass("Live SPA root (/) verified HTTP 200");
    } else {
      warn(`Live route check unexpected (root=${rootRes?.status}, authorize=${authRes?.status})`);
    }
    const meta = metaRes?.ok ? await metaRes.json().catch(() => null) : null;
    if (meta?.authorization_endpoint && meta?.token_endpoint) {
      pass("Live OAuth 2.1 metadata (/.well-known/oauth-authorization-server) verified");
    }
  } else {
    warn(`https://${fqdn}/health not reachable yet via local DNS (Cloudflare edge/TLS may still be propagating)`);
  }

  if (!hooks.checkPass) emit("done", { ok: true, fqdn, version, healthVerified: healthOk, accessConfigured: Boolean(cfAccessAud) });
  return true;
}

if (import.meta.main) {
  const emailIdx = process.argv.indexOf("--allowed-emails");
  const allowedEmails = emailIdx !== -1 ? process.argv[emailIdx + 1] || "" : "";
  const skipAccess = process.argv.includes("--skip-access");
  const ok = await deployCloudflareMcpfs({ allowedEmails, skipAccess });
  if (!ok) process.exit(1);
}
