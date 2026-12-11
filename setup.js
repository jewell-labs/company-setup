#!/usr/bin/env bun
/**
 * company-setup — Pure JS (Bun) bootstrap & verifier CLI.
 *
 * Reads all defaults and structured metadata from config.toml (plus optional
 * gitignored config.local.toml and CLI --flag overrides). Zero npm deps.
 *
 * Modular implementation lives under `scripts/lib/`:
 *   - common.js            Shared shell, validation, file, prompt & LaunchDaemon helpers
 *   - cloudflare-access.js Cloudflare Tunnel/DNS/Access/SSH-CA provisioning & verification
 *   - versions.js          Pinned CLI tool checks & updates (`versions.json`)
 *   - grok.js              Deterministic `~/.grok`, canonical `~/.agents/`, & `security-audit`
 *   - host.js              Always-on macOS host provisioning & verification
 *   - client.js            Client Mac SSH config, bidirectional inbound SSH & `access` mode
 *
 * Usage:
 *   bun setup.js config                    # Print all config.toml settings & recommendations
 *   bun setup.js host [options]            # Provision & verify always-on macOS host
 *   bun setup.js client [options]          # Configure client Mac (+ optional --bidirectional)
 *   bun setup.js grok [options]            # Sync & verify deterministic ~/.grok
 *   bun setup.js update [options]          # Update/check pinned CLI versions & security-audit
 *   bun setup.js verify [options]          # Read-only verification (host or client)
 */

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  SCRIPT_DIR,
  checkFail,
  checkPass,
  checkWarn,
  die,
  ensureValue,
  hasTty,
  printSummary,
  promptLine,
  say,
  section,
  validateSlug,
  validateUint,
} from "./scripts/lib/common.js";
import {
  DEFAULT_CLIENT_ALIVE_COUNT_MAX,
  DEFAULT_CLIENT_ALIVE_INTERVAL,
  DEFAULT_SERVER_ALIVE_COUNT_MAX,
  DEFAULT_SERVER_ALIVE_INTERVAL,
  DEFAULT_TUNNEL_PROTOCOL,
  normalizeKeepaliveInt,
  normalizeTunnelProtocol,
} from "./scripts/lib/cloudflare-access.js";
import { updateAllPinnedPackages } from "./scripts/lib/versions.js";
import { checkSecurityAuditSkillLatest, installGrokConfig, verifyGrokConfig } from "./scripts/lib/grok.js";
import { runHostSetup, verifyHost } from "./scripts/lib/host.js";
import {
  configureSshClientPeer,
  runAccessMode,
  setupInboundSshPeer,
  verifyClient,
} from "./scripts/lib/client.js";

async function loadConfig(repoOverride, refOverride) {
  let rawText = "";
  if (SCRIPT_DIR && existsSync(join(SCRIPT_DIR, "config.toml"))) {
    rawText = readFileSync(join(SCRIPT_DIR, "config.toml"), "utf8");
  } else {
    const repo = String(repoOverride || process.env.COMPANY_SETUP_REPO || "").trim();
    const ref = String(refOverride || process.env.COMPANY_SETUP_REF || "main").trim();
    if (!repo || /^(your-org|your-company)\//i.test(repo) || !/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(repo)) {
      die("Refusing to fetch remote config.toml without a valid --repo owner/name (or COMPANY_SETUP_REPO).");
    }
    if (!/^[A-Za-z0-9._/-]+$/.test(ref) || ref.includes("..")) {
      die(`Invalid --ref '${ref}'`);
    }
    const url = `https://raw.githubusercontent.com/${repo}/${ref}/config.toml`;
    const resp = await fetch(url);
    if (!resp.ok) die(`Failed to fetch config.toml from ${url} (HTTP ${resp.status})`);
    rawText = await resp.text();
  }
  const schema = Bun.TOML.parse(rawText);

  // Merge optional gitignored config.local.toml when running from a checkout
  if (SCRIPT_DIR && existsSync(join(SCRIPT_DIR, "config.local.toml"))) {
    const localObj = Bun.TOML.parse(readFileSync(join(SCRIPT_DIR, "config.local.toml"), "utf8"));
    for (const [sec, tbl] of Object.entries(localObj)) {
      if (typeof tbl !== "object" || !tbl) continue;
      schema[sec] = schema[sec] || {};
      for (const [k, v] of Object.entries(tbl)) {
        if (typeof v === "object" && v !== null && "value" in v) {
          schema[sec][k] = { ...(schema[sec][k] || {}), value: v.value };
        } else if (schema[sec][k] && typeof schema[sec][k] === "object" && "value" in schema[sec][k]) {
          schema[sec][k].value = v;
        } else {
          schema[sec][k] = { value: v };
        }
      }
    }
  }
  return schema;
}

function getVal(schema, sec, key, fallback = "") {
  const node = schema?.[sec]?.[key];
  if (node && typeof node === "object" && "value" in node) return node.value;
  return fallback;
}

function parseCliArgs(argv) {
  const out = { mode: "", flags: {}, peers: [] };
  const valueFlags = new Set([
    "company", "apex", "account-id", "host", "user", "group", "team", "emails",
    "email-domain", "omlx-host", "omlx-port", "wired-mb", "role", "repo", "ref",
    "local-host", "local-user", "local-group", "peer", "ssh-alias", "evals-subdomain", "mcpfs-subdomain",
    "tunnel-protocol", "client-alive-interval", "client-alive-count-max",
    "server-alive-interval", "server-alive-count-max", "lan-host", "tmux-session",
  ]);
  const boolFlags = new Set([
    "no-omlx", "no-forward-omlx", "no-lan-fallback", "no-shell-alias",
    "bidirectional", "keep-authorized-keys",
    "force-omlx-config", "skip-ssh-test", "with-sudo", "non-interactive", "check",
    "enable-evals", "enable-mcpfs", "help", "h",
  ]);

  for (let i = 0; i < argv.length; i++) {
    let arg = argv[i];
    if (arg === "--") break;
    let eqVal;
    if (arg.startsWith("--") && arg.includes("=")) {
      const idx = arg.indexOf("=");
      eqVal = arg.slice(idx + 1);
      arg = arg.slice(0, idx);
    }
    if (!arg.startsWith("-")) {
      if (!out.mode && ["host", "client", "access", "grok", "evals", "update", "verify", "config"].includes(arg)) {
        out.mode = arg;
        continue;
      }
      die(`Unexpected positional argument: ${arg}`);
    }
    const name = arg.replace(/^-+/, "");
    if (boolFlags.has(name)) {
      out.flags[name] = true;
    } else if (valueFlags.has(name)) {
      const val = eqVal !== undefined ? eqVal : argv[++i];
      if (!val) die(`Option --${name} requires a value.`);
      if (name === "peer") out.peers.push(val);
      else out.flags[name] = val;
    } else {
      die(`Unknown option: ${arg} (use --help)`);
    }
  }
  return out;
}

function printUsage() {
  say(`company-setup (Bun pure JS) — Bootstrap & verify macOS hosts, clients & deterministic Grok Build

Usage:
  bun setup.js <mode> [options]

Modes:
  config    Print all config.toml settings, options, and recommendations.
  host      Configure an always-on macOS host (Cloudflare Tunnel/Access/SSH CA,
            LaunchDaemons, pmset, portless, oMLX, certs-only sshd, deterministic ~/.grok).
  client    Configure a client Mac (~/.ssh/config short-lived Access certs + oMLX LocalForward,
            optional --bidirectional laptop-safe inbound SSH, deterministic ~/.grok).
  access    Configure company-scoped Cloudflare Access helpers without creating a new tunnel.
  grok      Install/sync and verify deterministic ~/.grok (config.toml, omlx-local MCP, skill).
  evals     Deploy the Cloudflare Workers + SQLite Durable Object Evals Platform.
  update    Update all packages to versions.json and verify every version via CLI (--check for read-only).
  verify    Read-only end-to-end verification (auto-detects host or client).

Key options (override config.toml):
  --company <slug>          --apex <domain>           --account-id <id>
  --host <name>             --user <user>             --group <group>
  --team <team>             --emails <csv>            --email-domain <domain>
  --omlx-host <subhost>     --omlx-port <port>        --no-omlx
  --no-forward-omlx         --bidirectional           --local-host <name>
  --local-user <user>       --peer <host[:user]>      --role <host|client>
  --with-sudo               --skip-ssh-test           --non-interactive
  --tunnel-protocol <http2|quic|auto>                 --ssh-alias <host>
  --lan-host <host-or-ip>   --no-lan-fallback         --tmux-session <name>
  --no-shell-alias`);
}

function printConfigGuide(schema) {
  say(`\ncompany-setup configuration (${schema?.meta?.repo || "company-setup"} v${schema?.meta?.schema_version || "1.0"})`);
  say(`${schema?.meta?.description || ""}\n`);
  for (const [sec, tbl] of Object.entries(schema)) {
    if (sec === "meta" || typeof tbl !== "object" || !tbl) continue;
    console.log(`[${sec}]`);
    for (const [k, entry] of Object.entries(tbl)) {
      if (typeof entry !== "object" || !entry) continue;
      console.log(`  ${sec}.${k} = ${JSON.stringify(entry.value)}`);
      if (entry.description) console.log(`    Description : ${entry.description}`);
      if (entry.options) console.log(`    Options     : ${Array.isArray(entry.options) ? entry.options.join(" | ") : entry.options}`);
      if (entry.recommended) console.log(`    Recommended : ${entry.recommended}`);
    }
    console.log("");
  }
}

async function deployCloudflareEvals(cfg) {
  const modPath = join(SCRIPT_DIR || process.cwd(), "apps", "evals-bench", "deploy.js");
  if (!existsSync(modPath)) {
    checkFail(`Missing Cloudflare evals deployer: ${modPath}`);
    return false;
  }
  section(`Deploying Cloudflare Workers + SQLite Durable Object Evals Platform (https://${cfg.evalsSubdomain || "bench"}.${cfg.apex || "acme.example"})`);
  const { deployCloudflareEvals: runDeploy } = await import(modPath);
  return await runDeploy(cfg, { checkPass, checkWarn, checkFail });
}

async function main() {
  const cli = parseCliArgs(process.argv.slice(2));
  if (cli.flags.help || cli.flags.h) { printUsage(); return; }

  const schema = await loadConfig(cli.flags.repo, cli.flags.ref);
  if (cli.mode === "config") { printConfigGuide(schema); return; }

  const emailsFromToml = getVal(schema, "company", "allowed_emails", []);
  const peersFromToml = getVal(schema, "client", "peers", []);

  const cfg = {
    repo: cli.flags.repo || schema?.meta?.repo || "your-org/company-setup",
    ref: cli.flags.ref || schema?.meta?.ref || "main",
    company: cli.flags.company || process.env.COMPANY || getVal(schema, "company", "slug", ""),
    apex: cli.flags.apex || process.env.APEX || getVal(schema, "company", "apex", ""),
    team: cli.flags.team || process.env.TEAM || getVal(schema, "company", "team", ""),
    accountId: cli.flags["account-id"] || process.env.ACCOUNT_ID || getVal(schema, "company", "account_id", ""),
    emails: cli.flags.emails || process.env.EMAILS || (Array.isArray(emailsFromToml) ? emailsFromToml.join(",") : String(emailsFromToml || "")),
    emailDomain: cli.flags["email-domain"] || process.env.EMAIL_DOMAIN || getVal(schema, "company", "allowed_email_domain", ""),
    host: cli.flags.host || process.env.SETUP_HOST || (cli.mode === "client" ? getVal(schema, "client", "target_host", "studio") : getVal(schema, "host", "name", "")),
    user: cli.flags.user || process.env.SSH_USER || (cli.mode === "client" ? getVal(schema, "client", "target_user", "studio") : getVal(schema, "host", "user", "")),
    group: cli.flags.group || process.env.SSH_GROUP || getVal(schema, "host", "group", "staff"),
    wiredMb: Number(cli.flags["wired-mb"] ?? (process.env.WIRED_MB || undefined) ?? getVal(schema, "host", "wired_mb", 0)),
    keepAuthorizedKeys: Boolean(cli.flags["keep-authorized-keys"] || getVal(schema, "host", "keep_authorized_keys", false)),
    tunnelProtocol: cli.flags["tunnel-protocol"] || process.env.TUNNEL_PROTOCOL || getVal(schema, "host", "tunnel_protocol", DEFAULT_TUNNEL_PROTOCOL),
    sshdClientAliveInterval: cli.flags["client-alive-interval"] ?? (process.env.CLIENT_ALIVE_INTERVAL || undefined) ?? getVal(schema, "host", "sshd_client_alive_interval", DEFAULT_CLIENT_ALIVE_INTERVAL),
    sshdClientAliveCountMax: cli.flags["client-alive-count-max"] ?? (process.env.CLIENT_ALIVE_COUNT_MAX || undefined) ?? getVal(schema, "host", "sshd_client_alive_count_max", DEFAULT_CLIENT_ALIVE_COUNT_MAX),
    omlxEnabled: cli.flags["no-omlx"] ? false : Boolean(getVal(schema, "omlx", "enabled", true)),
    omlxHost: cli.flags["omlx-host"] || process.env.OMLX_HOST || getVal(schema, "omlx", "subdomain", "omlx"),
    omlxPort: Number(cli.flags["omlx-port"] ?? process.env.OMLX_PORT ?? getVal(schema, "omlx", "port", 8000)),
    forceOmlxConfig: Boolean(cli.flags["force-omlx-config"] || getVal(schema, "omlx", "force_config", false)),
    forwardOmlx: cli.flags["no-forward-omlx"] ? false : Boolean(getVal(schema, "omlx", "forward_on_clients", true)),
    enableEvals: Boolean(cli.flags["enable-evals"] || getVal(schema, "evals", "enabled", false)),
    evalsSubdomain: cli.flags["evals-subdomain"] || process.env.EVALS_SUBDOMAIN || getVal(schema, "evals", "subdomain", "bench"),
    mcpfsEnabled: Boolean(cli.flags["enable-mcpfs"] || getVal(schema, "mcpfs", "enabled", false)),
    mcpfsSubdomain: cli.flags["mcpfs-subdomain"] || process.env.MCPFS_SUBDOMAIN || getVal(schema, "mcpfs", "subdomain", "mcp"),
    bidirectional: Boolean(cli.flags.bidirectional || getVal(schema, "client", "bidirectional", false)),
    localHost: cli.flags["local-host"] || process.env.LOCAL_HOST || getVal(schema, "client", "local_host", ""),
    localUser: cli.flags["local-user"] || process.env.LOCAL_USER || getVal(schema, "client", "local_user", ""),
    localGroup: cli.flags["local-group"] || process.env.LOCAL_GROUP || getVal(schema, "client", "local_group", "staff"),
    controlPersist: getVal(schema, "client", "control_persist", "10m"),
    serverAliveInterval: cli.flags["server-alive-interval"] ?? (process.env.SERVER_ALIVE_INTERVAL || undefined) ?? getVal(schema, "client", "server_alive_interval", DEFAULT_SERVER_ALIVE_INTERVAL),
    serverAliveCountMax: cli.flags["server-alive-count-max"] ?? (process.env.SERVER_ALIVE_COUNT_MAX || undefined) ?? getVal(schema, "client", "server_alive_count_max", DEFAULT_SERVER_ALIVE_COUNT_MAX),
    lanFallback: cli.flags["no-lan-fallback"] ? false : Boolean(getVal(schema, "client", "lan_fallback", true)),
    lanHost: cli.flags["lan-host"] || process.env.LAN_HOST || getVal(schema, "client", "lan_host", ""),
    tmuxSession: cli.flags["tmux-session"] || process.env.TMUX_SESSION || getVal(schema, "client", "tmux_session", "main"),
    shellAlias: cli.flags["no-shell-alias"] ? false : Boolean(getVal(schema, "client", "shell_alias", true)),
    peers: [...(Array.isArray(peersFromToml) ? peersFromToml : []), ...cli.peers],
    role: cli.flags.role || "",
    withSudo: Boolean(cli.flags["with-sudo"] || getVal(schema, "verify", "with_sudo", false)),
    skipSshTest: Boolean(cli.flags["skip-ssh-test"] || getVal(schema, "verify", "skip_ssh_test", false)),
    nonInteractive: Boolean(cli.flags["non-interactive"] || getVal(schema, "verify", "non_interactive", false)),
  };

  validateUint("omlx-port", cfg.omlxPort);
  try {
    cfg.tunnelProtocol = normalizeTunnelProtocol(cfg.tunnelProtocol);
    cfg.sshdClientAliveInterval = normalizeKeepaliveInt("client-alive-interval", cfg.sshdClientAliveInterval, DEFAULT_CLIENT_ALIVE_INTERVAL);
    cfg.sshdClientAliveCountMax = normalizeKeepaliveInt("client-alive-count-max", cfg.sshdClientAliveCountMax, DEFAULT_CLIENT_ALIVE_COUNT_MAX);
    cfg.serverAliveInterval = normalizeKeepaliveInt("server-alive-interval", cfg.serverAliveInterval, DEFAULT_SERVER_ALIVE_INTERVAL);
    cfg.serverAliveCountMax = normalizeKeepaliveInt("server-alive-count-max", cfg.serverAliveCountMax, DEFAULT_SERVER_ALIVE_COUNT_MAX);
  } catch (err) {
    die(err?.message || String(err));
  }

  let mode = cli.mode;
  if (!mode) {
    if (hasTty() && !cfg.nonInteractive) {
      mode = promptLine("Select mode (config / host / client / grok / verify)", "verify");
    } else {
      printUsage();
      process.exit(1);
    }
  }

  if (mode === "grok") {
    await installGrokConfig(homedir(), cfg);
    section("Verifying deterministic Grok Build setup");
    verifyGrokConfig(homedir(), cfg.omlxPort);
    printSummary();
    return;
  }

  if (mode === "evals") {
    await deployCloudflareEvals(cfg);
    printSummary();
    return;
  }

  if (mode === "update") {
    const checkOnly = Boolean(cli.flags.check);
    const role = cli.flags.role || "";
    updateAllPinnedPackages(homedir(), role, checkOnly);
    if (!checkOnly) await installGrokConfig(homedir(), cfg);
    await checkSecurityAuditSkillLatest(homedir());
    printSummary();
    return;
  }

  if (mode === "access") {
    await runAccessMode(cfg, cli, deployCloudflareEvals);
    printSummary();
    return;
  }

  if (mode === "client") {
    const targetHost = ensureValue(cfg.host, "Target host short name", "studio", true, cfg.nonInteractive);
    const apex = ensureValue(cfg.apex, "Company apex domain", "", true, cfg.nonInteractive);
    const targetUser = ensureValue(cfg.user, "SSH login user on target host", targetHost, true, cfg.nonInteractive);
    const team = ensureValue(cfg.team, "Cloudflare Zero Trust team slug", apex.split(".")[0], true, cfg.nonInteractive);
    validateSlug("host", targetHost);
    validateSlug("apex", apex);
    validateSlug("user", targetUser);
    validateSlug("team", team);
    Object.assign(cfg, { host: targetHost, apex, user: targetUser, team });

    configureSshClientPeer(targetHost, apex, targetUser, team, cfg.forwardOmlx, cfg.omlxPort, cfg.controlPersist, {
      serverAliveInterval: cfg.serverAliveInterval,
      serverAliveCountMax: cfg.serverAliveCountMax,
      lanFallback: cfg.lanFallback,
      lanHost: cfg.lanHost,
      shellAlias: cfg.shellAlias,
      tmuxSession: cfg.tmuxSession,
    });
    if (cfg.bidirectional) await setupInboundSshPeer(cfg);
    updateAllPinnedPackages(homedir(), "client", false);
    await installGrokConfig(homedir(), cfg);
    section("Running post-setup client verification");
    await verifyClient(cfg);
    printSummary();
    return;
  }

  if (mode === "verify") {
    let role = cfg.role;
    if (!role) {
      if (existsSync("/etc/ssh/cloudflare-access-ca.pub") && readdirSync("/Library/LaunchDaemons").some((f) => f.endsWith(".omlx.plist"))) {
        role = "host";
      } else if (existsSync(join(homedir(), ".ssh", "config")) && /company-setup:|access ssh-gen/.test(readFileSync(join(homedir(), ".ssh", "config"), "utf8"))) {
        role = "client";
      } else {
        role = "host";
      }
    }
    if (role === "host") await verifyHost(cfg);
    else if (role === "client") await verifyClient(cfg);
    else die(`Invalid --role '${role}' (expected host or client)`);
    printSummary();
    return;
  }

  if (mode === "host") {
    await runHostSetup(cfg);
    printSummary();
    return;
  }

  die(`Unknown mode '${mode}' (expected config, host, client, access, grok, evals, update, or verify)`);
}

await main();
