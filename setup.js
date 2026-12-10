#!/usr/bin/env bun
/**
 * jewell-labs/company-setup — Pure JS (Bun) bootstrap & verifier.
 *
 * Reads all defaults and structured metadata from config.toml (plus optional
 * gitignored config.local.toml and CLI --flag overrides). Zero npm deps.
 *
 * Usage:
 *   bun setup.js config                    # Print all config.toml settings & recommendations
 *   bun setup.js host [options]            # Provision & verify always-on macOS host
 *   bun setup.js client [options]          # Configure client Mac (+ optional --bidirectional)
 *   bun setup.js grok [options]            # Sync & verify deterministic ~/.grok
 *   bun setup.js verify [options]          # Read-only verification (host or client)
 */

import { existsSync, mkdirSync, chmodSync, copyFileSync, rmSync, writeFileSync, readFileSync, readdirSync, statSync } from "node:fs";
import { homedir, hostname, tmpdir, totalmem, userInfo } from "node:os";
import { dirname, join, resolve } from "node:path";
import { createHash } from "node:crypto";

const SCRIPT_DIR = (() => {
  try {
    const dir = dirname(Bun.fileURLToPath(import.meta.url));
    if (existsSync(join(dir, "config.toml")) && existsSync(join(dir, "scripts", "access-ssh-setup.py"))) {
      return dir;
    }
  } catch {}
  return "";
})();

const WORK_DIR = join(tmpdir(), `company-setup-${process.pid}-${Date.now()}`);
mkdirSync(WORK_DIR, { recursive: true });
process.on("exit", () => {
  try { rmSync(WORK_DIR, { recursive: true, force: true }); } catch {}
});

const SLUG_RE = /^[A-Za-z0-9._-]+$/;
const UINT_RE = /^[0-9]+$/;

let PASS = 0;
let WARN = 0;
let SKIP = 0;
let FAIL = 0;
let EPHEMERAL_CF_TOKEN = "";

const say = (msg) => console.log(msg);
const section = (title) => console.log(`\n==> ${title}`);
const die = (msg) => { console.error(`ERROR: ${msg}`); process.exit(1); };
const checkPass = (msg) => { console.log(`  [PASS] ${msg}`); PASS++; };
const checkWarn = (msg) => { console.log(`  [WARN] ${msg}`); WARN++; };
const checkSkip = (msg) => { console.log(`  [SKIP] ${msg}`); SKIP++; };
const checkFail = (msg) => { console.log(`  [FAIL] ${msg}`); FAIL++; };

function sh(cmd, opts = {}) {
  const res = Bun.spawnSync(cmd, {
    stdout: opts.inherit ? "inherit" : "pipe",
    stderr: opts.inherit ? "inherit" : "pipe",
    stdin: opts.stdin ?? (opts.inherit ? "inherit" : "ignore"),
    env: opts.env ? { ...process.env, ...opts.env } : process.env,
    cwd: opts.cwd,
  });
  return {
    ok: res.exitCode === 0,
    code: res.exitCode,
    stdout: res.stdout ? new TextDecoder().decode(res.stdout) : "",
    stderr: res.stderr ? new TextDecoder().decode(res.stderr) : "",
  };
}

function validateSlug(label, val) {
  if (!val || !SLUG_RE.test(String(val))) {
    die(`Invalid value for ${label}: '${val}' (allowed: letters, digits, '.', '_', '-')`);
  }
}

function validateUint(label, val) {
  if (!UINT_RE.test(String(val))) {
    die(`Invalid integer for ${label}: '${val}'`);
  }
}

function defaultLocalHost() {
  const r = sh(["scutil", "--get", "LocalHostName"]);
  const raw = (r.ok ? r.stdout.trim() : hostname().split(".")[0]) || "mac";
  return raw.toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/^-+|-+$/g, "") || "mac";
}

function computeWiredMb() {
  const totalMb = Math.floor(totalmem() / (1024 * 1024));
  return totalMb > 0 ? Math.floor((totalMb * 29) / 32) : 29696;
}

function userHomeDir(user) {
  const r = sh(["dscl", ".", "-read", `/Users/${user}`, "NFSHomeDirectory"]);
  if (r.ok) {
    const parts = r.stdout.trim().split(/\s+/);
    if (parts[1]) return parts[1];
  }
  return user === userInfo().username ? homedir() : `/Users/${user}`;
}

function userPrimaryGroup(user) {
  const r = sh(["id", "-gn", user]);
  return r.ok ? r.stdout.trim() : "staff";
}

function findCloudflared() {
  for (const p of ["/opt/homebrew/bin/cloudflared", "/usr/local/bin/cloudflared", Bun.which("cloudflared")]) {
    if (p && existsSync(p)) return p;
  }
  return "";
}

function hasTty() {
  try {
    const fd = Bun.spawnSync(["/bin/sh", "-c", ": <> /dev/tty"]);
    return fd.exitCode === 0;
  } catch {
    return false;
  }
}

function promptLine(question, defaultVal = "", secret = false) {
  if (!hasTty()) return defaultVal;
  const suffix = defaultVal ? ` [${defaultVal}]` : "";
  const label = secret ? `${question} (hidden): ` : `${question}${suffix}: `;
  const cmd = secret
    ? `printf '%s' "$1" >/dev/tty; stty -echo </dev/tty; IFS= read -r val </dev/tty; stty echo </dev/tty; printf '\\n' >/dev/tty; printf '%s' "$val"`
    : `printf '%s' "$1" >/dev/tty; IFS= read -r val </dev/tty; printf '%s' "$val"`;
  const r = sh(["/bin/sh", "-c", cmd, "_", label]);
  const ans = r.stdout.trim();
  return ans || defaultVal;
}

function ensureValue(current, label, fallback, required, nonInteractive) {
  if (current !== undefined && current !== null && String(current).trim() !== "") return String(current).trim();
  if (nonInteractive || !hasTty()) {
    if (fallback) return String(fallback);
    if (required) die(`Missing required setting: ${label}`);
    return "";
  }
  const ans = promptLine(label, fallback || "", false);
  if (!ans && required) die(`${label} is required.`);
  return ans;
}

async function fetchAsset(relPath, dstPath, repo, ref) {
  if (SCRIPT_DIR) {
    const local = join(SCRIPT_DIR, relPath);
    if (existsSync(local)) {
      mkdirSync(dirname(dstPath), { recursive: true });
      copyFileSync(local, dstPath);
      return true;
    }
  }
  const url = `https://raw.githubusercontent.com/${repo}/${ref}/${relPath}`;
  const resp = await fetch(url);
  if (!resp.ok) return false;
  mkdirSync(dirname(dstPath), { recursive: true });
  await Bun.write(dstPath, await resp.arrayBuffer());
  return true;
}

async function loadConfig(repoOverride, refOverride) {
  let rawText = "";
  if (SCRIPT_DIR && existsSync(join(SCRIPT_DIR, "config.toml"))) {
    rawText = readFileSync(join(SCRIPT_DIR, "config.toml"), "utf8");
  } else {
    const repo = repoOverride || process.env.COMPANY_SETUP_REPO || "jewell-labs/company-setup";
    const ref = refOverride || process.env.COMPANY_SETUP_REF || "main";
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
    "local-host", "local-user", "local-group", "peer", "ssh-alias",
  ]);
  const boolFlags = new Set([
    "no-omlx", "no-forward-omlx", "bidirectional", "keep-authorized-keys",
    "force-omlx-config", "skip-ssh-test", "with-sudo", "non-interactive", "check", "help", "h",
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
      if (!out.mode && ["host", "client", "access", "grok", "update", "verify", "config"].includes(arg)) {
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
  grok      Install/sync and verify deterministic ~/.grok (config.toml, omlx-local MCP, skill).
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
  --ssh-alias <host>        (access mode: existing SSH host to reuse)`);
}

function printConfigGuide(schema) {
  say(`\ncompany-setup configuration (${schema?.meta?.repo || "jewell-labs/company-setup"} v${schema?.meta?.schema_version || "1.0"})`);
  say(`${schema?.meta?.description || ""}\n`);
  for (const [sec, tbl] of Object.entries(schema)) {
    if (sec === "meta" || typeof tbl !== "object" || !tbl) continue;
    console.log(`[${sec}]`);
    for (const [k, entry] of Object.entries(tbl)) {
      if (typeof entry !== "object" || !entry) continue;
      const val = JSON.stringify(entry.value);
      console.log(`  ${sec}.${k} = ${val}`);
      if (entry.description) console.log(`    Description : ${entry.description}`);
      if (entry.options) console.log(`    Options     : ${Array.isArray(entry.options) ? entry.options.join(" | ") : entry.options}`);
      if (entry.recommended) console.log(`    Recommended : ${entry.recommended}`);
    }
    console.log("");
  }
}

function ensureBrewPkg(bin, formula) {
  if (Bun.which(bin) || existsSync(`/opt/homebrew/bin/${bin}`) || existsSync(`/usr/local/bin/${bin}`)) return;
  const brew = Bun.which("brew") || (existsSync("/opt/homebrew/bin/brew") ? "/opt/homebrew/bin/brew" : "");
  if (!brew) die(`Required tool '${bin}' missing and Homebrew is not installed.`);
  say(`Installing ${formula} via Homebrew...`);
  const r = sh([brew, "install", formula], { inherit: true });
  if (!r.ok) die(`Failed to install ${formula} via Homebrew.`);
}

function daemonState(label) {
  const r = sh(["launchctl", "print", `system/${label}`]);
  return r.ok ? r.stdout : "";
}

function reloadDaemonIfNeeded(stagedPlist, label, forceReload, isOneshot) {
  const dst = `/Library/LaunchDaemons/${label}.plist`;
  const stagedBuf = readFileSync(stagedPlist);
  const plistSame = existsSync(dst) && Buffer.compare(stagedBuf, readFileSync(dst)) === 0;
  const info = daemonState(label);
  const state = (info.match(/state = ([^\n]+)/)?.[1] || "").trim();
  const exitCode = (info.match(/last exit code = ([^\n]+)/)?.[1] || "").trim();
  const healthy = isOneshot ? (exitCode === "0" || state === "running") : state === "running";

  if (plistSame && !forceReload && healthy) {
    say(`LaunchDaemon ${label} unchanged and healthy (skipping reload).`);
    return;
  }

  const inst = sh(["sudo", "install", "-o", "root", "-g", "wheel", "-m", "644", stagedPlist, dst], { inherit: true });
  if (!inst.ok) die(`Failed to install ${dst}`);

  if (process.env.SSH_CONNECTION && label.endsWith("-tunnel")) {
    say(`Reloading tunnel LaunchDaemon ${label} in background to avoid SSH lockout...`);
    sh([
      "sudo", "nohup", "/bin/sh", "-c",
      'label="$1"; dst="$2"; launchctl bootout "system/$label" 2>/dev/null || true; i=0; while [ "$i" -lt 25 ]; do launchctl print "system/$label" >/dev/null 2>&1 || break; sleep 0.2; i=$((i+1)); done; launchctl bootstrap system "$dst"; launchctl enable "system/$label"',
      "_", label, dst,
    ]);
    Bun.sleepSync(2000);
    return;
  }

  sh(["sudo", "launchctl", "bootout", `system/${label}`]);
  for (let i = 0; i < 25; i++) {
    if (!daemonState(label)) break;
    Bun.sleepSync(200);
  }
  const boot = sh(["sudo", "launchctl", "bootstrap", "system", dst], { inherit: true });
  if (!boot.ok) die(`Failed to bootstrap ${dst}`);
  sh(["sudo", "launchctl", "enable", `system/${label}`]);
}

function sha256Files(paths) {
  const h = createHash("sha256");
  for (const p of paths) {
    if (existsSync(p)) h.update(readFileSync(p));
  }
  return h.digest("hex");
}

function resolveCfToken(company, nonInteractive) {
  const kcService = `${company}-cf-admin`;
  const kcAccount = userInfo().username;
  if (process.env.CF_API_TOKEN) return process.env.CF_API_TOKEN.trim();
  const kc = sh(["security", "find-generic-password", "-s", kcService, "-a", kcAccount, "-w"]);
  if (kc.ok && kc.stdout.trim()) {
    say(`Using Cloudflare API token from macOS Keychain (${kcService}).`);
    return kc.stdout.trim();
  }
  if (nonInteractive) {
    die(`CF_API_TOKEN not set and Keychain item '${kcService}' not found in --non-interactive mode.`);
  }
  const tok = promptLine("Cloudflare API token (Zone/Tunnel/Access permissions)", "", true);
  if (!tok) die("Cloudflare API token is required for Cloudflare provisioning.");
  const save = sh(["security", "-i"], {
    stdin: new TextEncoder().encode(`add-generic-password -U -s ${kcService} -a ${kcAccount} -w ${tok}\n`),
  });
  if (save.ok) say(`Saved Cloudflare API token to macOS Keychain (${kcService}).`);
  return tok;
}

async function installGrokConfig(targetHome, cfg) {
  const grokDir = join(targetHome, ".grok");
  const mcpDir = join(grokDir, "mcp");
  const skillDir = join(grokDir, "skills", "local-first-coding");
  const hooksDir = join(grokDir, "hooks");
  const agentsDir = join(grokDir, "agents");

  section(`Installing deterministic Grok Build config (${grokDir})`);
  mkdirSync(mcpDir, { recursive: true });
  mkdirSync(skillDir, { recursive: true });
  mkdirSync(hooksDir, { recursive: true });
  mkdirSync(agentsDir, { recursive: true });

  const cfgTpl = join(WORK_DIR, "grok-config.toml");
  const mcpSrc = join(WORK_DIR, "omlx-local-mcp.js");
  const skillSrc = join(WORK_DIR, "local-first-coding.md");
  const versionsSrc = join(WORK_DIR, "versions.json");
  const hookScriptSrc = join(WORK_DIR, "check-versions.js");
  const hookDefSrc = join(WORK_DIR, "session-start-versions.json");
  const repoHookScriptSrc = join(WORK_DIR, "repo-context.js");
  const repoHookDefSrc = join(WORK_DIR, "session-start-repo-context.json");
  const syncHookScriptSrc = join(WORK_DIR, "check-company-setup.js");
  const syncHookDefSrc = join(WORK_DIR, "session-start-company-setup.json");
  const statuslineSrc = join(WORK_DIR, "statusline.sh");
  const statusStateShSrc = join(WORK_DIR, "statusline-state.sh");
  const statusStateJsonSrc = join(WORK_DIR, "statusline-state.json");
  const localCoderAgentSrc = join(WORK_DIR, "local-coder.md");

  if (!(await fetchAsset(".grok/config.toml", cfgTpl, cfg.repo, cfg.ref))) die("Failed to fetch .grok/config.toml");
  if (!(await fetchAsset(".grok/mcp/omlx-local-mcp.js", mcpSrc, cfg.repo, cfg.ref))) die("Failed to fetch .grok/mcp/omlx-local-mcp.js");
  if (!(await fetchAsset(".grok/skills/local-first-coding/SKILL.md", skillSrc, cfg.repo, cfg.ref))) die("Failed to fetch .grok/skills/local-first-coding/SKILL.md");
  if (!(await fetchAsset("versions.json", versionsSrc, cfg.repo, cfg.ref))) die("Failed to fetch versions.json");
  if (!(await fetchAsset(".grok/hooks/check-versions.js", hookScriptSrc, cfg.repo, cfg.ref))) die("Failed to fetch .grok/hooks/check-versions.js");
  if (!(await fetchAsset(".grok/hooks/session-start-versions.json", hookDefSrc, cfg.repo, cfg.ref))) die("Failed to fetch .grok/hooks/session-start-versions.json");
  if (!(await fetchAsset(".grok/hooks/repo-context.js", repoHookScriptSrc, cfg.repo, cfg.ref))) die("Failed to fetch .grok/hooks/repo-context.js");
  if (!(await fetchAsset(".grok/hooks/session-start-repo-context.json", repoHookDefSrc, cfg.repo, cfg.ref))) die("Failed to fetch .grok/hooks/session-start-repo-context.json");
  if (!(await fetchAsset(".grok/hooks/check-company-setup.js", syncHookScriptSrc, cfg.repo, cfg.ref))) die("Failed to fetch .grok/hooks/check-company-setup.js");
  if (!(await fetchAsset(".grok/hooks/session-start-company-setup.json", syncHookDefSrc, cfg.repo, cfg.ref))) die("Failed to fetch .grok/hooks/session-start-company-setup.json");
  if (!(await fetchAsset(".grok/statusline.sh", statuslineSrc, cfg.repo, cfg.ref))) die("Failed to fetch .grok/statusline.sh");
  if (!(await fetchAsset(".grok/hooks/statusline-state.sh", statusStateShSrc, cfg.repo, cfg.ref))) die("Failed to fetch .grok/hooks/statusline-state.sh");
  if (!(await fetchAsset(".grok/hooks/statusline-state.json", statusStateJsonSrc, cfg.repo, cfg.ref))) die("Failed to fetch .grok/hooks/statusline-state.json");
  if (!(await fetchAsset(".grok/agents/local-coder.md", localCoderAgentSrc, cfg.repo, cfg.ref))) die("Failed to fetch .grok/agents/local-coder.md");

  let rendered = readFileSync(cfgTpl, "utf8").replaceAll("__HOME__", targetHome);
  if (cfg.omlxPort !== 8000) {
    rendered = rendered.replace("http://127.0.0.1:8000/v1", `http://127.0.0.1:${cfg.omlxPort}/v1`);
  }

  const dstCfg = join(grokDir, "config.toml");
  if (existsSync(dstCfg) && readFileSync(dstCfg, "utf8") !== rendered) {
    const ts = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 15);
    const bak = `${dstCfg}.bak-${ts}`;
    copyFileSync(dstCfg, bak);
    say(`Backed up existing ${dstCfg} to ${bak}`);
  }
  writeFileSync(dstCfg, rendered, "utf8");
  chmodSync(dstCfg, 0o600);

  const dstMcp = join(mcpDir, "omlx-local-mcp.js");
  copyFileSync(mcpSrc, dstMcp);
  chmodSync(dstMcp, 0o755);

  const dstSkill = join(skillDir, "SKILL.md");
  copyFileSync(skillSrc, dstSkill);
  chmodSync(dstSkill, 0o644);

  const dstVersions = join(grokDir, "versions.json");
  copyFileSync(versionsSrc, dstVersions);
  chmodSync(dstVersions, 0o644);

  const dstHookScript = join(hooksDir, "check-versions.js");
  copyFileSync(hookScriptSrc, dstHookScript);
  chmodSync(dstHookScript, 0o755);

  const dstHookDef = join(hooksDir, "session-start-versions.json");
  const renderedHookDef = readFileSync(hookDefSrc, "utf8").replaceAll("__HOME__", targetHome);
  writeFileSync(dstHookDef, renderedHookDef, "utf8");
  chmodSync(dstHookDef, 0o644);

  const dstRepoHookScript = join(hooksDir, "repo-context.js");
  copyFileSync(repoHookScriptSrc, dstRepoHookScript);
  chmodSync(dstRepoHookScript, 0o755);

  const dstRepoHookDef = join(hooksDir, "session-start-repo-context.json");
  const renderedRepoHookDef = readFileSync(repoHookDefSrc, "utf8").replaceAll("__HOME__", targetHome);
  writeFileSync(dstRepoHookDef, renderedRepoHookDef, "utf8");
  chmodSync(dstRepoHookDef, 0o644);

  const dstSyncHookScript = join(hooksDir, "check-company-setup.js");
  copyFileSync(syncHookScriptSrc, dstSyncHookScript);
  chmodSync(dstSyncHookScript, 0o755);

  const dstSyncHookDef = join(hooksDir, "session-start-company-setup.json");
  const renderedSyncHookDef = readFileSync(syncHookDefSrc, "utf8").replaceAll("__HOME__", targetHome);
  writeFileSync(dstSyncHookDef, renderedSyncHookDef, "utf8");
  chmodSync(dstSyncHookDef, 0o644);

  const gitHead = sh(["git", "-C", SCRIPT_DIR, "rev-parse", "HEAD"]);
  if (gitHead.ok && gitHead.stdout.trim()) {
    writeFileSync(join(grokDir, "company-setup.commit"), gitHead.stdout.trim() + "\n", "utf8");
  }

  const dstStatusline = join(grokDir, "statusline.sh");
  copyFileSync(statuslineSrc, dstStatusline);
  chmodSync(dstStatusline, 0o755);

  const dstStatusStateSh = join(hooksDir, "statusline-state.sh");
  copyFileSync(statusStateShSrc, dstStatusStateSh);
  chmodSync(dstStatusStateSh, 0o755);

  const dstStatusStateJson = join(hooksDir, "statusline-state.json");
  copyFileSync(statusStateJsonSrc, dstStatusStateJson);
  chmodSync(dstStatusStateJson, 0o644);

  const dstLocalCoderAgent = join(agentsDir, "local-coder.md");
  copyFileSync(localCoderAgentSrc, dstLocalCoderAgent);
  chmodSync(dstLocalCoderAgent, 0o644);

  ensurePinnedGrok(targetHome, dstCfg, rendered);
  say("Installed deterministic ~/.grok/config.toml, omlx-local MCP, local-first-coding skill, versions.json, SessionStart version-check hook, and custom statusline.");
}

function loadVersionsLock() {
  const pinPath = join(SCRIPT_DIR || process.cwd(), "versions.json");
  return JSON.parse(readFileSync(pinPath, "utf8"));
}

function grokPinSpec() {
  const lock = loadVersionsLock();
  const spec = lock?.packages?.grok;
  if (!spec?.pinned) die("versions.json has no packages.grok.pinned");
  return spec;
}

function extractPackageVersion(name, spec, targetHome) {
  const cmd = (spec.command || []).map((c) => c.replaceAll("__HOME__", targetHome));
  if (name === "grok") {
    const bin = grokBinary(targetHome);
    if (bin) cmd[0] = bin;
  }
  let r;
  try {
    r = sh(cmd);
  } catch {
    return { ok: false, version: "", raw: "" };
  }
  const raw = `${r.stdout}\n${r.stderr}`.trim();
  if (!r.ok) return { ok: false, version: "", raw };
  const m = raw.match(new RegExp(spec.regex));
  return { ok: Boolean(m?.[1]), version: m ? m[1].trim() : "", raw };
}

function versionMatchesSpec(spec, extracted) {
  if (!extracted.ok || extracted.version !== spec.pinned) return false;
  if (spec.public_stable && !extracted.raw.includes(`public ${spec.public_stable}`)) return false;
  return true;
}

function detectRole(targetHome, overrideRole) {
  if (overrideRole === "host" || overrideRole === "client") return overrideRole;
  return existsSync(join(targetHome, ".omlx", "bin", "omlx")) ? "host" : "client";
}

function verifyAllPinnedVersions(targetHome, roleOverride = "") {
  const lock = loadVersionsLock();
  const role = detectRole(targetHome, roleOverride);
  for (const [name, spec] of Object.entries(lock.packages || {})) {
    const optionalHere = role !== "host" && Boolean(spec.optional_on_client);
    const ex = extractPackageVersion(name, spec, targetHome);
    if (!ex.ok) {
      if (optionalHere) checkSkip(`${name}: not installed (optional on client; pinned ${spec.pinned})`);
      else checkFail(`${name}: NOT INSTALLED (pinned ${spec.pinned})`);
      continue;
    }
    if (versionMatchesSpec(spec, ex)) {
      const extra = spec.public_stable ? ` (public ${spec.public_stable})` : "";
      checkPass(`${name} ${ex.version}${extra} matches versions.json`);
    } else {
      const hint = (spec.upgrade_hint || "").replaceAll("__PINNED__", spec.pinned);
      checkFail(`${name} ${ex.version} != pinned ${spec.pinned}${spec.public_stable ? ` public ${spec.public_stable}` : ""} (run: ${hint || "bun setup.js update"})`);
    }
  }
}

function updateAllPinnedPackages(targetHome, roleOverride = "", checkOnly = false) {
  const lock = loadVersionsLock();
  const role = detectRole(targetHome, roleOverride);
  section(`${checkOnly ? "Checking" : "Updating"} all pinned packages against versions.json (role: ${role})`);
  for (const [name, spec] of Object.entries(lock.packages || {})) {
    const optionalHere = role !== "host" && Boolean(spec.optional_on_client);
    const before = extractPackageVersion(name, spec, targetHome);
    if (!before.ok && optionalHere) {
      checkSkip(`${name}: not installed (optional on client; pinned ${spec.pinned})`);
      continue;
    }
    if (versionMatchesSpec(spec, before)) {
      const extra = spec.public_stable ? ` (public ${spec.public_stable})` : "";
      checkPass(`${name} ${before.version}${extra} already matches versions.json`);
      continue;
    }
    if (checkOnly) {
      checkFail(`${name}: installed=${before.version || "missing"} != pinned=${spec.pinned} (run: bun setup.js update)`);
      continue;
    }
    const updateCmd = (spec.update_cmd || "").replaceAll("__PINNED__", spec.pinned).replaceAll("__HOME__", targetHome);
    if (!updateCmd) {
      checkFail(`${name}: installed=${before.version || "missing"} != pinned=${spec.pinned} (no update_cmd in versions.json)`);
      continue;
    }
    say(`  -> updating ${name} (${before.version || "missing"} -> ${spec.pinned}): ${updateCmd}`);
    const run = sh(["bash", "-lc", updateCmd], { inherit: true });
    if (!run.ok) {
      checkFail(`${name}: update command exited ${run.code}`);
      continue;
    }
    const after = extractPackageVersion(name, spec, targetHome);
    if (versionMatchesSpec(spec, after)) {
      const extra = spec.public_stable ? ` (public ${spec.public_stable})` : "";
      checkPass(`${name} updated and verified via CLI: ${after.version}${extra}`);
    } else {
      checkFail(`${name}: after update, CLI reported '${after.version || "missing"}' != pinned '${spec.pinned}'`);
    }
  }
}

function grokBinary(targetHome) {
  return [join(targetHome, ".grok", "bin", "grok"), join(targetHome, ".local", "bin", "grok")].find((p) => existsSync(p)) || "";
}

function grokVersionText(bin) {
  if (!bin) return "";
  const r = sh([bin, "--version"]);
  return `${r.stdout}\n${r.stderr}`;
}

function ensurePinnedGrok(targetHome, dstCfg, rendered) {
  const spec = grokPinSpec();
  const pointer = sh(["curl", "-fsSL", "--max-time", "20", "https://x.ai/cli/stable"]);
  const stable = pointer.ok ? pointer.stdout.trim().split(/\s+/)[0] : "";
  if (!stable) {
    checkWarn("Could not read https://x.ai/cli/stable; installing the versions.json pin only");
  } else if (spec.public_stable && stable !== spec.public_stable) {
    die(`https://x.ai/cli/stable is ${stable}; versions.json public_stable is ${spec.public_stable}. Pin that stable release, then rerun.`);
  }

  let bin = grokBinary(targetHome);
  if (!bin) {
    section(`Installing latest stable Grok (pin ${spec.pinned}, public ${spec.public_stable || "unset"})`);
    const inst = sh(["bash", "-lc", "curl -fsSL https://x.ai/cli/install.sh | bash"], { inherit: true });
    if (!inst.ok) die("Grok stable installer failed");
    writeFileSync(dstCfg, rendered, "utf8");
    chmodSync(dstCfg, 0o600);
    bin = grokBinary(targetHome);
  }
  if (!bin) die("grok binary not found after install");

  const upd = sh([bin, "update"], { inherit: true });
  if (!upd.ok) die("grok update failed");
  if (readFileSync(dstCfg, "utf8") !== rendered) {
    writeFileSync(dstCfg, rendered, "utf8");
    chmodSync(dstCfg, 0o600);
  }

  const text = grokVersionText(bin);
  const got = (text.match(/grok\s+([0-9]+\.[0-9]+\.[0-9]+)/) || [])[1] || "";
  if (got !== spec.pinned) {
    die(`grok ${got || "unknown"} != versions.json pin ${spec.pinned} (${text.trim()})`);
  }
  if (spec.public_stable && !text.includes(`public ${spec.public_stable}`)) {
    die(`grok ${got} does not report public ${spec.public_stable}: ${text.trim()}`);
  }
  checkPass(`grok ${got} (public ${spec.public_stable}) matches versions.json`);
}

function verifyGrokConfig(targetHome, omlxPort) {
  const grokDir = join(targetHome, ".grok");
  const cfgPath = join(grokDir, "config.toml");
  const mcpPath = join(grokDir, "mcp", "omlx-local-mcp.js");
  const skillPath = join(grokDir, "skills", "local-first-coding", "SKILL.md");

  if (existsSync(cfgPath)) {
    const text = readFileSync(cfgPath, "utf8");
    const required = [
      "[managed_mcps]",
      "enabled = false",
      "gateway_tools_enabled = false",
      "managed_config = false",
      "[compat.cursor]",
      "[compat.claude]",
      "[model_providers.omlx]",
      "[mcp_servers.omlx-local]",
      `${targetHome}/.grok/mcp/omlx-local-mcp.js`,
      "[ui.status_line]",
      "[permission]",
    ];
    if (required.every((r) => text.includes(r))) {
      checkPass(`${cfgPath} enforces deterministic lockdown + permissions + statusline + omlx-local MCP`);
    } else {
      checkFail(`${cfgPath} missing required deterministic lockdown, permissions, statusline, or omlx-local MCP entries`);
    }
  } else {
    checkFail(`${cfgPath} missing`);
  }

  if (existsSync(mcpPath) && (statSync(mcpPath).mode & 0o111) !== 0) {
    const payload =
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } }) + "\n" +
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n";
    const r = sh([process.execPath, mcpPath], {
      stdin: new TextEncoder().encode(payload),
      env: { OMLX_BASE_URL: `http://127.0.0.1:${omlxPort}` },
    });
    const lines = r.stdout.trim().split("\n").filter(Boolean);
    let ok = false;
    try {
      const r1 = JSON.parse(lines[0] || "{}");
      const r2 = JSON.parse(lines[1] || "{}");
      const names = (r2?.result?.tools || []).map((t) => t.name);
      ok = r1?.result?.serverInfo?.name === "omlx-local" && names.includes("list_local_models") && names.includes("run_local_coder");
    } catch {}
    if (ok) checkPass(`${mcpPath} passes Bun MCP JSON-RPC initialize & tools/list handshake`);
    else checkFail(`${mcpPath} failed MCP JSON-RPC handshake`);
  } else {
    checkFail(`${mcpPath} missing or not executable`);
  }

  if (existsSync(skillPath)) checkPass(`${skillPath} present`);
  else checkFail(`${skillPath} missing`);

  const versionsPath = join(grokDir, "versions.json");
  const hookScriptPath = join(grokDir, "hooks", "check-versions.js");
  const hookDefPath = join(grokDir, "hooks", "session-start-versions.json");

  if (existsSync(versionsPath)) checkPass(`${versionsPath} present`);
  else checkFail(`${versionsPath} missing`);

  verifyAllPinnedVersions(targetHome);

  if (existsSync(hookScriptPath) && (statSync(hookScriptPath).mode & 0o111) !== 0) {
    const r = sh([process.execPath, hookScriptPath], { env: { SKIP_UPSTREAM_CHECK: "1" } });
    let ok = false;
    try { JSON.parse(r.stdout.trim() || "{}"); ok = r.ok; } catch {}
    if (ok) checkPass(`${hookScriptPath} executable and returns valid SessionStart JSON`);
    else checkFail(`${hookScriptPath} failed execution or returned invalid JSON`);
  } else {
    checkFail(`${hookScriptPath} missing or not executable`);
  }

  if (existsSync(hookDefPath) && readFileSync(hookDefPath, "utf8").includes(`${targetHome}/.grok/hooks/check-versions.js`)) {
    checkPass(`${hookDefPath} configured for SessionStart`);
  } else {
    checkFail(`${hookDefPath} missing or unrendered`);
  }

  const repoHookScriptPath = join(grokDir, "hooks", "repo-context.js");
  const repoHookDefPath = join(grokDir, "hooks", "session-start-repo-context.json");
  if (existsSync(repoHookScriptPath) && (statSync(repoHookScriptPath).mode & 0o111) !== 0) {
    const rRepo = sh([process.execPath, repoHookScriptPath], { env: { SKIP_GH_PR_CHECK: "1" } });
    const rTmp = sh([process.execPath, repoHookScriptPath], { cwd: "/tmp", env: { SKIP_GH_PR_CHECK: "1" } });
    let ok = false;
    try {
      JSON.parse(rRepo.stdout.trim() || "{}");
      const tmpObj = JSON.parse(rTmp.stdout.trim() || "{}");
      ok = rRepo.ok && rTmp.ok && Object.keys(tmpObj).length === 0;
    } catch {}
    if (ok) checkPass(`${repoHookScriptPath} works in both Git repos and non-Git directories (/tmp)`);
    else checkFail(`${repoHookScriptPath} failed execution or returned invalid JSON`);
  } else {
    checkFail(`${repoHookScriptPath} missing or not executable`);
  }
  if (existsSync(repoHookDefPath) && readFileSync(repoHookDefPath, "utf8").includes(`${targetHome}/.grok/hooks/repo-context.js`)) {
    checkPass(`${repoHookDefPath} configured for SessionStart`);
  } else {
    checkFail(`${repoHookDefPath} missing or unrendered`);
  }

  const statuslinePath = join(grokDir, "statusline.sh");
  const statusStateShPath = join(grokDir, "hooks", "statusline-state.sh");
  const statusStateJsonPath = join(grokDir, "hooks", "statusline-state.json");
  if (
    existsSync(statuslinePath) &&
    (statSync(statuslinePath).mode & 0o111) !== 0 &&
    existsSync(statusStateShPath) &&
    (statSync(statusStateShPath).mode & 0o111) !== 0 &&
    existsSync(statusStateJsonPath)
  ) {
    checkPass(`Custom statusline (${statuslinePath}) + state hook installed`);
  } else {
    checkFail(`Custom statusline or state hook missing in ${grokDir}`);
  }

  const localCoderAgentPath = join(grokDir, "agents", "local-coder.md");
  if (existsSync(localCoderAgentPath)) checkPass(`${localCoderAgentPath} present`);
  else checkFail(`${localCoderAgentPath} missing`);

  const syncHookScriptPath = join(grokDir, "hooks", "check-company-setup.js");
  const syncHookDefPath = join(grokDir, "hooks", "session-start-company-setup.json");
  if (existsSync(syncHookScriptPath) && (statSync(syncHookScriptPath).mode & 0o111) !== 0) {
    const r = sh([process.execPath, syncHookScriptPath], { env: { SKIP_REMOTE_CHECK: "1" } });
    let ok = false;
    try { JSON.parse(r.stdout.trim() || "{}"); ok = r.ok; } catch {}
    if (ok) checkPass(`${syncHookScriptPath} executable and returns valid SessionStart JSON`);
    else checkFail(`${syncHookScriptPath} failed execution or returned invalid JSON`);
  } else {
    checkFail(`${syncHookScriptPath} missing or not executable`);
  }
  if (existsSync(syncHookDefPath) && readFileSync(syncHookDefPath, "utf8").includes(`${targetHome}/.grok/hooks/check-company-setup.js`)) {
    checkPass(`${syncHookDefPath} configured for SessionStart`);
  } else {
    checkFail(`${syncHookDefPath} missing or unrendered`);
  }
}

function configureSshClientPeer(targetHost, apex, targetUser, team, forwardOmlx, omlxPort, controlPersist) {
  ensureBrewPkg("cloudflared", "cloudflared");
  const cfd = findCloudflared();
  if (!cfd) die("cloudflared binary not found after install.");

  const fqdn = `${targetHost}.${apex}`;
  const sshDir = join(homedir(), ".ssh");
  const cfgPath = join(sshDir, "config");
  mkdirSync(sshDir, { recursive: true });
  chmodSync(sshDir, 0o700);

  section(`Updating ~/.ssh/config for ${targetHost} (${fqdn})${forwardOmlx ? ` + oMLX LocalForward (${omlxPort})` : ""}`);

  const startMarker = `# >>> company-setup:${targetHost} >>>`;
  const endMarker = `# <<< company-setup:${targetHost} <<<`;

  const kexOut = sh(["ssh", "-Q", "kex"]);
  const kexSet = new Set(kexOut.ok ? kexOut.stdout.split("\n") : []);
  const pqAlgs = ["mlkem768x25519-sha256", "sntrup761x25519-sha512"].filter((a) => kexSet.has(a));
  const kexLine = pqAlgs.length ? `KexAlgorithms ^${pqAlgs.join(",")}` : "";

  const fwdLines = forwardOmlx
    ? `\n  LocalForward 127.0.0.1:${omlxPort} 127.0.0.1:${omlxPort}\n  ControlMaster auto\n  ControlPath ~/.ssh/cm-%r@%h:%p\n  ControlPersist ${controlPersist}`
    : "";

  const block = `${startMarker}
Host ${targetHost}
  HostName ${fqdn}${fwdLines}

Match host ${fqdn} exec "${cfd} access ssh-gen --hostname %h"
  User ${targetUser}
  ProxyCommand ${cfd} --edge-ip-version 4 access ssh --hostname %h
  IdentityFile ~/.cloudflared/${fqdn}-cf_key
  CertificateFile ~/.cloudflared/${fqdn}-cf_key-cert.pub
  IdentitiesOnly yes
${endMarker}`;

  const orig = existsSync(cfgPath) ? readFileSync(cfgPath, "utf8") : "";
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const body = orig.replace(new RegExp(`\\n?${esc(startMarker)}[\\s\\S]*?${esc(endMarker)}\\n?`, "g"), "\n");

  const lines = body.split("\n");
  const cleaned = [];
  let inConflict = false;
  let commentedAny = false;
  for (const line of lines) {
    const stripped = line.trim();
    const isHeader = /^(Host|Match)\s+/i.test(stripped);
    if (isHeader) {
      inConflict = false;
      const mHost = stripped.match(/^Host\s+(.+)$/i);
      const mMatch = stripped.match(/^Match\s+.*\bhost\s+([^\s]+)/i);
      if (mHost && mHost[1].split(/\s+/).some((p) => p === targetHost || p === fqdn)) inConflict = true;
      else if (mMatch && mMatch[1].split(",").some((p) => p === targetHost || p === fqdn)) inConflict = true;
      if (inConflict) {
        commentedAny = true;
        cleaned.push(`# [company-setup replaced] ${line}`);
        continue;
      }
    }
    if (inConflict) {
      if (stripped === "") {
        inConflict = false;
        cleaned.push(line);
      } else {
        cleaned.push(`# [company-setup replaced] ${line}`);
      }
      continue;
    }
    cleaned.push(line);
  }

  let insertIdx = cleaned.length;
  let hasGlobalKex = false;
  for (let i = 0; i < cleaned.length; i++) {
    const s = cleaned[i].trim();
    if (/^(Host|Match)\s+/i.test(s)) { insertIdx = i; break; }
    if (/^KexAlgorithms\s+/i.test(s)) hasGlobalKex = true;
  }

  const prefix = cleaned.slice(0, insertIdx).join("\n").trim();
  const suffix = cleaned.slice(insertIdx).join("\n").trim();
  const parts = [];
  if (!hasGlobalKex && kexLine) parts.push(`# Post-quantum hybrid KEX first (must stay above Host/Match blocks).\n${kexLine}`);
  if (prefix) parts.push(prefix);
  parts.push(block);
  if (suffix) parts.push(suffix);

  const newText = parts.join("\n\n") + "\n";
  if (newText === orig) {
    say(`~/.ssh/config for ${targetHost} already up to date (no changes).`);
  } else {
    if (existsSync(cfgPath)) {
      const ts = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 15);
      const bak = join(sshDir, `config.bak-${ts}`);
      writeFileSync(bak, orig, "utf8");
      chmodSync(bak, 0o600);
      say(`Backed up existing ~/.ssh/config to ${bak}`);
    }
    if (commentedAny) say(`Commented out conflicting unmanaged Host/Match stanza for ${targetHost}/${fqdn}`);
    writeFileSync(cfgPath, newText, "utf8");
    chmodSync(cfgPath, 0o600);
    say(`Updated ${cfgPath}`);
  }

  const binDir = join(homedir(), ".local", "bin");
  mkdirSync(binDir, { recursive: true });
  const logoutScript = join(binDir, `${targetHost}-ssh-logout`);
  writeFileSync(
    logoutScript,
    `#!/bin/sh\nset -e\nrm -f "$HOME/.cloudflared/${fqdn}"* "$HOME/.cloudflared/${team}.cloudflareaccess.com"*\necho "Logged out of Access for ${fqdn}. Next ssh ${targetHost} will open a browser."\n`,
    "utf8"
  );
  chmodSync(logoutScript, 0o755);
}

async function setupInboundSshPeer(cfg) {
  if (process.platform !== "darwin") die("--bidirectional inbound SSH setup requires macOS.");
  section("Collecting bidirectional inbound SSH configuration (laptop-safe)");
  const company = ensureValue(cfg.company, "Company slug", cfg.team, true, cfg.nonInteractive);
  const accountId = ensureValue(cfg.accountId, "Cloudflare account ID", "", true, cfg.nonInteractive);
  const localHost = ensureValue(cfg.localHost, "This machine's inbound host short name (e.g. mbp)", defaultLocalHost(), true, cfg.nonInteractive);
  const localUser = ensureValue(cfg.localUser, "Local macOS SSH user", userInfo().username, true, cfg.nonInteractive);
  const localGroup = ensureValue(cfg.localGroup, `Primary group for ${localUser}`, userPrimaryGroup(localUser), true, cfg.nonInteractive);
  const emails = ensureValue(cfg.emails, "Allowed Access emails (comma-separated)", "", true, cfg.nonInteractive);
  const emailDomain = cfg.emailDomain || cfg.apex;

  validateSlug("company", company);
  validateSlug("account-id", accountId);
  validateSlug("local-host", localHost);
  validateSlug("local-user", localUser);
  validateSlug("local-group", localGroup);
  validateSlug("email-domain", emailDomain);

  const localHome = userHomeDir(localUser);
  section(`Checking Cloudflare API token (Keychain '${company}-cf-admin')`);
  EPHEMERAL_CF_TOKEN = resolveCfToken(company, cfg.nonInteractive);

  section(`Provisioning inbound Cloudflare Tunnel, DNS, Access App & SSH CA for ${localHost}.${cfg.apex}`);
  const cfScript = join(WORK_DIR, "access-ssh-setup.py");
  if (!(await fetchAsset("scripts/access-ssh-setup.py", cfScript, cfg.repo, cfg.ref))) die("Failed to fetch scripts/access-ssh-setup.py");
  chmodSync(cfScript, 0o755);

  const tunnelDir = join(localHome, ".config", company, `${localHost}-ssh`);
  const runner = join(tunnelDir, "run-tunnel.sh");
  const hashBefore = sha256Files([runner, join(tunnelDir, "tunnel.token")]);

  const prov = sh(["python3", cfScript], {
    inherit: true,
    env: {
      CF_API_TOKEN: EPHEMERAL_CF_TOKEN,
      COMPANY: company,
      APEX: cfg.apex,
      ACCOUNT_ID: accountId,
      HOST: localHost,
      SSH_USER: localUser,
      TEAM: cfg.team,
      EMAILS: emails,
      EMAIL_DOMAIN: emailDomain,
      OMLX_HOST: "",
      OMLX_PORT: String(cfg.omlxPort),
      SKIP_LAUNCHAGENT: "1",
    },
  });
  if (!prov.ok) die("Cloudflare inbound SSH provisioning failed.");

  const hashAfter = sha256Files([runner, join(tunnelDir, "tunnel.token")]);
  const tunnelChanged = hashBefore !== hashAfter;

  const stage = join(WORK_DIR, "peer-plists");
  mkdirSync(stage, { recursive: true });
  const label = `com.${company}.${localHost}-tunnel`;
  const plistPath = join(stage, `${label}.plist`);
  writeFileSync(
    plistPath,
    `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${label}</string>
  <key>UserName</key><string>${localUser}</string>
  <key>GroupName</key><string>${localGroup}</string>
  <key>ProgramArguments</key><array><string>${runner}</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardOutPath</key><string>${join(tunnelDir, "tunnel.log")}</string>
  <key>StandardErrorPath</key><string>${join(tunnelDir, "tunnel.log")}</string>
</dict>
</plist>
`,
    "utf8"
  );
  if (!sh(["plutil", "-lint", plistPath], { inherit: true }).ok) die(`plutil -lint failed on ${plistPath}`);

  section("Enabling Remote Login, certs-only sshd CA, and tunnel LaunchDaemon (requires sudo)");
  if (cfg.nonInteractive) {
    if (!sh(["sudo", "-n", "true"]).ok) die("Cached sudo credentials required in --non-interactive mode.");
  } else {
    if (!sh(["sudo", "-v"], { inherit: true }).ok) die("sudo authentication failed.");
  }

  if (!sh(["nc", "-z", "-w", "2", "127.0.0.1", "22"]).ok) {
    if (sh(["sudo", "systemsetup", "-setremotelogin", "on"]).ok) {
      say("Enabled macOS Remote Login (sshd).");
    } else {
      say("WARNING: Enable System Settings -> General -> Sharing -> Remote Login manually (macOS TCC blocked systemsetup).");
    }
  }

  if (!sh(["sudo", join(tunnelDir, "install-ssh-ca.sh")], { inherit: true }).ok) die("install-ssh-ca.sh failed.");
  reloadDaemonIfNeeded(plistPath, label, tunnelChanged, false);

  const authKeys = join(localHome, ".ssh", "authorized_keys");
  if (!cfg.keepAuthorizedKeys && existsSync(authKeys) && statSync(authKeys).size > 0) {
    writeFileSync(authKeys, "", "utf8");
    chmodSync(authKeys, 0o600);
    say(`Cleared static keys from ${authKeys} (short-lived Access certs only).`);
  }

  cfg.company = company;
  cfg.localHost = localHost;
  cfg.localUser = localUser;
}

async function checkEdgeAccess(fqdn, labelPrefix = "Edge") {
  const dig = sh(["dig", "+time=5", "+tries=2", "+short", "A", fqdn]);
  const ips = dig.stdout.split("\n").map((s) => s.trim()).filter((s) => /^[0-9]+\./.test(s));
  if (!ips.length) {
    checkFail(`${labelPrefix} DNS ${fqdn} did not resolve`);
  } else if (ips.some((ip) => ip.startsWith("100.96."))) {
    checkFail(`${labelPrefix} DNS ${fqdn} resolves to WARP CGNAT (${ips.join(" ")}) instead of Cloudflare anycast`);
  } else {
    checkPass(`${labelPrefix} DNS ${fqdn} -> ${ips.join(" ")}`);
  }

  try {
    let url = `https://${fqdn}/`;
    let resp = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(15000) });
    let loc = resp.headers.get("location") || "";
    if ((resp.status === 301 || resp.status === 302) && (loc.startsWith("/") || loc.startsWith(`https://${fqdn}/`))) {
      url = loc.startsWith("/") ? `https://${fqdn}${loc}` : loc;
      resp = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(15000) });
      loc = resp.headers.get("location") || "";
    }
    const www = resp.headers.get("www-authenticate") || "";
    const isCf = /cloudflareaccess\.com\/cdn-cgi\/access\/login|cloudflare-access-protected-resource/i.test(`${loc} ${www}`);
    if ((resp.status === 302 || resp.status === 401) && isCf) {
      checkPass(`${labelPrefix} ${url} protected by Cloudflare Access (HTTP ${resp.status})`);
    } else {
      checkFail(`${labelPrefix} ${url} not returning Cloudflare Access challenge (HTTP ${resp.status})`);
    }
  } catch (err) {
    checkFail(`${labelPrefix} https://${fqdn}/ request failed (${err.message})`);
  }
}

async function verifyHost(cfg) {
  if (process.platform !== "darwin") die("host verification requires macOS.");
  const company = ensureValue(cfg.company, "Company slug", "", true, cfg.nonInteractive);
  const apex = ensureValue(cfg.apex, "Apex DNS zone", `${company}.com`, true, cfg.nonInteractive);
  const hostName = cfg.host || defaultLocalHost();
  const sshUser = cfg.user || userInfo().username;
  const wiredMb = cfg.wiredMb > 0 ? cfg.wiredMb : computeWiredMb();
  const home = userHomeDir(sshUser);
  const sshFqdn = `${hostName}.${apex}`;
  const omlxFqdn = `${cfg.omlxHost}.${apex}`;
  const omlxBinPresent = existsSync(join(home, ".omlx", "bin", "omlx"));

  section("1. Power, FileVault & GPU Wired Memory");
  const fv = sh(["fdesetup", "status"]);
  if (fv.stdout.includes("FileVault is Off")) checkPass("FileVault is Off (unattended reboot ready)");
  else checkWarn(`FileVault status: ${fv.stdout.trim()}`);

  const pm = sh(["pmset", "-g"]).stdout;
  for (const [k, want] of [["sleep", "0"], ["disksleep", "0"], ["standby", "0"], ["powernap", "0"], ["autorestart", "1"], ["womp", "1"], ["tcpkeepalive", "1"]]) {
    const m = pm.match(new RegExp(`^\\s*${k}\\s+([0-9]+)`, "m"));
    if (m && m[1] === want) checkPass(`pmset ${k}=${want}`);
    else checkFail(`pmset ${k}=${m?.[1] || "unset"} (expected ${want})`);
  }
  const sysctl = sh(["sysctl", "-n", "iogpu.wired_limit_mb"]).stdout.trim();
  if (sysctl === String(wiredMb)) checkPass(`sysctl iogpu.wired_limit_mb=${sysctl}`);
  else checkFail(`sysctl iogpu.wired_limit_mb=${sysctl || "unset"} (expected ${wiredMb})`);

  section("2. LaunchDaemons & LaunchAgents Hygiene");
  const ldFiles = readdirSync("/Library/LaunchDaemons");
  if (!ldFiles.some((f) => /\.bak/.test(f))) checkPass("No .bak* files in /Library/LaunchDaemons");
  else checkFail("Found .bak* files in /Library/LaunchDaemons");

  const oldAgent = join(home, "Library", "LaunchAgents", `com.${company}.${hostName}-ssh-tunnel.plist`);
  if (!existsSync(oldAgent)) checkPass("No duplicate per-user tunnel LaunchAgent");
  else checkFail(`Legacy per-user tunnel LaunchAgent still exists: ${oldAgent}`);

  const compPlists = ldFiles.filter((f) => f.startsWith(`com.${company}.`) && f.endsWith(".plist")).map((f) => `/Library/LaunchDaemons/${f}`);
  if (compPlists.length && sh(["plutil", "-lint", ...compPlists]).ok) checkPass(`plutil -lint passed on /Library/LaunchDaemons/com.${company}.*.plist`);
  else checkFail(`plutil -lint failed or no com.${company}.*.plist found`);

  const expectedDaemons = [`com.${company}.keepawake`, `com.${company}.iogpu-wired-limit`, "sh.portless.proxy", `com.${company}.${hostName}-tunnel`];
  if (cfg.omlxEnabled && omlxBinPresent) expectedDaemons.push(`com.${company}.omlx`);
  for (const label of expectedDaemons) {
    const info = daemonState(label);
    const state = (info.match(/state = ([^\n]+)/)?.[1] || "").trim();
    const exitCode = (info.match(/last exit code = ([^\n]+)/)?.[1] || "").trim();
    if (label.endsWith(".iogpu-wired-limit")) {
      if (exitCode === "0" || state === "running") checkPass(`LaunchDaemon ${label} loaded (oneshot exit=${exitCode || "0"})`);
      else checkFail(`LaunchDaemon ${label} not healthy (state=${state}, exit=${exitCode})`);
    } else if (state === "running") {
      checkPass(`LaunchDaemon ${label} running`);
    } else {
      checkFail(`LaunchDaemon ${label} not running (state=${state || "missing"})`);
    }
  }

  section("3. SSH Short-Lived Certificate Lockdown");
  const caPub = "/etc/ssh/cloudflare-access-ca.pub";
  const princ = `/etc/ssh/auth_principals/${sshUser}`;
  const dropin = "/etc/ssh/sshd_config.d/300-cloudflare-ssh-ca.conf";
  if (existsSync(caPub) && statSync(caPub).size > 0) checkPass(`${caPub} present`); else checkFail(`${caPub} missing`);
  if (existsSync(princ) && statSync(princ).size > 0) checkPass(`${princ} present`); else checkFail(`${princ} missing`);
  if (existsSync(dropin)) {
    const dt = readFileSync(dropin, "utf8");
    if (dt.includes("TrustedUserCAKeys /etc/ssh/cloudflare-access-ca.pub") && dt.includes("AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u") && dt.includes("AuthorizedKeysFile none")) {
      checkPass(`${dropin} enforces Cloudflare Access CA + AuthorizedKeysFile none`);
    } else {
      checkFail(`${dropin} missing required certs-only directives`);
    }
  } else checkFail(`${dropin} missing`);

  const authKeys = join(home, ".ssh", "authorized_keys");
  if (!existsSync(authKeys) || statSync(authKeys).size === 0) checkPass(`${authKeys} has no static keys`);
  else checkWarn(`${authKeys} still contains static keys`);

  if (cfg.withSudo || sh(["sudo", "-n", "true"]).ok) {
    const t = sh(["sudo", "sshd", "-T"]);
    if (t.ok && t.stdout.includes("trustedusercakeys /etc/ssh/cloudflare-access-ca.pub") && t.stdout.includes("passwordauthentication no") && !t.stdout.includes("authorizedkeysfile")) {
      checkPass("Live 'sudo sshd -T' confirms Cloudflare Access CA + PasswordAuthentication no + AuthorizedKeysFile none");
    } else {
      checkFail("Live 'sudo sshd -T' did not match expected certs-only config");
    }
  } else {
    checkSkip("Live 'sudo sshd -T' check (pass --with-sudo or run with active sudo session to include)");
  }

  section("4. portless & oMLX Local Health");
  const doc = sh(["portless", "doctor"]);
  if (doc.ok && /0 failure/.test(doc.stdout + doc.stderr)) checkPass("portless doctor: 0 failures");
  else checkWarn("portless doctor reported issues or is not installed");

  if (cfg.omlxEnabled && omlxBinPresent) {
    try {
      const r = await fetch(`http://127.0.0.1:${cfg.omlxPort}/health`, { signal: AbortSignal.timeout(5000) });
      const txt = await r.text();
      if (r.ok && txt.includes("healthy")) checkPass(`oMLX loopback http://127.0.0.1:${cfg.omlxPort}/health healthy`);
      else checkFail(`oMLX loopback unhealthy (HTTP ${r.status})`);
    } catch (e) {
      checkFail(`oMLX loopback unreachable (${e.message})`);
    }

    const settingsPath = join(home, ".omlx", "settings.json");
    if (existsSync(settingsPath)) {
      const s = JSON.parse(readFileSync(settingsPath, "utf8"));
      if (s?.server?.host === "127.0.0.1" && s?.server?.port === cfg.omlxPort && s?.auth?.allow_unauthenticated_inference === true && s?.auth?.api_key) {
        checkPass("~/.omlx/settings.json enforces loopback bind + Cloudflare Access auth front");
      } else {
        checkFail("~/.omlx/settings.json does not match loopback + CF Access settings");
      }
    } else checkFail("~/.omlx/settings.json missing");
  }

  section("5. Cloudflare DNS, Access Edge & Control Plane");
  await checkEdgeAccess(sshFqdn, "Edge");
  if (cfg.omlxEnabled) await checkEdgeAccess(omlxFqdn, "Edge");

  const hasTok = Boolean(
    process.env.CF_API_TOKEN ||
    EPHEMERAL_CF_TOKEN ||
    sh(["security", "find-generic-password", "-s", `${company}-cf-admin`, "-a", userInfo().username, "-w"]).ok
  );
  if (cfg.accountId && hasTok) {
    const cfScript = join(WORK_DIR, "access-ssh-setup.py");
    if (await fetchAsset("scripts/access-ssh-setup.py", cfScript, cfg.repo, cfg.ref)) {
      const r = sh(["python3", cfScript, "--verify-only"], {
        env: {
          CF_API_TOKEN: EPHEMERAL_CF_TOKEN || process.env.CF_API_TOKEN || "",
          COMPANY: company,
          APEX: apex,
          ACCOUNT_ID: cfg.accountId,
          HOST: hostName,
          SSH_USER: sshUser,
          OMLX_HOST: cfg.omlxEnabled ? cfg.omlxHost : "",
          OMLX_PORT: String(cfg.omlxPort),
        },
      });
      process.stdout.write(r.stdout + r.stderr);
      for (const line of (r.stdout + "\n" + r.stderr).split("\n")) {
        if (line.startsWith("  [PASS] ")) PASS++;
        else if (line.startsWith("  [WARN] ")) WARN++;
        else if (line.startsWith("  [SKIP] ")) SKIP++;
        else if (line.startsWith("  [FAIL] ")) FAIL++;
      }
    }
  } else {
    checkSkip(`Cloudflare API control-plane check (pass --account-id with unlocked Keychain '${company}-cf-admin' or CF_API_TOKEN to include)`);
  }

  section("6. Deterministic Grok Build & oMLX MCP");
  verifyGrokConfig(home, cfg.omlxPort);
}

async function verifyClient(cfg) {
  const hostName = ensureValue(cfg.host, "Target host short name", "studio", true, cfg.nonInteractive);
  const apex = ensureValue(cfg.apex, "Company apex domain", "", true, cfg.nonInteractive);
  const sshUser = ensureValue(cfg.user, "SSH login user on target host", hostName, true, cfg.nonInteractive);
  const fqdn = `${hostName}.${apex}`;
  const cert = join(homedir(), ".cloudflared", `${fqdn}-cf_key-cert.pub`);

  section("1. Client tooling & ~/.ssh/config");
  const cfd = findCloudflared();
  if (cfd) checkPass(`cloudflared installed (${cfd})`);
  else checkFail("cloudflared not found");

  const sshCfgPath = join(homedir(), ".ssh", "config");
  if (existsSync(sshCfgPath)) {
    const t = readFileSync(sshCfgPath, "utf8");
    const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const ok =
      new RegExp(`^\\s*Host\\s+.*\\b${esc(hostName)}\\b`, "im").test(t) &&
      new RegExp(`^\\s*HostName\\s+${esc(fqdn)}\\s*$`, "im").test(t) &&
      (!cfg.forwardOmlx || new RegExp(`^\\s*LocalForward\\s+127\\.0\\.0\\.1:${cfg.omlxPort}\\s+127\\.0\\.0\\.1:${cfg.omlxPort}\\s*$`, "im").test(t)) &&
      new RegExp(`^\\s*Match\\s+host\\s+[^\\n]*\\b${esc(fqdn)}\\b[^\\n]*exec\\s+.*access\\s+ssh-gen`, "im").test(t) &&
      new RegExp(`^\\s*User\\s+${esc(sshUser)}\\s*$`, "im").test(t) &&
      /^\s*ProxyCommand\s+.*cloudflared.*access\s+ssh/im.test(t) &&
      /^\s*IdentitiesOnly\s+yes\s*$/im.test(t);
    if (ok) checkPass(`~/.ssh/config defines Cloudflare Access short-lived cert${cfg.forwardOmlx ? ` + oMLX LocalForward (${cfg.omlxPort})` : ""} for ${hostName} (${fqdn})`);
    else checkFail(`~/.ssh/config missing expected Cloudflare Access short-lived cert entries for ${hostName}`);
  } else {
    checkFail("~/.ssh/config missing");
  }

  section("2. DNS & Live Short-Lived Cert Login");
  await checkEdgeAccess(fqdn, "Outbound");

  if (cfg.skipSshTest) {
    checkSkip("Live SSH test (--skip-ssh-test)");
  } else {
    const sshArgs = ["ssh", "-o", "ConnectTimeout=20", "-o", "StrictHostKeyChecking=accept-new"];
    if (cfg.nonInteractive) sshArgs.push("-o", "BatchMode=yes");
    sshArgs.push(hostName, "hostname && whoami");
    const r = sh(sshArgs, { inherit: hasTty() });
    if (r.ok) checkPass(`ssh ${hostName} authenticated via Cloudflare Access short-lived cert`);
    else checkFail(`ssh ${hostName} failed (exit ${r.code})`);

    if (existsSync(cert)) {
      const ci = sh(["ssh-keygen", "-L", "-f", cert]).stdout;
      if (ci.includes("user certificate") && ci.includes("Principals:")) {
        const valid = (ci.match(/Valid:\s*(.+)/)?.[1] || "").trim();
        const keyId = (ci.match(/Key ID:\s*(.+)/)?.[1] || "").trim();
        checkPass(`Short-lived cert valid (${keyId}, ${valid})`);
      } else checkFail(`Cert file ${cert} failed ssh-keygen -L inspection`);
    } else checkFail(`Expected cert file ${cert} not found after ssh`);
  }

  section("3. Deterministic Grok Build & oMLX MCP");
  verifyGrokConfig(homedir(), cfg.omlxPort);

  if (cfg.bidirectional) {
    const lCompany = cfg.company || cfg.team;
    const lHost = cfg.localHost || defaultLocalHost();
    const lUser = cfg.localUser || userInfo().username;
    const lFqdn = `${lHost}.${apex}`;
    section(`4. Bidirectional Inbound SSH (${lFqdn})`);
    if (sh(["nc", "-z", "-w", "2", "127.0.0.1", "22"]).ok) checkPass("macOS Remote Login (sshd) listening on 127.0.0.1:22");
    else checkFail("macOS Remote Login (sshd) NOT listening on 127.0.0.1:22");

    const label = `com.${lCompany}.${lHost}-tunnel`;
    if (daemonState(label).includes("state = running")) checkPass(`LaunchDaemon ${label} running`);
    else checkFail(`LaunchDaemon ${label} not running`);

    if (existsSync("/etc/ssh/cloudflare-access-ca.pub") && existsSync(`/etc/ssh/auth_principals/${lUser}`) && existsSync("/etc/ssh/sshd_config.d/300-cloudflare-ssh-ca.conf")) {
      checkPass(`Certs-only Cloudflare Access SSH CA installed for ${lUser}`);
    } else checkFail(`Cloudflare Access SSH CA missing for ${lUser}`);

    await checkEdgeAccess(lFqdn, "Inbound");
  }
}

function printSummary() {
  console.log("\n=== Verification Summary ===");
  console.log(`  PASS: ${PASS}`);
  console.log(`  WARN: ${WARN}`);
  if (SKIP > 0) console.log(`  SKIP: ${SKIP}`);
  console.log(`  FAIL: ${FAIL}`);
  if (FAIL > 0) process.exit(1);
}

async function main() {
  const cli = parseCliArgs(process.argv.slice(2));
  if (cli.flags.help || cli.flags.h) { printUsage(); return; }

  const schema = await loadConfig(cli.flags.repo, cli.flags.ref);
  if (cli.mode === "config") { printConfigGuide(schema); return; }

  const emailsFromToml = getVal(schema, "company", "allowed_emails", []);
  const peersFromToml = getVal(schema, "client", "peers", []);

  const cfg = {
    repo: cli.flags.repo || schema?.meta?.repo || "jewell-labs/company-setup",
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
    wiredMb: Number(cli.flags["wired-mb"] ?? process.env.WIRED_MB ?? getVal(schema, "host", "wired_mb", 0)),
    keepAuthorizedKeys: Boolean(cli.flags["keep-authorized-keys"] || getVal(schema, "host", "keep_authorized_keys", false)),
    omlxEnabled: cli.flags["no-omlx"] ? false : Boolean(getVal(schema, "omlx", "enabled", true)),
    omlxHost: cli.flags["omlx-host"] || process.env.OMLX_HOST || getVal(schema, "omlx", "subdomain", "omlx"),
    omlxPort: Number(cli.flags["omlx-port"] ?? process.env.OMLX_PORT ?? getVal(schema, "omlx", "port", 8000)),
    forceOmlxConfig: Boolean(cli.flags["force-omlx-config"] || getVal(schema, "omlx", "force_config", false)),
    forwardOmlx: cli.flags["no-forward-omlx"] ? false : Boolean(getVal(schema, "omlx", "forward_on_clients", true)),
    bidirectional: Boolean(cli.flags.bidirectional || getVal(schema, "client", "bidirectional", false)),
    localHost: cli.flags["local-host"] || process.env.LOCAL_HOST || getVal(schema, "client", "local_host", ""),
    localUser: cli.flags["local-user"] || process.env.LOCAL_USER || getVal(schema, "client", "local_user", ""),
    localGroup: cli.flags["local-group"] || process.env.LOCAL_GROUP || getVal(schema, "client", "local_group", "staff"),
    controlPersist: getVal(schema, "client", "control_persist", "10m"),
    peers: [...(Array.isArray(peersFromToml) ? peersFromToml : []), ...cli.peers],
    role: cli.flags.role || "",
    withSudo: Boolean(cli.flags["with-sudo"] || getVal(schema, "verify", "with_sudo", false)),
    skipSshTest: Boolean(cli.flags["skip-ssh-test"] || getVal(schema, "verify", "skip_ssh_test", false)),
    nonInteractive: Boolean(cli.flags["non-interactive"] || getVal(schema, "verify", "non_interactive", false)),
  };

  validateUint("omlx-port", cfg.omlxPort);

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

  if (mode === "update") {
    const checkOnly = Boolean(cli.flags.check);
    const role = cli.flags.role || "";
    updateAllPinnedPackages(homedir(), role, checkOnly);
    if (!checkOnly) {
      await installGrokConfig(homedir(), cfg);
    }
    printSummary();
    return;
  }

  if (mode === "access") {
    const baseDir = SCRIPT_DIR || process.cwd();
    const localCompaniesPath = join(baseDir, "companies.local.json");
    const fallbackCompaniesPath = join(baseDir, "companies.json");
    const companiesPath = existsSync(localCompaniesPath) ? localCompaniesPath : fallbackCompaniesPath;
    const registry = existsSync(companiesPath) ? JSON.parse(readFileSync(companiesPath, "utf8")) : { companies: [] };
    const slug = cli.flags.company || cfg.company || "";
    const entry = (registry.companies || []).find((c) => c.slug === slug);
    const company = slug || entry?.slug || ensureValue(cfg.company, "Company slug", "", true, cfg.nonInteractive);
    const apex = cli.flags.apex || entry?.apex || cfg.apex || "";
    const team = cli.flags.team || entry?.team || cfg.team || company;
    const kcService = entry?.keychain_service || `${company}-cf-admin`;
    const sshAlias = cli.flags["ssh-alias"] || entry?.ssh_alias || "";
    const apps = entry?.apps || (apex ? [`https://admin.${apex}`, `https://mcp.${apex}`] : []);

    validateSlug("company", company);
    if (apex) validateSlug("apex", apex);
    validateSlug("team", team);

    section(`Access mode for company '${company}' (no tunnel; reuses existing SSH${sshAlias ? ` '${sshAlias}'` : ""})`);
    ensureBrewPkg("cloudflared", "cloudflared");
    const cfd = findCloudflared();
    if (!cfd) die("cloudflared binary not found after install.");

    const hasKc = sh(["security", "find-generic-password", "-s", kcService, "-a", userInfo().username, "-w"]).ok;
    if (hasKc) checkPass(`Keychain '${kcService}' present`);
    else checkSkip(`Keychain '${kcService}' not found (store via security add-generic-password -s '${kcService}' -a "$(id -un)" -w)`);

    const binDir = join(homedir(), ".local", "bin");
    mkdirSync(binDir, { recursive: true });
    const logoutScript = join(binDir, `${company}-access-logout`);
    writeFileSync(
      logoutScript,
      `#!/bin/sh\nset -e\nrm -f "$HOME/.cloudflared/"*"${apex}"* "$HOME/.cloudflared/"*"${team}.cloudflareaccess.com"*\necho "Logged out of Cloudflare Access for ${company} (${apex}). Other companies untouched."\n`,
    );
    chmodSync(logoutScript, 0o755);
    checkPass(`Installed company-scoped logout helper: ${logoutScript}`);

    for (const appUrl of apps) {
      const tok = sh([cfd, "access", "token", `-app=${appUrl}`]);
      if (tok.ok && tok.stdout.trim()) {
        checkPass(`Cached Access token present for ${appUrl}`);
      } else {
        checkSkip(`No cached Access token for ${appUrl} — run: cloudflared access login ${appUrl}`);
      }
    }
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

    cfg.host = targetHost;
    cfg.apex = apex;
    cfg.user = targetUser;
    cfg.team = team;

    configureSshClientPeer(targetHost, apex, targetUser, team, cfg.forwardOmlx, cfg.omlxPort, cfg.controlPersist);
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
    // Delegate full always-on host LaunchDaemon + pmset + portless + oMLX provisioning
    // using the same config.toml values (keeping host setup 100% deterministic).
    section("Host mode: configuring peers & deterministic ~/.grok after host provisioning");
    if (!SCRIPT_DIR) {
      die("For full host provisioning, clone jewell-labs/company-setup or run `setup.sh host` which invokes the host bootstrap.");
    }
    const home = userHomeDir(cfg.user || userInfo().username);
    updateAllPinnedPackages(home, "host", false);
    await installGrokConfig(home, cfg);
    for (const p of cfg.peers) {
      const [pHost, pUser] = p.includes(":") ? p.split(":", 2) : [p, p];
      validateSlug("peer host", pHost);
      validateSlug("peer user", pUser);
      configureSshClientPeer(pHost, cfg.apex, pUser, cfg.team, false, cfg.omlxPort, cfg.controlPersist);
    }
    await verifyHost(cfg);
    printSummary();
    return;
  }

  die(`Unknown mode '${mode}' (expected config, host, client, access, grok, or verify)`);
}

await main();
