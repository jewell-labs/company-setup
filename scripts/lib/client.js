/**
 * Client Mac setup, bidirectional inbound SSH peer setup, client verification,
 * and multi-company `access` mode.
 */

import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir, userInfo } from "node:os";
import { join } from "node:path";
import {
  SCRIPT_DIR,
  WORK_DIR,
  checkFail,
  checkPass,
  checkSkip,
  daemonState,
  defaultLocalHost,
  die,
  ensureBrewPkg,
  ensureValue,
  findCloudflared,
  hasTty,
  reloadDaemonIfNeeded,
  resolveCfToken,
  say,
  section,
  sh,
  sha256Files,
  userHomeDir,
  userPrimaryGroup,
  validateSlug,
} from "./common.js";
import {
  DEFAULT_CLIENT_ALIVE_COUNT_MAX,
  DEFAULT_CLIENT_ALIVE_INTERVAL,
  DEFAULT_SERVER_ALIVE_COUNT_MAX,
  DEFAULT_SERVER_ALIVE_INTERVAL,
  DEFAULT_TUNNEL_PROTOCOL,
  checkEdgeAccess,
  formatProvisionSummaryText,
  normalizeKeepaliveInt,
  normalizeTunnelProtocol,
  provisionCloudflareAccess,
} from "./cloudflare-access.js";
import { verifyGrokConfig } from "./grok.js";

export function installTmuxConfig(home) {
  const tmuxConf = join(home, ".tmux.conf");
  const startMarker = "# >>> company-setup:tmux >>>";
  const endMarker = "# <<< company-setup:tmux <<<";
  const block = `${startMarker}
set -g mouse on
set -g history-limit 50000
set -g default-terminal "tmux-256color"
set -as terminal-overrides ",xterm-256color:Tc"
set -g escape-time 10
set -g focus-events on
set -g set-clipboard on
${endMarker}`;

  const orig = existsSync(tmuxConf) ? readFileSync(tmuxConf, "utf8") : "";
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const stripped = orig.replace(new RegExp(`\\n?${esc(startMarker)}[\\s\\S]*?${esc(endMarker)}\\n?`, "g"), "\n").trim();
  const next = (stripped ? `${stripped}\n\n${block}` : block) + "\n";
  if (next === orig) {
    say(`${tmuxConf} already up to date (no changes).`);
  } else {
    writeFileSync(tmuxConf, next, "utf8");
    say(`Updated ${tmuxConf}`);
  }
}

export function installHostShellAlias(targetHost, tmuxSession = "main") {
  validateSlug("target-host", targetHost);
  if (!/^[A-Za-z0-9._-]+$/.test(String(tmuxSession || ""))) {
    die(`Invalid tmux session name '${tmuxSession}' (expected alphanumeric, dot, underscore, or hyphen).`);
  }
  const zshrcPath = join(homedir(), ".zshrc");
  const startMarker = `# >>> company-setup:shell-alias:${targetHost} >>>`;
  const endMarker = `# <<< company-setup:shell-alias:${targetHost} <<<`;
  const block = `${startMarker}
unalias ${targetHost} 2>/dev/null || true
${targetHost}() {
  if [ "$#" -gt 0 ] && [ "\${1#-}" != "$1" ]; then
    command ssh ${targetHost} "$@"
  elif [ "$#" -gt 1 ]; then
    command ssh ${targetHost} "$@"
  else
    local session="\${1:-${tmuxSession}}"
    command ssh -t ${targetHost} "if command -v tmux >/dev/null 2>&1; then exec tmux new-session -A -s '\${session}'; else exec \\$SHELL -l; fi"
  fi
}
${endMarker}`;

  const orig = existsSync(zshrcPath) ? readFileSync(zshrcPath, "utf8") : "";
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const stripped = orig.replace(new RegExp(`\\n?${esc(startMarker)}[\\s\\S]*?${esc(endMarker)}\\n?`, "g"), "\n").trim();
  const next = (stripped ? `${stripped}\n\n${block}` : block) + "\n";
  if (next === orig) {
    say(`~/.zshrc shell alias for ${targetHost} already up to date (no changes).`);
  } else {
    writeFileSync(zshrcPath, next, "utf8");
    say(`Updated ${zshrcPath} with '${targetHost}' tmux SSH function (default session: ${tmuxSession})`);
  }
}

export function configureSshClientPeer(
  targetHost,
  apex,
  targetUser,
  team,
  forwardOmlx,
  omlxPort,
  controlPersist,
  opts = {}
) {
  ensureBrewPkg("cloudflared", "cloudflared");
  const cfd = findCloudflared();
  if (!cfd) die("cloudflared binary not found after install.");

  const serverAliveInterval = normalizeKeepaliveInt(
    "ServerAliveInterval",
    opts.serverAliveInterval,
    DEFAULT_SERVER_ALIVE_INTERVAL
  );
  const serverAliveCountMax = normalizeKeepaliveInt(
    "ServerAliveCountMax",
    opts.serverAliveCountMax,
    DEFAULT_SERVER_ALIVE_COUNT_MAX
  );
  const lanFallback = opts.lanFallback !== false;
  const lanHost = String(opts.lanHost || "").trim() || `${targetHost}.local`;
  if (lanFallback && !/^[A-Za-z0-9._:-]+$/.test(lanHost)) {
    die(`Invalid LAN host '${lanHost}'`);
  }
  const shellAlias = opts.shellAlias !== false;
  const tmuxSession = String(opts.tmuxSession || "main").trim() || "main";

  const fqdn = `${targetHost}.${apex}`;
  const sshDir = join(homedir(), ".ssh");
  const cfgPath = join(sshDir, "config");
  mkdirSync(sshDir, { recursive: true });
  chmodSync(sshDir, 0o700);

  section(`Updating ~/.ssh/config for ${targetHost} (${fqdn}${lanFallback ? ` + LAN ${lanHost}` : ""})${forwardOmlx ? ` + oMLX LocalForward (${omlxPort})` : ""}`);

  const startMarker = `# >>> company-setup:${targetHost} >>>`;
  const endMarker = `# <<< company-setup:${targetHost} <<<`;

  const kexOut = sh(["ssh", "-Q", "kex"]);
  const kexSet = new Set(kexOut.ok ? kexOut.stdout.split("\n") : []);
  const pqAlgs = ["mlkem768x25519-sha256", "sntrup761x25519-sha512"].filter((a) => kexSet.has(a));
  const kexLine = pqAlgs.length ? `KexAlgorithms ^${pqAlgs.join(",")}` : "";

  const fwdLines = forwardOmlx
    ? `\n  LocalForward 127.0.0.1:${omlxPort} 127.0.0.1:${omlxPort}\n  ControlMaster auto\n  ControlPath ~/.ssh/cm-%r@%h:%p\n  ControlPersist ${controlPersist}`
    : "";

  const lanBlock = lanFallback
    ? `Match host ${targetHost} exec "nc -z -G 1 ${lanHost} 22 >/dev/null 2>&1"
  HostName ${lanHost}
  ProxyCommand none

`
    : "";
  const matchHosts = lanFallback ? `${lanHost},${fqdn}` : fqdn;

  // Keepalives live in the alias-level Host block: Match ... exec only applies when cloudflared ssh-gen
  // succeeds, so keeping them there left `ssh -G <alias>` on OpenSSH defaults (ServerAliveInterval 0).
  // HostKeyAlias pins both LAN and Tunnel paths to the same known_hosts key for ${fqdn}.
  const block = `${startMarker}
${lanBlock}Host ${targetHost}
  HostName ${fqdn}
  HostKeyAlias ${fqdn}${fwdLines}
  ServerAliveInterval ${serverAliveInterval}
  ServerAliveCountMax ${serverAliveCountMax}

Match host ${matchHosts} exec "${cfd} access ssh-gen --hostname ${fqdn}"
  User ${targetUser}
  ProxyCommand ${cfd} --edge-ip-version 4 access ssh --hostname ${fqdn}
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
    if (/^(Host|Match)\s+/i.test(stripped)) {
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

  if (shellAlias) {
    installHostShellAlias(targetHost, tmuxSession);
  }
}

export async function setupInboundSshPeer(cfg) {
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
  const token = resolveCfToken(company, cfg.nonInteractive);
  cfg.cfToken = token;

  section(`Provisioning inbound Cloudflare Tunnel, DNS, Access App & SSH CA for ${localHost}.${cfg.apex}`);
  const tunnelDir = join(localHome, ".config", company, `${localHost}-ssh`);
  const runner = join(tunnelDir, "run-tunnel.sh");
  const hashBefore = sha256Files([runner, join(tunnelDir, "tunnel.token")]);

  const sshCaStageDir = join(WORK_DIR, "ssh-ca");
  let caInstallerPath = "";
  try {
    const result = await provisionCloudflareAccess({
      token,
      company,
      apex: cfg.apex,
      account: accountId,
      host: localHost,
      team: cfg.team,
      emails,
      emailDomain,
      sshUser: localUser,
      omlxHost: "",
      omlxPort: String(cfg.omlxPort),
      tunnelProtocol: normalizeTunnelProtocol(cfg.tunnelProtocol ?? DEFAULT_TUNNEL_PROTOCOL),
      clientAliveInterval: normalizeKeepaliveInt("ClientAliveInterval", cfg.sshdClientAliveInterval, DEFAULT_CLIENT_ALIVE_INTERVAL),
      clientAliveCountMax: normalizeKeepaliveInt("ClientAliveCountMax", cfg.sshdClientAliveCountMax, DEFAULT_CLIENT_ALIVE_COUNT_MAX),
      skipLaunchAgent: true,
      stageDir: sshCaStageDir,
    });
    caInstallerPath = result.summary.ssh_ca.installer;
    say(formatProvisionSummaryText({
      ...result,
      host: localHost,
      sshUser: localUser,
      serverAliveInterval: cfg.serverAliveInterval ?? DEFAULT_SERVER_ALIVE_INTERVAL,
      serverAliveCountMax: cfg.serverAliveCountMax ?? DEFAULT_SERVER_ALIVE_COUNT_MAX,
    }));
  } catch (err) {
    die(`Cloudflare inbound SSH provisioning failed: ${err?.message || err}`);
  }

  const tunnelChanged = hashBefore !== sha256Files([runner, join(tunnelDir, "tunnel.token")]);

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

  if (!sh(["sudo", caInstallerPath], { inherit: true }).ok) die("install-ssh-ca.sh failed.");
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
  installTmuxConfig(localHome);
}

export async function verifyClient(cfg) {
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

    const wantAliveInt = normalizeKeepaliveInt("ServerAliveInterval", cfg.serverAliveInterval, DEFAULT_SERVER_ALIVE_INTERVAL);
    const wantAliveMax = normalizeKeepaliveInt("ServerAliveCountMax", cfg.serverAliveCountMax, DEFAULT_SERVER_ALIVE_COUNT_MAX);
    const blockMatch = t.match(new RegExp(`# >>> company-setup:${esc(hostName)} >>>[\\s\\S]*?# <<< company-setup:${esc(hostName)} <<<`));
    const keepaliveScope = blockMatch ? blockMatch[0] : t;
    const hasKeepalives =
      new RegExp(`^\\s*ServerAliveInterval\\s+${wantAliveInt}\\s*$`, "im").test(keepaliveScope) &&
      new RegExp(`^\\s*ServerAliveCountMax\\s+${wantAliveMax}\\s*$`, "im").test(keepaliveScope);
    if (hasKeepalives) checkPass(`~/.ssh/config sets SSH keepalives (ServerAliveInterval ${wantAliveInt}, ServerAliveCountMax ${wantAliveMax})`);
    else checkFail(`~/.ssh/config missing SSH keepalives (expected ServerAliveInterval ${wantAliveInt}, ServerAliveCountMax ${wantAliveMax})`);

    // Verify what OpenSSH actually resolves for the alias, not just what the file contains.
    const eff = sh(["ssh", "-G", hostName]);
    const effOk =
      eff.ok &&
      new RegExp(`^serveralivecountmax\\s+${wantAliveMax}\\s*$`, "im").test(eff.stdout) &&
      new RegExp(`^serveraliveinterval\\s+${wantAliveInt}\\s*$`, "im").test(eff.stdout);
    if (effOk) checkPass(`ssh -G ${hostName} resolves ServerAliveInterval ${wantAliveInt} + ServerAliveCountMax ${wantAliveMax}`);
    else checkFail(`ssh -G ${hostName} does not resolve expected keepalives (ServerAliveInterval ${wantAliveInt}, ServerAliveCountMax ${wantAliveMax})`);

    if (cfg.lanFallback !== false) {
      const wantLanHost = String(cfg.lanHost || "").trim() || `${hostName}.local`;
      const hasLan =
        new RegExp(`^\\s*Match\\s+host\\s+${esc(hostName)}\\s+exec\\s+.*${esc(wantLanHost)}`, "im").test(keepaliveScope) &&
        new RegExp(`^\\s*HostKeyAlias\\s+${esc(fqdn)}\\s*$`, "im").test(keepaliveScope);
      if (hasLan) checkPass(`~/.ssh/config enables LAN-first (${wantLanHost}) + HostKeyAlias (${fqdn}) with Tunnel fallback`);
      else checkFail(`~/.ssh/config missing LAN-first probe (${wantLanHost}) or HostKeyAlias (${fqdn})`);
    }
  } else {
    checkFail("~/.ssh/config missing");
  }

  if (cfg.shellAlias !== false) {
    const zshrcPath = join(homedir(), ".zshrc");
    const zshrc = existsSync(zshrcPath) ? readFileSync(zshrcPath, "utf8") : "";
    if (zshrc.includes(`# >>> company-setup:shell-alias:${hostName} >>>`) && zshrc.includes("tmux new-session -A -s")) {
      checkPass(`~/.zshrc defines '${hostName}' tmux SSH shell function`);
    } else {
      checkFail(`~/.zshrc missing '${hostName}' tmux SSH shell function (re-run client setup)`);
    }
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

    const wantProto = normalizeTunnelProtocol(cfg.tunnelProtocol ?? DEFAULT_TUNNEL_PROTOCOL);
    const lRunner = join(userHomeDir(lUser), ".config", lCompany, `${lHost}-ssh`, "run-tunnel.sh");
    if (existsSync(lRunner) && new RegExp(`--protocol\\s+['"]?${wantProto}['"]?(?:\\s|$)`).test(readFileSync(lRunner, "utf8"))) {
      checkPass(`${lRunner} uses --protocol ${wantProto}`);
    } else {
      checkFail(`${lRunner} missing --protocol ${wantProto}`);
    }

    if (existsSync("/etc/ssh/cloudflare-access-ca.pub") && existsSync(`/etc/ssh/auth_principals/${lUser}`) && existsSync("/etc/ssh/sshd_config.d/300-cloudflare-ssh-ca.conf")) {
      checkPass(`Certs-only Cloudflare Access SSH CA installed for ${lUser}`);
    } else checkFail(`Cloudflare Access SSH CA missing for ${lUser}`);

    await checkEdgeAccess(lFqdn, "Inbound");
  }
}

export async function runAccessMode(cfg, cli, deployCloudflareEvals) {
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
  const logoutPatterns = [
    ...(apex ? [`"$HOME/.cloudflared/"*"${apex}"*`] : []),
    `"$HOME/.cloudflared/"*"${team}.cloudflareaccess.com"*`,
  ].join(" ");
  writeFileSync(
    logoutScript,
    `#!/bin/sh\nset -e\nrm -f ${logoutPatterns}\necho "Logged out of Cloudflare Access for ${company}${apex ? ` (${apex})` : ""}. Other companies untouched."\n`,
  );
  chmodSync(logoutScript, 0o755);
  checkPass(`Installed company-scoped logout helper: ${logoutScript}`);

  for (const appUrl of apps) {
    const tok = sh([cfd, "access", "token", `-app=${appUrl}`]);
    if (tok.ok && tok.stdout.trim()) checkPass(`Cached Access token present for ${appUrl}`);
    else checkSkip(`No cached Access token for ${appUrl} — run: cloudflared access login ${appUrl}`);
  }
  if (cfg.enableEvals && deployCloudflareEvals) {
    await deployCloudflareEvals({ ...cfg, company, apex });
  }
}
