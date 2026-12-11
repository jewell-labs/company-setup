/**
 * Client Mac setup, bidirectional inbound SSH peer setup, client verification,
 * and multi-company `access` mode.
 */

import { chmodSync, closeSync, constants as fsConstants, existsSync, fchmodSync, lstatSync, mkdirSync, openSync, readFileSync, statSync, writeFileSync } from "node:fs";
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

const ZSH_RESERVED_WORDS = new Set([
  "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done",
  "case", "esac", "in", "select", "function", "time", "coproc", "repeat",
  "foreach", "end", "nocorrect", "declare", "typeset", "local", "export",
  "readonly", "unset", "alias", "unalias", "return", "exit", "cd", "echo",
  "test", "eval", "exec", "source", "ssh", "tmux",
]);

function lstatOrNull(p) {
  try {
    return lstatSync(p);
  } catch (err) {
    if (err && err.code === "ENOENT") return null;
    throw err;
  }
}

function assertNoSymlinkPath(dirPath, filePath) {
  const dirSt = lstatOrNull(dirPath);
  if (dirSt && (dirSt.isSymbolicLink() || !dirSt.isDirectory())) {
    die(`Refusing to write inside symlinked/non-directory path: ${dirPath}`);
  }
  const fileSt = lstatOrNull(filePath);
  if (fileSt && (fileSt.isSymbolicLink() || !fileSt.isFile())) {
    die(`Refusing to overwrite non-regular/symlinked file: ${filePath}`);
  }
}

function writeRegularFileNoFollow(filePath, content, mode = 0o644) {
  const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_TRUNC | (fsConstants.O_NOFOLLOW || 0);
  const fd = openSync(filePath, flags, mode);
  try {
    writeFileSync(fd, content, "utf8");
    fchmodSync(fd, mode);
  } finally {
    closeSync(fd);
  }
}

function validateShellAliasName(targetHost) {
  if (!/^[A-Za-z_][A-Za-z0-9_-]*$/.test(String(targetHost || "")) || ZSH_RESERVED_WORDS.has(targetHost)) {
    die(`Invalid shell alias host name '${targetHost}' (must start with a letter/underscore and not be a shell reserved word).`);
  }
}

function validateTmuxSession(tmuxSession) {
  if (!/^[A-Za-z0-9_][A-Za-z0-9._-]*$/.test(String(tmuxSession || ""))) {
    die(`Invalid tmux session name '${tmuxSession}' (must start with alphanumeric/underscore and contain only alphanumeric, dot, underscore, or hyphen).`);
  }
}

export function installTmuxConfig(home) {
  const tmuxConf = join(home, ".tmux.conf");
  assertNoSymlinkPath(home, tmuxConf);
  const startMarker = "# >>> company-setup:tmux >>>";
  const endMarker = "# <<< company-setup:tmux <<<";
  const block = `${startMarker}
set -g mouse on
set -g history-limit 50000
set -g default-terminal "tmux-256color"
set -as terminal-overrides ",xterm-256color:Tc"
set -g escape-time 10
set -g focus-events on
set -g set-clipboard external
${endMarker}`;

  const orig = existsSync(tmuxConf) ? readFileSync(tmuxConf, "utf8") : "";
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const stripped = orig.replace(new RegExp(`\\n?${esc(startMarker)}[\\s\\S]*?${esc(endMarker)}\\n?`, "g"), "\n").trim();
  const next = (stripped ? `${stripped}\n\n${block}` : block) + "\n";
  if (next === orig) {
    say(`${tmuxConf} already up to date (no changes).`);
  } else {
    writeRegularFileNoFollow(tmuxConf, next, 0o644);
    say(`Updated ${tmuxConf}`);
  }
}

export function installHostShellAlias(targetHost, tmuxSession = "main", targetHome = homedir()) {
  validateShellAliasName(targetHost);
  validateTmuxSession(tmuxSession);
  const zshrcPath = join(targetHome, ".zshrc");
  assertNoSymlinkPath(targetHome, zshrcPath);
  const startMarker = `# >>> company-setup:shell-alias:${targetHost} >>>`;
  const endMarker = `# <<< company-setup:shell-alias:${targetHost} <<<`;
  const remoteTmuxCmd = [
    `command ssh -t -- ${targetHost}`,
    `'sh -c '\\''PATH=/opt/homebrew/bin:/usr/local/bin:$PATH; if command -v tmux >/dev/null 2>&1; then exec tmux new-session -A -s "$1"; else exec "\${SHELL:-/bin/sh}" -l; fi'\\'' _ '"'$session'"`,
  ].join(" ");
  const block = `${startMarker}
unalias -- ${targetHost} 2>/dev/null || true
${targetHost}() {
  if [ "$#" -gt 0 ] && [ "\${1#-}" != "$1" ]; then
    command ssh -- ${targetHost} "$@"
  elif [ "$#" -gt 1 ]; then
    command ssh -- ${targetHost} "$@"
  else
    local session="\${1:-${tmuxSession}}"
    case "$session" in
      ""|-*|*[!A-Za-z0-9._-]*)
        echo "Invalid tmux session name: $session" >&2
        return 1
        ;;
    esac
    ${remoteTmuxCmd}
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
    if (existsSync(zshrcPath)) {
      const ts = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 15);
      writeRegularFileNoFollow(`${zshrcPath}.bak-${ts}`, orig, 0o600);
    }
    writeRegularFileNoFollow(zshrcPath, next, 0o644);
    say(`Updated ${zshrcPath} with '${targetHost}' tmux SSH function (default session: ${tmuxSession})`);
  }
}

export function removeHostShellAlias(targetHost, targetHome = homedir()) {
  const zshrcPath = join(targetHome, ".zshrc");
  if (!existsSync(zshrcPath)) return;
  assertNoSymlinkPath(targetHome, zshrcPath);
  const startMarker = `# >>> company-setup:shell-alias:${targetHost} >>>`;
  const endMarker = `# <<< company-setup:shell-alias:${targetHost} <<<`;
  const orig = readFileSync(zshrcPath, "utf8");
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const stripped = orig.replace(new RegExp(`\\n?${esc(startMarker)}[\\s\\S]*?${esc(endMarker)}\\n?`, "g"), "\n").trim();
  const next = stripped ? `${stripped}\n` : "";
  if (next !== orig) {
    writeRegularFileNoFollow(zshrcPath, next, 0o644);
    say(`Removed '${targetHost}' tmux SSH function from ${zshrcPath}`);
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
  if (lanFallback && (!/^[A-Za-z0-9:][A-Za-z0-9._:-]*$/.test(lanHost) || lanHost.includes(".."))) {
    die(`Invalid LAN host '${lanHost}'`);
  }
  const shellAlias = opts.shellAlias !== false;
  const tmuxSession = String(opts.tmuxSession || "main").trim() || "main";
  if (shellAlias) {
    validateShellAliasName(targetHost);
    validateTmuxSession(tmuxSession);
  }

  const targetHome = opts.home || homedir();
  const fqdn = `${targetHost}.${apex}`;
  const sshDir = join(targetHome, ".ssh");
  const cfgPath = join(sshDir, "config");
  const homeSt = lstatOrNull(targetHome);
  if (homeSt && (homeSt.isSymbolicLink() || !homeSt.isDirectory())) {
    die(`Refusing to write inside symlinked/non-directory home: ${targetHome}`);
  }
  assertNoSymlinkPath(sshDir, cfgPath);
  mkdirSync(sshDir, { recursive: true });
  chmodSync(sshDir, 0o700);

  section(`Updating ~/.ssh/config for ${targetHost} (${fqdn}${lanFallback ? ` + LAN ${lanHost}` : ""})${forwardOmlx ? ` + oMLX LocalForward (${omlxPort})` : ""}`);

  const startMarker = `# >>> company-setup:${targetHost} >>>`;
  const endMarker = `# <<< company-setup:${targetHost} <<<`;

  const kexOut = sh(["ssh", "-Q", "kex"]);
  const kexSet = new Set(kexOut.ok ? kexOut.stdout.split("\n") : []);
  const pqAlgs = ["mlkem768x25519-sha256", "sntrup761x25519-sha512"].filter((a) => kexSet.has(a));
  const kexLine = pqAlgs.length ? `KexAlgorithms ^${pqAlgs.join(",")}` : "";

  // Key ControlPath on %n (alias) so LAN <-> Tunnel transitions share one ControlMaster slot without LocalForward port collisions.
  const fwdLines = forwardOmlx
    ? `\n  LocalForward 127.0.0.1:${omlxPort} 127.0.0.1:${omlxPort}\n  ControlMaster auto\n  ControlPath ~/.ssh/cm-%r@%n:%p\n  ControlPersist ${controlPersist}`
    : "";

  // Require ${fqdn} to already be pinned in ~/.ssh/known_hosts before allowing direct LAN so first-use TOFU always bootstraps over Cloudflare Tunnel.
  const lanBlock = lanFallback
    ? `Match originalhost ${targetHost} exec "/usr/bin/ssh-keygen -F ${fqdn} >/dev/null 2>&1 && /usr/bin/nc -z -G 1 -- ${lanHost} 22 >/dev/null 2>&1"
  HostName ${lanHost}
  ProxyCommand none

`
    : "";
  const cfdQuoted = cfd.includes(" ") ? `'${cfd.replace(/'/g, "'\\''")}'` : cfd;

  // Keepalives and User live in the alias-level Host block so transient ssh-gen failures never drop them.
  // Match originalhost ensures direct `ssh ${lanHost}` is never hijacked into Cloudflare Tunnel.
  // HostKeyAlias pins both LAN and Tunnel paths to the same known_hosts key for ${fqdn}.
  const block = `${startMarker}
${lanBlock}Host ${targetHost}
  HostName ${fqdn}
  HostKeyAlias ${fqdn}
  User ${targetUser}${fwdLines}
  ServerAliveInterval ${serverAliveInterval}
  ServerAliveCountMax ${serverAliveCountMax}

Match originalhost ${targetHost},${fqdn} exec "${cfdQuoted} access ssh-gen --hostname ${fqdn}"
  User ${targetUser}
  ProxyCommand ${cfdQuoted} --edge-ip-version 4 access ssh --hostname ${fqdn}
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
      const mMatch = stripped.match(/^Match\s+.*\b(?:original)?host\s+([^\s]+)/i);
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
      assertNoSymlinkPath(sshDir, bak);
      writeRegularFileNoFollow(bak, orig, 0o600);
      say(`Backed up existing ~/.ssh/config to ${bak}`);
    }
    if (commentedAny) say(`Commented out conflicting unmanaged Host/Match stanza for ${targetHost}/${fqdn}`);
    writeRegularFileNoFollow(cfgPath, newText, 0o600);
    say(`Updated ${cfgPath}`);
  }

  const binDir = join(targetHome, ".local", "bin");
  const logoutScript = join(binDir, `${targetHost}-ssh-logout`);
  assertNoSymlinkPath(binDir, logoutScript);
  mkdirSync(binDir, { recursive: true });
  writeRegularFileNoFollow(
    logoutScript,
    `#!/bin/sh\nset -e\nrm -f "$HOME/.cloudflared/${fqdn}"* "$HOME/.cloudflared/${team}.cloudflareaccess.com"*\necho "Logged out of Access for ${fqdn}. Next ssh ${targetHost} will open a browser."\n`,
    0o755
  );

  if (shellAlias) {
    installHostShellAlias(targetHost, tmuxSession, targetHome);
  } else {
    removeHostShellAlias(targetHost, targetHome);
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
  ensureBrewPkg("tmux", "tmux");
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
      new RegExp(`^\\s*Match\\s+(?:originalhost|host)\\s+[^\\n]*\\b${esc(fqdn)}\\b[^\\n]*exec\\s+.*access\\s+ssh-gen`, "im").test(t) &&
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
      new RegExp(`^serveraliveinterval\\s+${wantAliveInt}\\s*$`, "im").test(eff.stdout) &&
      new RegExp(`^hostkeyalias\\s+${esc(fqdn)}\\s*$`, "im").test(eff.stdout);
    if (effOk) checkPass(`ssh -G ${hostName} resolves ServerAliveInterval ${wantAliveInt}, ServerAliveCountMax ${wantAliveMax}, HostKeyAlias ${fqdn}`);
    else checkFail(`ssh -G ${hostName} does not resolve expected keepalives/HostKeyAlias (ServerAliveInterval ${wantAliveInt}, ServerAliveCountMax ${wantAliveMax}, HostKeyAlias ${fqdn})`);

    if (cfg.lanFallback !== false) {
      const wantLanHost = String(cfg.lanHost || "").trim() || `${hostName}.local`;
      const hasLan =
        new RegExp(`^\\s*Match\\s+originalhost\\s+${esc(hostName)}\\s+exec\\s+.*--\\s+${esc(wantLanHost)}\\s+22\\b`, "im").test(keepaliveScope) &&
        new RegExp(`^\\s*HostName\\s+${esc(wantLanHost)}\\s*$`, "im").test(keepaliveScope) &&
        /^\s*ProxyCommand\s+none\s*$/im.test(keepaliveScope) &&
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
    const escZ = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const aliasBlock = zshrc.match(new RegExp(`# >>> company-setup:shell-alias:${escZ(hostName)} >>>[\\s\\S]*?# <<< company-setup:shell-alias:${escZ(hostName)} <<<`));
    if (aliasBlock && aliasBlock[0].includes("tmux new-session -A -s")) {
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

    const lTmuxConf = join(userHomeDir(lUser), ".tmux.conf");
    const lTmuxText = existsSync(lTmuxConf) ? readFileSync(lTmuxConf, "utf8") : "";
    if (lTmuxText.includes("# >>> company-setup:tmux >>>") && lTmuxText.includes("# <<< company-setup:tmux <<<")) {
      checkPass(`${lTmuxConf} configured for persistent tmux SSH sessions`);
    } else checkFail(`${lTmuxConf} missing managed company-setup:tmux block`);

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
