/**
 * Local macOS Cloudflare Tunnel runner/SSH-CA staging, summary formatting, and edge probes.
 */

import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { checkFail, checkPass, sh, shQuote, userHomeDir, writeIfChanged } from "./common.js";
import { ensureSafeDir } from "./safe-fs.js";

export const SESSION = "720h";
export const TUNNEL_PROTOCOLS = new Set(["http2", "quic", "auto"]);
export const DEFAULT_TUNNEL_PROTOCOL = "http2";
export const DEFAULT_CLIENT_ALIVE_INTERVAL = 30;
export const DEFAULT_CLIENT_ALIVE_COUNT_MAX = 6;
export const DEFAULT_SERVER_ALIVE_INTERVAL = 30;
export const DEFAULT_SERVER_ALIVE_COUNT_MAX = 6;

export function normalizeTunnelProtocol(raw = DEFAULT_TUNNEL_PROTOCOL) {
  const proto = String(raw || DEFAULT_TUNNEL_PROTOCOL).trim().toLowerCase();
  if (!TUNNEL_PROTOCOLS.has(proto)) {
    throw new Error(`invalid tunnel protocol '${raw}': expected one of http2, quic, auto`);
  }
  return proto;
}

export function normalizeKeepaliveInt(label, raw, fallback) {
  const val = raw === undefined || raw === null || raw === "" ? fallback : Number(raw);
  if (!Number.isInteger(val) || val < 0 || val > 86400) {
    throw new Error(`invalid ${label} '${raw}': expected integer 0-86400`);
  }
  return val;
}

/**
 * Build SSH auth_principals lines for Cloudflare Access short-lived certs.
 * Emits `${companySlug}:${localPart}` (multi-company namespace) plus the full
 * email (matches Access cert identity). Never emits bare local-part alone —
 * that collides across companies when multiple CAs are trusted on one host.
 */
export function emailPrincipals(emails, { companySlug = "" } = {}) {
  const slug = String(companySlug || "").trim().toLowerCase();
  if (!slug) {
    throw new Error("companySlug is required for auth_principals namespacing");
  }
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(slug)) {
    throw new Error(`invalid companySlug for auth_principals: ${companySlug}`);
  }
  const seen = [];
  for (const email of emails) {
    const e = String(email || "").trim().toLowerCase();
    if (!e.includes("@")) throw new Error(`EMAILS entry is not an email: ${email}`);
    const local = e.split("@", 1)[0].trim();
    if (!local) continue;
    const prefixed = `${slug}:${local}`;
    if (!seen.includes(prefixed)) seen.push(prefixed);
    if (!seen.includes(e)) seen.push(e);
  }
  return seen;
}

export function installLocal({
  company,
  host,
  team,
  apex,
  sshUser,
  emails,
  tunnelId,
  runToken,
  caPub,
  binary,
  tunnelProtocol = DEFAULT_TUNNEL_PROTOCOL,
  clientAliveInterval = DEFAULT_CLIENT_ALIVE_INTERVAL,
  clientAliveCountMax = DEFAULT_CLIENT_ALIVE_COUNT_MAX,
  skipLaunchAgent = false,
  stageDir = "",
}) {
  const protocol = normalizeTunnelProtocol(tunnelProtocol);
  const aliveInterval = normalizeKeepaliveInt("ClientAliveInterval", clientAliveInterval, DEFAULT_CLIENT_ALIVE_INTERVAL);
  const aliveCountMax = normalizeKeepaliveInt("ClientAliveCountMax", clientAliveCountMax, DEFAULT_CLIENT_ALIVE_COUNT_MAX);

  const hostname = `${host}.${apex}`;
  const homeDir = userHomeDir(sshUser);
  const cfg = join(homeDir, ".config", company, `${host}-ssh`);
  ensureSafeDir(homeDir, cfg, 0o700);

  let changed = false;
  changed = writeIfChanged(join(cfg, "tunnel.id"), `${tunnelId}\n`, 0o644, homeDir) || changed;
  changed = writeIfChanged(join(cfg, "tunnel.token"), runToken, 0o600, homeDir) || changed;

  const runner = join(cfg, "run-tunnel.sh");
  const script = `#!/bin/sh\nexec ${shQuote(binary)} tunnel --protocol ${shQuote(protocol)} run --token-file ${shQuote(join(cfg, "tunnel.token"))}\n`;
  changed = writeIfChanged(runner, script, 0o755, homeDir) || changed;

  const stageHome = stageDir ? resolve(stageDir) : resolve(homedir());
  const caStageDir = stageDir || join(homedir(), ".config", company, `${host}-ssh-ca-stage`);
  ensureSafeDir(stageHome, caStageDir, 0o700);

  writeIfChanged(join(caStageDir, "cloudflare-access-ca.pub"), `${caPub}\n`, 0o644, stageHome);
  const principalsBody =
    `# Cloudflare Access identities allowed to log in as ${sshUser} via short-lived SSH certs.\n` +
    `# Principals are namespaced as ${company}:<email-local-part> for multi-company CA isolation.\n` +
    emailPrincipals(emails, { companySlug: company }).join("\n") +
    "\n";
  writeIfChanged(join(caStageDir, `auth_principals-${sshUser}`), principalsBody, 0o644, stageHome);

  const sshdDropin = [
    "# Trust Cloudflare Access short-lived SSH certificates (managed by company-setup CLOUDFLARE.md)",
    "TrustedUserCAKeys /etc/ssh/cloudflare-access-ca.pub",
    "AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u",
    "# Reject passwords and static ~/.ssh/authorized_keys; require Cloudflare Access short-lived certs only.",
    "PasswordAuthentication no",
    "KbdInteractiveAuthentication no",
    "AuthorizedKeysFile none",
    "# Keep Cloudflare Access SSH WebSocket/tunnel streams alive across idle periods and brief network blips.",
    `ClientAliveInterval ${aliveInterval}`,
    `ClientAliveCountMax ${aliveCountMax}`,
    "",
  ].join("\n");
  writeIfChanged(join(caStageDir, "300-cloudflare-ssh-ca.conf"), sshdDropin, 0o644, stageHome);

  const caInstaller = join(caStageDir, "install-ssh-ca.sh");
  const caInstallerBody = `#!/bin/zsh
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run with sudo: sudo $0" >&2
  exit 1
fi

STAGE=${shQuote(caStageDir)}
SSH_USER=${shQuote(sshUser)}
COMPANY=${shQuote(company)}
ALLOWED_UID="\${SUDO_UID:-0}"

for p in "$STAGE" "$STAGE/cloudflare-access-ca.pub" "$STAGE/auth_principals-$SSH_USER" "$STAGE/300-cloudflare-ssh-ca.conf"; do
  if [[ -L "$p" ]]; then
    echo "Refusing symlinked staging path: $p" >&2
    exit 1
  fi
  OWNER_UID="$(stat -f '%u' "$p" 2>/dev/null || stat -c '%u' "$p")"
  if [[ "$OWNER_UID" != "0" && "$OWNER_UID" != "$ALLOWED_UID" ]]; then
    echo "Refusing staging path not owned by root or invoking admin ($ALLOWED_UID): $p (owner $OWNER_UID)" >&2
    exit 1
  fi
done

echo "==> 1. Installing Cloudflare Access SSH CA and principal map"
install -d -o root -g wheel -m 755 /etc/ssh/auth_principals
# Merge CA public key instead of overwriting so other companies' CAs stay intact.
touch /etc/ssh/cloudflare-access-ca.pub
chmod 644 /etc/ssh/cloudflare-access-ca.pub
chown root:wheel /etc/ssh/cloudflare-access-ca.pub
CA_LINE="$(cat "$STAGE/cloudflare-access-ca.pub")"
if ! grep -Fqx "$CA_LINE" /etc/ssh/cloudflare-access-ca.pub; then
  printf '%s\\n' "$CA_LINE" >> /etc/ssh/cloudflare-access-ca.pub
fi
PRINC_DST="/etc/ssh/auth_principals/$SSH_USER"
PRINC_NEW="$STAGE/auth_principals-$SSH_USER"
PREFIX="$COMPANY:"
# Refuse bare local-part principals (multi-CA collision). Merge other companies' namespaced lines.
if [[ -f "$PRINC_DST" ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" == \\#* ]] && continue
    if [[ "$line" != *:* && "$line" != *@* ]]; then
      echo "Refusing bare local-part principal on multi-company host: $line (re-run install after migrating to {company}:local + email)" >&2
      exit 1
    fi
  done < "$PRINC_DST"
  {
    echo "# Cloudflare Access identities (merged; company-namespaced)"
    while IFS= read -r line || [[ -n "$line" ]]; do
      [[ -z "$line" || "$line" == \\#* ]] && continue
      # Keep only foreign company-prefixed principals; this company's lines + emails come from the staged file
      if [[ "$line" == *:* && "$line" != "$PREFIX"* ]]; then
        echo "$line"
      fi
    done < "$PRINC_DST"
    grep -v '^#' "$PRINC_NEW" | grep -v '^$' || true
  } > "$PRINC_DST.merged"
  install -o root -g wheel -m 644 "$PRINC_DST.merged" "$PRINC_DST"
  rm -f "$PRINC_DST.merged"
else
  install -o root -g wheel -m 644 "$PRINC_NEW" "$PRINC_DST"
fi
DROPIN="/etc/ssh/sshd_config.d/300-cloudflare-ssh-ca.conf"
DROPIN_BAK="$DROPIN.bak-company-setup"
rm -f "$DROPIN_BAK"
if [[ -f "$DROPIN" ]]; then
  cp "$DROPIN" "$DROPIN_BAK"
fi
install -o root -g wheel -m 644 "$STAGE/300-cloudflare-ssh-ca.conf" "$DROPIN"

echo "==> 2. Validating sshd config (restores previous drop-in on failure)"
if ! sshd -t; then
  if [[ -f "$DROPIN_BAK" ]]; then
    mv "$DROPIN_BAK" "$DROPIN"
    echo "sshd -t failed; previous drop-in restored. Existing sshd is untouched." >&2
  else
    rm -f "$DROPIN"
    echo "sshd -t failed; new drop-in removed (no previous drop-in to restore)." >&2
  fi
  exit 1
fi
rm -f "$DROPIN_BAK"

echo "==> 3. Effective settings (AuthorizedKeysFile omitted when set to none)"
sshd -T | grep -iE '^(trustedusercakeys|authorizedprincipalsfile|authorizedkeysfile|passwordauthentication|allowusers|pubkeyauthentication|clientaliveinterval|clientalivecountmax) ' || true

echo "==> Done. macOS sshd is socket-activated, so new connections use the updated config without a reload."
`;
  writeIfChanged(caInstaller, caInstallerBody, 0o700, stageHome);

  let agent = "skipped (LaunchDaemon managed)";
  if (!skipLaunchAgent) {
    const label = `com.${company}.${host}-ssh-tunnel`;
    const plistDir = join(homeDir, "Library", "LaunchAgents");
    ensureSafeDir(homeDir, plistDir);
    const plistPath = join(plistDir, `${label}.plist`);
    const plist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${label}</string>
  <key>ProgramArguments</key><array><string>${runner}</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${join(cfg, "tunnel.log")}</string>
  <key>StandardErrorPath</key><string>${join(cfg, "tunnel.log")}</string>
</dict>
</plist>
`;
    const plistChanged = writeIfChanged(plistPath, plist, 0o644, homeDir);
    const uid = typeof process.getuid === "function" ? process.getuid() : Number(sh(["id", "-u"]).stdout.trim());
    const target = `gui/${uid}/${label}`;
    const loaded = sh(["launchctl", "print", target]).ok;
    if (!loaded) {
      const b = sh(["launchctl", "bootstrap", `gui/${uid}`, plistPath]);
      if (!b.ok) throw new Error(`launchctl bootstrap failed: ${b.stderr}`);
      const e = sh(["launchctl", "enable", target]);
      if (!e.ok) throw new Error(`launchctl enable failed: ${e.stderr}`);
      agent = "started";
    } else if (changed || plistChanged) {
      const k = sh(["launchctl", "kickstart", "-k", target]);
      if (!k.ok) throw new Error(`launchctl kickstart failed: ${k.stderr}`);
      agent = "restarted";
    } else {
      agent = "running";
    }
  }

  const logoutDir = join(homeDir, ".local", "bin");
  ensureSafeDir(homeDir, logoutDir);
  const logout = join(logoutDir, `${host}-ssh-logout`);
  const logoutBody = `#!/bin/sh
set -e
rm -f \\
  "$HOME/.cloudflared/"${shQuote(hostname)}* \\
  "$HOME/.cloudflared/"${shQuote(`${team}.cloudflareaccess.com`)}*
echo "Logged out of Access for ${hostname}. Next ssh ${host} will open a browser."
`;
  writeIfChanged(logout, logoutBody, 0o755, homeDir);

  return { agent, logout, caInstaller, tunnelChanged: changed };
}

export function formatProvisionSummaryText({
  summary,
  host,
  sshHostname,
  omlxHostname,
  sshUser,
  binary,
  serverAliveInterval = DEFAULT_SERVER_ALIVE_INTERVAL,
  serverAliveCountMax = DEFAULT_SERVER_ALIVE_COUNT_MAX,
}) {
  const aliveInterval = normalizeKeepaliveInt("ServerAliveInterval", serverAliveInterval, DEFAULT_SERVER_ALIVE_INTERVAL);
  const aliveCountMax = normalizeKeepaliveInt("ServerAliveCountMax", serverAliveCountMax, DEFAULT_SERVER_ALIVE_COUNT_MAX);
  const protoSuffix = summary?.tunnel?.protocol ? ` protocol=${summary.tunnel.protocol}` : "";
  const lines = [
    `tunnel: ${summary.tunnel.state} ${summary.tunnel.id}${protoSuffix}`,
    `ingress: ${summary.ingress.state} ${summary.ingress.ssh}${summary.ingress.omlx ? `, ${summary.ingress.omlx}` : ""}`,
    `dns: ${summary.dns.ssh} ${sshHostname}`,
  ];
  if (omlxHostname) lines.push(`dns: ${summary.dns.omlx} ${omlxHostname}`);
  lines.push(`access: ${summary.access.ssh} ${sshHostname} session=${SESSION} binding_cookie=off`);
  if (omlxHostname) lines.push(`access: ${summary.access.omlx} ${omlxHostname} session=${SESSION} binding_cookie=off`);
  lines.push(
    `org-session: ${summary.org_session}`,
    `ssh-ca: ${summary.ssh_ca.state} (staged installer: ${summary.ssh_ca.installer})`,
    `launchagent: ${summary.launchagent}`,
    `logout: ${summary.logout_script}`,
    "",
    "Install SSH CA on this server (one-time root step):",
    `  sudo ${summary.ssh_ca.installer}`,
    "",
    "Client ~/.ssh/config:",
    `Host ${host}`,
    `  HostName ${sshHostname}`,
    "",
    `Match host ${sshHostname} exec "${binary} access ssh-gen --hostname %h"`,
    `  User ${sshUser}`,
    `  ProxyCommand ${binary} --edge-ip-version 4 access ssh --hostname %h`,
    `  IdentityFile ~/.cloudflared/${sshHostname}-cf_key`,
    `  CertificateFile ~/.cloudflared/${sshHostname}-cf_key-cert.pub`,
    "  IdentitiesOnly yes",
    `  ServerAliveInterval ${aliveInterval}`,
    `  ServerAliveCountMax ${aliveCountMax}`
  );
  return lines.join("\n");
}

export async function checkEdgeAccess(fqdn, labelPrefix = "Edge") {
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
