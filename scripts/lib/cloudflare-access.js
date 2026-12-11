/**
 * Cloudflare Access SSH (+ optional oMLX) control-plane provisioning & verification library.
 *
 * Pure Bun + JS, zero npm dependencies. Used both in-process by `setup.js`
 * (`scripts/lib/host.js`, `scripts/lib/client.js`) and via the standalone CLI
 * `scripts/access-ssh-setup.js`.
 */

import { chmodSync, mkdirSync } from "node:fs";
import { homedir, userInfo } from "node:os";
import { join } from "node:path";
import { checkFail, checkPass, findCloudflared, sh, shQuote, userHomeDir, writeIfChanged } from "./common.js";

export const API_BASE = "https://api.cloudflare.com/client/v4";
export const SESSION = "720h";

export const TUNNEL_PROTOCOLS = new Set(["http2", "quic", "auto"]);
export const DEFAULT_TUNNEL_PROTOCOL = "http2";
export const DEFAULT_CLIENT_ALIVE_INTERVAL = 30;
export const DEFAULT_CLIENT_ALIVE_COUNT_MAX = 6;
export const DEFAULT_SERVER_ALIVE_INTERVAL = 30;
export const DEFAULT_SERVER_ALIVE_COUNT_MAX = 6;

export const CF_SLUG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
export const HEX_OR_ID_RE = /^[A-Za-z0-9_-]{8,128}$/;
export const PORT_RE = /^[0-9]{1,5}$/;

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

const APP_READONLY_KEYS = new Set(["id", "uid", "aud", "created_at", "updated_at", "scim_config"]);
const ORG_READONLY_KEYS = new Set(["id", "created_at", "updated_at"]);

async function api(token, method, path, body = undefined) {
  try {
    const resp = await fetch(API_BASE + path, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(30_000),
    });
    const text = await resp.text();
    let payload;
    try {
      payload = JSON.parse(text);
    } catch {
      payload = { success: false, errors: [{ message: text.slice(0, 300) }] };
    }
    return [resp.status, payload];
  } catch (err) {
    return [0, { success: false, errors: [{ message: String(err?.message || err) }] }];
  }
}

function cfError(payload) {
  const errors = payload?.errors || [];
  if (!errors.length) return "Cloudflare API error";
  const err = errors[0];
  return err?.message || String(err);
}

function requireOk(status, payload, what) {
  if (status === 0 || status >= 400 || !payload?.success) {
    throw new Error(`${what}: ${cfError(payload)}`);
  }
  return payload.result;
}

export function keychainToken(company, sshUser = "") {
  const envToken = (process.env.CF_API_TOKEN || "").trim();
  if (envToken) return envToken;
  const currentUser = userInfo().username;
  const candidates = [currentUser];
  if (sshUser && !candidates.includes(sshUser)) candidates.push(sshUser);

  for (const acct of candidates) {
    const r = sh(["security", "find-generic-password", "-s", `${company}-cf-admin`, "-a", acct, "-w"]);
    if (r.ok && r.stdout.trim()) return r.stdout.trim();
  }
  throw new Error(`Keychain has no generic password ${company}-cf-admin for account ${currentUser}`);
}

function hostnameResolves(hostname) {
  const r = sh(["dig", "+time=5", "+tries=2", "+short", "A", hostname], { timeout: 15_000 });
  if (!r.ok) return false;
  return r.stdout.split("\n").some((line) => {
    const s = line.trim();
    return s.length > 0 && s[0] >= "0" && s[0] <= "9";
  });
}

async function findTunnel(token, account, name, fatal = true) {
  const qName = encodeURIComponent(name);
  const qAcct = encodeURIComponent(account);
  const [status, payload] = await api(
    token,
    "GET",
    `/accounts/${qAcct}/cfd_tunnel?name=${qName}&is_deleted=false`
  );
  if (status === 0 || status >= 400 || !payload?.success) {
    if (fatal) requireOk(status, payload, "list tunnels");
    return [null, cfError(payload)];
  }
  for (const tunnel of payload.result || []) {
    if (tunnel?.name === name && !tunnel?.deleted_at) return [tunnel, null];
  }
  return [null, null];
}

async function ensureTunnel(token, account, name) {
  const [existing] = await findTunnel(token, account, name, true);
  if (existing) return [existing.id, false];
  const qAcct = encodeURIComponent(account);
  const [status, payload] = await api(token, "POST", `/accounts/${qAcct}/cfd_tunnel`, {
    name,
    config_src: "cloudflare",
  });
  const created = requireOk(status, payload, "create tunnel");
  return [created.id, true];
}

async function tunnelToken(token, account, tunnelId) {
  const qAcct = encodeURIComponent(account);
  const qTid = encodeURIComponent(tunnelId);
  const [status, payload] = await api(token, "GET", `/accounts/${qAcct}/cfd_tunnel/${qTid}/token`);
  const result = requireOk(status, payload, "read tunnel token");
  if (typeof result !== "string" || !result) throw new Error("read tunnel token: empty result");
  return result;
}

function managedIngressMap(sshHostname, omlxHostname = null, omlxPort = "8000") {
  const rules = [[sshHostname, "ssh://localhost:22"]];
  if (omlxHostname) rules.push([omlxHostname, `http://127.0.0.1:${omlxPort}`]);
  return rules;
}

function mergeIngress(existingRules, managed) {
  const rules = Array.isArray(existingRules) ? existingRules : [];
  const managedMap = new Map(managed);
  let catchAll = null;
  const nonCatchAll = [];
  for (const rule of rules) {
    if (!rule?.hostname) catchAll = { ...rule };
    else nonCatchAll.push({ ...rule });
  }

  const updatedRules = [];
  const seen = new Set();
  for (const rule of nonCatchAll) {
    const h = rule.hostname;
    if (managedMap.has(h) && !rule.path) {
      updatedRules.push({ ...rule, service: managedMap.get(h) });
      seen.add(h);
    } else {
      updatedRules.push(rule);
    }
  }

  for (const [h, svc] of managed) {
    if (!seen.has(h)) updatedRules.push({ hostname: h, service: svc });
  }

  updatedRules.push(catchAll || { service: "http_status:404" });
  return updatedRules;
}

async function ensureIngress(token, account, tunnelId, sshHostname, omlxHostname = null, omlxPort = "8000") {
  const qAcct = encodeURIComponent(account);
  const qTid = encodeURIComponent(tunnelId);
  const [status, payload] = await api(token, "GET", `/accounts/${qAcct}/cfd_tunnel/${qTid}/configurations`);
  const current = requireOk(status, payload, "read tunnel config") || {};
  const currentCfg = { ...(current.config || {}) };
  const existingIngress = Array.isArray(currentCfg.ingress) ? currentCfg.ingress : [];
  const merged = mergeIngress(existingIngress, managedIngressMap(sshHostname, omlxHostname, omlxPort));
  if (Bun.deepEquals(merged, existingIngress)) return false;

  currentCfg.ingress = merged;
  const [putStatus, putPayload] = await api(
    token,
    "PUT",
    `/accounts/${qAcct}/cfd_tunnel/${qTid}/configurations`,
    { config: currentCfg }
  );
  requireOk(putStatus, putPayload, "set tunnel ingress");
  return true;
}

async function ensureDns(token, zoneId, hostname, tunnelId) {
  const target = `${tunnelId}.cfargotunnel.com`;
  const qZone = encodeURIComponent(zoneId);
  const qHost = encodeURIComponent(hostname);
  const [status, payload] = await api(token, "GET", `/zones/${qZone}/dns_records?name=${qHost}`);
  if (status === 403) {
    if (hostnameResolves(hostname)) return "present (API forbidden; name already resolves)";
    throw new Error(
      `dns: token cannot edit DNS and ${hostname} does not resolve. Add CNAME ${hostname} -> ${target} (proxied).`
    );
  }
  const records = requireOk(status, payload, "list DNS") || [];
  const exact = records.filter((r) => (r?.name || "").replace(/\.+$/, "") === hostname);
  if (exact.length > 0) {
    const cnames = exact.filter((r) => r?.type === "CNAME");
    if (cnames.length === 1 && exact.length === 1) {
      const rec = cnames[0];
      if ((rec?.content || "").replace(/\.+$/, "") === target && rec?.proxied === true) return "present";
    }
    const desc = exact.map((r) => `${r?.type} ${r?.content} (proxied=${r?.proxied})`).join(", ");
    throw new Error(`dns: ${hostname} exists but is not a proxied CNAME to ${target} (found: ${desc})`);
  }

  const [postStatus, postPayload] = await api(token, "POST", `/zones/${qZone}/dns_records`, {
    type: "CNAME",
    name: hostname,
    content: target,
    proxied: true,
    ttl: 1,
  });
  requireOk(postStatus, postPayload, "create DNS");
  return "created";
}

function accessIncludes(emails, emailDomain = "") {
  const includes = [];
  if (emailDomain) includes.push({ email_domain: { domain: emailDomain } });
  for (const email of emails) {
    if (!email.includes("@")) throw new Error(`EMAILS entry is not an email: ${email}`);
    includes.push({ email: { email } });
  }
  return includes;
}

async function findApp(token, account, hostname, fatal = true) {
  const qAcct = encodeURIComponent(account);
  let page = 1;
  while (true) {
    const [status, payload] = await api(token, "GET", `/accounts/${qAcct}/access/apps?per_page=50&page=${page}`);
    if (status === 0 || status >= 400 || !payload?.success) {
      if (fatal) requireOk(status, payload, "list Access apps");
      return [null, cfError(payload)];
    }
    const apps = payload.result || [];
    for (const app of apps) {
      const domains = new Set(app?.self_hosted_domains || []);
      if (app?.domain) domains.add(app.domain);
      if (domains.has(hostname)) return [app, null];
    }
    const totalPages = payload?.result_info?.total_pages || 1;
    if (page >= totalPages || apps.length === 0) return [null, null];
    page += 1;
  }
}

async function ensureAccess(
  token,
  account,
  hostname,
  appName,
  emails,
  { emailDomain = "", appLauncherVisible = false, managedOauth = false } = {}
) {
  const qAcct = encodeURIComponent(account);
  const [app] = await findApp(token, account, hostname, true);
  if (!app) {
    const body = {
      name: appName,
      domain: hostname,
      type: "self_hosted",
      session_duration: SESSION,
      enable_binding_cookie: false,
      app_launcher_visible: appLauncherVisible,
      auto_redirect_to_identity: true,
      http_only_cookie_attribute: true,
      policies: [
        {
          name: "allow-company",
          decision: "allow",
          precedence: 1,
          include: accessIncludes(emails, emailDomain),
        },
      ],
    };
    if (managedOauth) body.oauth_configuration = { enabled: true };
    const [status, payload] = await api(token, "POST", `/accounts/${qAcct}/access/apps`, body);
    const created = requireOk(status, payload, `create Access app ${appName}`);
    return ["created", created.id];
  }

  const qApp = encodeURIComponent(app.id);
  const [getStatus, getPayload] = await api(token, "GET", `/accounts/${qAcct}/access/apps/${qApp}`);
  const full = requireOk(getStatus, getPayload, `read Access app ${appName}`) || app;

  const oauthCfg = { ...(full.oauth_configuration || {}) };
  const oauthDrift = managedOauth && oauthCfg.enabled !== true;
  if (full.session_duration === SESSION && full.enable_binding_cookie === false && !oauthDrift) {
    return ["present", full.id];
  }

  const body = {};
  for (const [k, v] of Object.entries(full)) {
    if (!APP_READONLY_KEYS.has(k) && k !== "policies") body[k] = v;
  }
  body.session_duration = SESSION;
  body.enable_binding_cookie = false;
  if (managedOauth) {
    oauthCfg.enabled = true;
    body.oauth_configuration = oauthCfg;
  }
  const [putStatus, putPayload] = await api(token, "PUT", `/accounts/${qAcct}/access/apps/${qApp}`, body);
  requireOk(putStatus, putPayload, `update Access app ${appName}`);
  return ["updated", full.id];
}

async function ensureOrgSession(token, account) {
  const qAcct = encodeURIComponent(account);
  const path = `/accounts/${qAcct}/access/organizations`;
  const [status, payload] = await api(token, "GET", path);
  if (status === 403) {
    return "skipped (token lacks Access: Organizations scope; verify 1-month global session in dashboard)";
  }
  if (status === 0 || status >= 400 || !payload?.success) return `skipped (${cfError(payload)})`;
  const org = payload.result || {};
  if (org.session_duration === SESSION) return `present (${SESSION})`;

  const body = {};
  for (const [k, v] of Object.entries(org)) {
    if (!ORG_READONLY_KEYS.has(k)) body[k] = v;
  }
  body.session_duration = SESSION;
  const [putStatus, putPayload] = await api(token, "PUT", path, body);
  if (putStatus === 403) {
    return `current=${org.session_duration} (token lacks write scope; set global session to ${SESSION} in dashboard)`;
  }
  if (putStatus === 0 || putStatus >= 400 || !putPayload?.success) return `warning (${cfError(putPayload)})`;
  return `updated (${SESSION})`;
}

async function ensureSshCa(token, account, appId) {
  const qAcct = encodeURIComponent(account);
  const qApp = encodeURIComponent(appId);
  const path = `/accounts/${qAcct}/access/apps/${qApp}/ca`;
  const [status, payload] = await api(token, "GET", path);
  if (status === 200 && payload?.success && payload?.result?.public_key) {
    return ["present", String(payload.result.public_key).trim()];
  }
  if (status !== 404 && status !== 200) requireOk(status, payload, "read Access SSH CA");
  const [postStatus, postPayload] = await api(token, "POST", path, {});
  const created = requireOk(postStatus, postPayload, "create Access SSH CA");
  const pub = String(created?.public_key || "").trim();
  if (!pub) throw new Error("create Access SSH CA: empty public_key");
  return ["created", pub];
}

function emailPrincipals(emails) {
  const seen = [];
  for (const email of emails) {
    const local = email.split("@", 1)[0].trim();
    if (local && !seen.includes(local)) seen.push(local);
  }
  return seen;
}

function installLocal({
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
  mkdirSync(cfg, { recursive: true });
  chmodSync(cfg, 0o700);

  let changed = false;
  changed = writeIfChanged(join(cfg, "tunnel.id"), `${tunnelId}\n`, 0o644) || changed;
  changed = writeIfChanged(join(cfg, "tunnel.token"), runToken, 0o600) || changed;

  const runner = join(cfg, "run-tunnel.sh");
  // Use --token-file so the secret tunnel token is never exposed in `ps` argv or env.
  // Pass --protocol explicitly (default http2) to prevent UDP/QUIC NAT idle drops on Wi-Fi/consumer routers.
  const script = `#!/bin/sh\nexec ${shQuote(binary)} tunnel --protocol ${shQuote(protocol)} run --token-file ${shQuote(join(cfg, "tunnel.token"))}\n`;
  changed = writeIfChanged(runner, script, 0o755) || changed;

  // Stage root-executed SSH CA installer and /etc/ssh/ inputs strictly inside an
  // invoker-owned 0700 directory (e.g. WORK_DIR or invoking admin's ~/.config),
  // NEVER inside sshUser's writable home directory.
  const caStageDir = stageDir || join(homedir(), ".config", company, `${host}-ssh-ca-stage`);
  mkdirSync(caStageDir, { recursive: true, mode: 0o700 });
  chmodSync(caStageDir, 0o700);

  writeIfChanged(join(caStageDir, "cloudflare-access-ca.pub"), `${caPub}\n`, 0o644);
  const principalsBody =
    `# Cloudflare Access identities allowed to log in as ${sshUser} via short-lived SSH certs.\n` +
    emailPrincipals(emails).join("\n") +
    "\n";
  writeIfChanged(join(caStageDir, `auth_principals-${sshUser}`), principalsBody, 0o644);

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
  writeIfChanged(join(caStageDir, "300-cloudflare-ssh-ca.conf"), sshdDropin, 0o644);

  const caInstaller = join(caStageDir, "install-ssh-ca.sh");
  const caInstallerBody = `#!/bin/zsh
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run with sudo: sudo $0" >&2
  exit 1
fi

STAGE=${shQuote(caStageDir)}
SSH_USER=${shQuote(sshUser)}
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
install -o root -g wheel -m 644 "$STAGE/auth_principals-$SSH_USER" "/etc/ssh/auth_principals/$SSH_USER"
install -o root -g wheel -m 644 "$STAGE/300-cloudflare-ssh-ca.conf" /etc/ssh/sshd_config.d/300-cloudflare-ssh-ca.conf

echo "==> 2. Validating sshd config (reverts drop-in on failure)"
if ! sshd -t; then
  rm -f /etc/ssh/sshd_config.d/300-cloudflare-ssh-ca.conf
  echo "sshd -t failed; drop-in reverted. Existing sshd is untouched." >&2
  exit 1
fi

echo "==> 3. Effective settings (AuthorizedKeysFile omitted when set to none)"
sshd -T | grep -iE '^(trustedusercakeys|authorizedprincipalsfile|authorizedkeysfile|passwordauthentication|allowusers|pubkeyauthentication|clientaliveinterval|clientalivecountmax) ' || true

echo "==> Done. macOS sshd is socket-activated, so new connections use the updated config without a reload."
`;
  writeIfChanged(caInstaller, caInstallerBody, 0o700);

  let agent = "skipped (LaunchDaemon managed)";
  if (!skipLaunchAgent) {
    const label = `com.${company}.${host}-ssh-tunnel`;
    const plistPath = join(homeDir, "Library", "LaunchAgents", `${label}.plist`);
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
    const plistChanged = writeIfChanged(plistPath, plist, 0o644);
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

  const logout = join(homeDir, ".local", "bin", `${host}-ssh-logout`);
  const logoutBody = `#!/bin/sh
set -e
rm -f \\
  "$HOME/.cloudflared/"${shQuote(hostname)}* \\
  "$HOME/.cloudflared/"${shQuote(`${team}.cloudflareaccess.com`)}*
echo "Logged out of Access for ${hostname}. Next ssh ${host} will open a browser."
`;
  writeIfChanged(logout, logoutBody, 0o755);

  return { agent, logout, caInstaller, tunnelChanged: changed };
}

export async function provisionCloudflareAccess({
  token,
  company,
  apex,
  account,
  host,
  team,
  emails,
  emailDomain = "",
  sshUser = userInfo().username,
  omlxHost = "",
  omlxPort = "8000",
  tunnelProtocol = DEFAULT_TUNNEL_PROTOCOL,
  clientAliveInterval = DEFAULT_CLIENT_ALIVE_INTERVAL,
  clientAliveCountMax = DEFAULT_CLIENT_ALIVE_COUNT_MAX,
  skipLaunchAgent = false,
  stageDir = "",
  onStep = () => {},
}) {
  const emailList = Array.isArray(emails)
    ? emails
    : String(emails || "").split(",").map((p) => p.trim()).filter(Boolean);
  if (emailList.length === 0) throw new Error("EMAILS is empty");

  const protocol = normalizeTunnelProtocol(tunnelProtocol);
  const aliveInterval = normalizeKeepaliveInt("ClientAliveInterval", clientAliveInterval, DEFAULT_CLIENT_ALIVE_INTERVAL);
  const aliveCountMax = normalizeKeepaliveInt("ClientAliveCountMax", clientAliveCountMax, DEFAULT_CLIENT_ALIVE_COUNT_MAX);

  const binary = findCloudflared();
  if (!binary) throw new Error("cloudflared not found (brew install cloudflared)");

  const sshHostname = `${host}.${apex}`;
  const omlxHostname = omlxHost ? `${omlxHost}.${apex}` : "";
  const portStr = String(omlxPort || "8000");

  onStep("find_zone", { apex });
  const [zStatus, zPayload] = await api(token, "GET", `/zones?name=${encodeURIComponent(apex)}`);
  const zones = requireOk(zStatus, zPayload, "find zone") || [];
  if (zones.length !== 1) throw new Error(`find zone: expected one zone named ${apex}, found ${zones.length}`);
  const zoneId = zones[0].id;

  const tunnelName = `${host}-ssh`;
  onStep("ensure_tunnel", { tunnelName });
  const [tunnelId, tunnelCreated] = await ensureTunnel(token, account, tunnelName);
  const runToken = await tunnelToken(token, account, tunnelId);

  onStep("ensure_ingress", { sshHostname, omlxHostname: omlxHostname || null });
  const ingressChanged = await ensureIngress(token, account, tunnelId, sshHostname, omlxHostname || null, portStr);

  onStep("ensure_dns_and_access", { sshHostname });
  const dnsState = await ensureDns(token, zoneId, sshHostname, tunnelId);
  // Intentionally omit emailDomain on the SSH Access app: Cloudflare Access SSH
  // certificates authorize by email local-part only against /etc/ssh/auth_principals,
  // so allowing an entire domain could let an unlisted domain user collide with an
  // external email's local part. Authorize only explicit emailList entries for SSH.
  const [accessState, appId] = await ensureAccess(token, account, sshHostname, `${host}-ssh`, emailList, {
    emailDomain: "",
  });
  const [caState, caPub] = await ensureSshCa(token, account, appId);
  const orgState = await ensureOrgSession(token, account);

  let omlxDnsState = null;
  let omlxAccessState = null;
  if (omlxHostname) {
    onStep("ensure_omlx_access", { omlxHostname });
    omlxDnsState = await ensureDns(token, zoneId, omlxHostname, tunnelId);
    [omlxAccessState] = await ensureAccess(token, account, omlxHostname, "oMLX", emailList, {
      emailDomain,
      appLauncherVisible: true,
      managedOauth: true,
    });
  }

  onStep("install_local", { sshUser, skipLaunchAgent, tunnelProtocol: protocol });
  const { agent, logout, caInstaller, tunnelChanged } = installLocal({
    company,
    host,
    team,
    apex,
    sshUser,
    emails: emailList,
    tunnelId,
    runToken,
    caPub,
    binary,
    tunnelProtocol: protocol,
    clientAliveInterval: aliveInterval,
    clientAliveCountMax: aliveCountMax,
    skipLaunchAgent,
    stageDir,
  });

  return {
    binary,
    sshHostname,
    omlxHostname,
    tunnelChanged,
    summary: {
      tunnel: { state: tunnelCreated ? "created" : "present", id: tunnelId, protocol },
      ingress: {
        state: ingressChanged ? "updated" : "present",
        ssh: `${sshHostname} -> ssh://localhost:22`,
        omlx: omlxHostname ? `${omlxHostname} -> http://127.0.0.1:${portStr}` : null,
      },
      dns: { ssh: dnsState, omlx: omlxDnsState },
      access: { ssh: accessState, omlx: omlxAccessState, session: SESSION, binding_cookie: false },
      org_session: orgState,
      ssh_ca: { state: caState, installer: caInstaller },
      launchagent: agent,
      logout_script: logout,
    },
  };
}

export async function verifyCloudflareAccess({
  token,
  account,
  apex,
  host,
  omlxHost = "",
  omlxPort = "8000",
  onCheck = () => {},
}) {
  let failures = 0;
  const qAcct = encodeURIComponent(account);
  const qApex = encodeURIComponent(apex);

  const ok = (msg) => onCheck("PASS", msg);
  const skip = (msg) => onCheck("SKIP", msg);
  const warn = (msg) => onCheck("WARN", msg);
  const fail = (msg) => { failures += 1; onCheck("FAIL", msg); };

  const sshHostname = `${host}.${apex}`;
  const omlxHostname = omlxHost ? `${omlxHost}.${apex}` : "";
  const tunnelName = `${host}-ssh`;

  const [zStatus, zPayload] = await api(token, "GET", `/zones?name=${qApex}`);
  const zones = zStatus > 0 && zStatus < 400 && zPayload?.success ? zPayload.result || [] : [];
  const zoneId = zones.length === 1 ? zones[0].id : null;
  if (zoneId) ok(`zone ${apex} (${zoneId})`);
  else fail(`zone ${apex} not found (${cfError(zPayload)})`);

  const [tunnel, tunnelErr] = await findTunnel(token, account, tunnelName, false);
  if (tunnelErr) { fail(`list tunnels: ${tunnelErr}`); return failures; }
  if (!tunnel) { fail(`tunnel ${tunnelName} missing`); return failures; }

  const tid = tunnel.id;
  const qTid = encodeURIComponent(tid);
  const tStatus = tunnel.status || "unknown";
  const conns = (tunnel.connections || []).length;
  if (tStatus === "healthy" && conns > 0) ok(`tunnel ${tunnelName} (${tid}) status=${tStatus} connections=${conns}`);
  else fail(`tunnel ${tunnelName} (${tid}) status=${tStatus} connections=${conns}`);

  const [iStatus, iPayload] = await api(token, "GET", `/accounts/${qAcct}/cfd_tunnel/${qTid}/configurations`);
  if (iStatus > 0 && iStatus < 400 && iPayload?.success) {
    const actual = Array.isArray(iPayload?.result?.config?.ingress) ? iPayload.result.config.ingress : [];
    const managed = managedIngressMap(sshHostname, omlxHostname || null, String(omlxPort || "8000"));
    const hasCatchAll = actual.length > 0 && !actual[actual.length - 1]?.hostname;
    const missing = managed
      .filter(([h, svc]) => !actual.slice(0, -1).some((r) => r?.hostname === h && r?.service === svc && !r?.path))
      .map(([h, svc]) => `${h}->${svc}`);
    if (hasCatchAll && missing.length === 0) ok(`tunnel ingress routes verified (${managed.map(([h]) => h).join(", ")})`);
    else fail(`tunnel ingress drift: missing=${missing.length ? missing.join(",") : "none"} catch_all=${hasCatchAll}`);
  } else {
    fail(`read tunnel ingress: ${cfError(iPayload)}`);
  }

  if (zoneId) {
    const qZone = encodeURIComponent(zoneId);
    const expectedTarget = `${tid}.cfargotunnel.com`;
    for (const name of [sshHostname, omlxHostname].filter(Boolean)) {
      const [dStatus, dPayload] = await api(token, "GET", `/zones/${qZone}/dns_records?name=${encodeURIComponent(name)}`);
      if (dStatus === 403) {
        skip(`DNS API record check for ${name} (token lacks Zone:DNS:Read; verified via dig+edge)`);
        continue;
      }
      const recs = dStatus > 0 && dStatus < 400 && dPayload?.success ? dPayload.result || [] : [];
      const match = recs.filter((r) => r?.type === "CNAME" && (r?.name || "").replace(/\.+$/, "") === name);
      if (match.length > 0 && (match[0]?.content || "").replace(/\.+$/, "") === expectedTarget && match[0]?.proxied === true) {
        ok(`DNS CNAME ${name} -> ${expectedTarget} (proxied)`);
      } else {
        fail(`DNS CNAME ${name} missing or not proxied to ${expectedTarget}`);
      }
    }
  }

  const [sshApp, sshAppErr] = await findApp(token, account, sshHostname, false);
  if (sshAppErr) {
    fail(`list Access apps: ${sshAppErr}`);
  } else if (sshApp) {
    if (sshApp.session_duration === SESSION && sshApp.enable_binding_cookie === false) {
      ok(`Access app ${sshHostname} session=${SESSION} binding_cookie=off`);
    } else {
      fail(`Access app ${sshHostname} drift: session=${sshApp.session_duration} binding_cookie=${sshApp.enable_binding_cookie}`);
    }
    const [caStatus, caPayload] = await api(token, "GET", `/accounts/${qAcct}/access/apps/${encodeURIComponent(sshApp.id)}/ca`);
    if (caStatus === 200 && caPayload?.success && caPayload?.result?.public_key) ok(`Access SSH CA active for ${sshHostname}`);
    else fail(`Access SSH CA missing for ${sshHostname}`);
  } else {
    fail(`Access app missing for ${sshHostname}`);
  }

  if (omlxHostname) {
    const [omlxApp, omlxAppErr] = await findApp(token, account, omlxHostname, false);
    if (omlxAppErr) fail(`list Access apps for ${omlxHostname}: ${omlxAppErr}`);
    else if (omlxApp) {
      if (omlxApp.session_duration === SESSION && omlxApp.enable_binding_cookie === false) {
        ok(`Access app ${omlxHostname} session=${SESSION} binding_cookie=off`);
      } else {
        fail(`Access app ${omlxHostname} drift: session=${omlxApp.session_duration} binding_cookie=${omlxApp.enable_binding_cookie}`);
      }
    } else fail(`Access app missing for ${omlxHostname}`);
  }

  const [oStatus, oPayload] = await api(token, "GET", `/accounts/${qAcct}/access/organizations`);
  if (oStatus === 403) skip("Zero Trust org session API check (token lacks Access:Organizations:Read)");
  else if (oStatus > 0 && oStatus < 400 && oPayload?.success) {
    const orgDur = oPayload?.result?.session_duration;
    if (orgDur === SESSION) ok(`Zero Trust org session_duration=${orgDur}`);
    else fail(`Zero Trust org session_duration=${orgDur} (expected ${SESSION})`);
  } else warn(`Zero Trust org session check error: ${cfError(oPayload)}`);

  return failures;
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
