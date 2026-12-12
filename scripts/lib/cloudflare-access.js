/**
 * Cloudflare Access SSH (+ optional oMLX) control-plane provisioning & verification library.
 *
 * Pure Bun + JS, zero npm dependencies. Used both in-process by `setup.js`
 * (`scripts/lib/host.js`, `scripts/lib/client.js`) and via the standalone CLI
 * `scripts/access-ssh-setup.js`.
 */

import { userInfo } from "node:os";
import { findCloudflared, sh } from "./common.js";
import {
  DEFAULT_CLIENT_ALIVE_COUNT_MAX,
  DEFAULT_CLIENT_ALIVE_INTERVAL,
  DEFAULT_SERVER_ALIVE_COUNT_MAX,
  DEFAULT_SERVER_ALIVE_INTERVAL,
  DEFAULT_TUNNEL_PROTOCOL,
  SESSION,
  TUNNEL_PROTOCOLS,
  checkEdgeAccess,
  formatProvisionSummaryText,
  installLocal,
  normalizeKeepaliveInt,
  normalizeTunnelProtocol,
} from "./cloudflare-local.js";

export {
  DEFAULT_CLIENT_ALIVE_COUNT_MAX,
  DEFAULT_CLIENT_ALIVE_INTERVAL,
  DEFAULT_SERVER_ALIVE_COUNT_MAX,
  DEFAULT_SERVER_ALIVE_INTERVAL,
  DEFAULT_TUNNEL_PROTOCOL,
  SESSION,
  TUNNEL_PROTOCOLS,
  checkEdgeAccess,
  formatProvisionSummaryText,
  normalizeKeepaliveInt,
  normalizeTunnelProtocol,
};

export const API_BASE = "https://api.cloudflare.com/client/v4";
export const CF_SLUG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
export const HEX_OR_ID_RE = /^[A-Za-z0-9_-]{8,128}$/;
export const PORT_RE = /^[0-9]{1,5}$/;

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
  const currentCfg = { ...current.config };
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

/**
 * True when every allow-policy include is an exact email from emailList
 * (no email_domain / everyone / other broad selectors; no extras).
 */
export function accessIncludesAllowed(policies, emailList) {
  const allowed = new Set(
    (emailList || []).map((e) => String(e || "").trim().toLowerCase()).filter(Boolean),
  );
  if (allowed.size === 0) return false;
  const list = Array.isArray(policies) ? policies : [];
  const allowPolicies = list.filter((p) => String(p?.decision || "").toLowerCase() === "allow");
  if (allowPolicies.length === 0) return false;
  for (const policy of allowPolicies) {
    const includes = Array.isArray(policy?.include) ? policy.include : [];
    if (includes.length === 0) return false;
    for (const rule of includes) {
      if (!rule || typeof rule !== "object") return false;
      const keys = Object.keys(rule);
      if (keys.length !== 1 || keys[0] !== "email") return false;
      const email = String(rule.email?.email || "").trim().toLowerCase();
      if (!email || !allowed.has(email)) return false;
    }
  }
  return true;
}

async function fetchAccessPolicies(token, account, appId, { fatal = false } = {}) {
  const qAcct = encodeURIComponent(account);
  const qApp = encodeURIComponent(appId);
  const [status, payload] = await api(token, "GET", `/accounts/${qAcct}/access/apps/${qApp}/policies`);
  if (status === 0 || status >= 400 || !payload?.success) {
    if (fatal) requireOk(status, payload, "list Access policies");
    return [];
  }
  return Array.isArray(payload.result) ? payload.result : [];
}

/** Plan: keep/create one allow policy with desired includes; delete every other allow policy. */
export function planAccessPolicyReconcile(existingPolicies, emails, emailDomain = "") {
  const allows = (Array.isArray(existingPolicies) ? existingPolicies : []).filter(
    (p) => String(p?.decision || "").toLowerCase() === "allow",
  );
  const primary = allows[0] || null;
  return {
    primaryId: primary?.id || null,
    deleteIds: allows.slice(1).map((p) => p?.id).filter(Boolean),
    body: {
      name: primary?.name || "allow-company",
      decision: "allow",
      precedence: primary?.precedence || 1,
      include: accessIncludes(emails, emailDomain),
    },
  };
}

async function reconcileAccessAllowPolicies(token, account, appId, emails, emailDomain = "", { fatalFetch = true } = {}) {
  const qAcct = encodeURIComponent(account);
  const qApp = encodeURIComponent(appId);
  const existing = await fetchAccessPolicies(token, account, appId, { fatal: fatalFetch });
  const plan = planAccessPolicyReconcile(existing, emails, emailDomain);

  if (plan.primaryId) {
    const [status, payload] = await api(
      token,
      "PUT",
      `/accounts/${qAcct}/access/apps/${qApp}/policies/${encodeURIComponent(plan.primaryId)}`,
      plan.body,
    );
    requireOk(status, payload, "update Access allow policy");
  } else {
    const [status, payload] = await api(token, "POST", `/accounts/${qAcct}/access/apps/${qApp}/policies`, plan.body);
    requireOk(status, payload, "create Access allow policy");
  }

  for (const id of plan.deleteIds) {
    const [status, payload] = await api(
      token,
      "DELETE",
      `/accounts/${qAcct}/access/apps/${qApp}/policies/${encodeURIComponent(id)}`,
    );
    requireOk(status, payload, `delete surplus Access allow policy ${id}`);
  }

  const after = await fetchAccessPolicies(token, account, appId, { fatal: fatalFetch });
  if (!emailDomain && !accessIncludesAllowed(after, emails)) {
    throw new Error("Access policy reconcile failed: email_domain/everyone or non-allowlisted emails remain");
  }
  return "updated";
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

  const policies =
    Array.isArray(full.policies) && full.policies.length > 0
      ? full.policies
      : await fetchAccessPolicies(token, account, full.id, { fatal: !emailDomain });
  const policyOk = accessIncludesAllowed(policies, emails);
  // SSH apps (no emailDomain): repair every allow policy or fail closed after re-validate.
  let policiesRepaired = false;
  const requireStrictEmailIncludes = !emailDomain;
  if (requireStrictEmailIncludes && !policyOk) {
    await reconcileAccessAllowPolicies(token, account, full.id, emails, "", { fatalFetch: true });
    policiesRepaired = true;
  } else if (!requireStrictEmailIncludes && !policyOk) {
    await reconcileAccessAllowPolicies(token, account, full.id, emails, emailDomain, { fatalFetch: false });
    policiesRepaired = true;
  }

  const oauthCfg = { ...full.oauth_configuration };
  const oauthDrift = managedOauth && oauthCfg.enabled !== true;
  const sessionOk = full.session_duration === SESSION && full.enable_binding_cookie === false;
  if (sessionOk && !oauthDrift) {
    return [policiesRepaired ? "updated" : "present", full.id];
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
  // Intentionally omit emailDomain on the SSH Access app: auth_principals use
  // `${company}:${local}` plus full email, and Access allow policies must be an
  // exact email allowlist (no email_domain/everyone) so unlisted domain users cannot
  // mint colliding certs. ensureAccess repairs or fail-closes on present/update.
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
  emails = [],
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
    const policies =
      Array.isArray(sshApp.policies) && sshApp.policies.length > 0
        ? sshApp.policies
        : await fetchAccessPolicies(token, account, sshApp.id, { fatal: false });
    const emailList = (emails || []).map((e) => String(e || "").trim()).filter(Boolean);
    if (emailList.length > 0) {
      if (!accessIncludesAllowed(policies, emailList)) {
        fail(`Access app ${sshHostname} policies not ⊆ configured EMAILS (or include email_domain/everyone)`);
      } else {
        ok(`Access app ${sshHostname} policies ⊆ configured EMAILS`);
      }
    } else {
      const hasBroad = (policies || []).some((p) =>
        (Array.isArray(p?.include) ? p.include : []).some(
          (r) => r && typeof r === "object" && ("email_domain" in r || "everyone" in r),
        ),
      );
      if (hasBroad) fail(`Access app ${sshHostname} policies allow email_domain/everyone`);
      else ok(`Access app ${sshHostname} policies have no email_domain/everyone (EMAILS not provided to verify)`);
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
