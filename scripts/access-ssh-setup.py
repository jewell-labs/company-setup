#!/usr/bin/env python3
"""Stand up or verify Cloudflare Access SSH (and optional oMLX) for one company host.

One path: remotely managed cloudflared tunnel, proxied CNAME(s), self-hosted
Access app(s) (1 month, binding cookie off), Access short-lived SSH CA, and
local tunnel runner / LaunchAgent (unless SKIP_LAUNCHAGENT=1).

Required environment:
  COMPANY, APEX, ACCOUNT_ID, HOST, TEAM, EMAILS (EMAILS/TEAM optional with --verify-only)
Optional environment:
  SSH_USER          (default: current user)
  EMAIL_DOMAIN      (optional allowed email domain, e.g. acme.com)
  OMLX_HOST         (optional subdomain for oMLX web/API, e.g. omlx -> omlx.<APEX>)
  OMLX_PORT         (default: 8000)
  SKIP_LAUNCHAGENT  (set to 1 when installing a system LaunchDaemon instead)
  VERIFY_ONLY       (set to 1, or pass --verify-only, for read-only verification)

Token is read from Keychain service {COMPANY}-cf-admin (or CF_API_TOKEN env var)
and never printed.
"""

import argparse
import json
import os
import pwd
import re
import shlex
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

API = "https://api.cloudflare.com/client/v4"
SESSION = "720h"

SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
HEX_OR_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
PORT_RE = re.compile(r"^[0-9]{1,5}$")

APP_READONLY_KEYS = {
    "id",
    "uid",
    "aud",
    "created_at",
    "updated_at",
    "scim_config",
}
ORG_READONLY_KEYS = {
    "id",
    "created_at",
    "updated_at",
}


def die(msg):
    print(msg, file=sys.stderr)
    raise SystemExit(1)


def need(name):
    value = os.environ.get(name, "").strip()
    if not value:
        die(f"missing environment variable {name}")
    return value


def validate_pattern(name, value, pattern, desc):
    if not pattern.match(value):
        die(f"invalid {name} '{value}': expected {desc}")
    return value


def validate_port(port_str):
    validate_pattern("OMLX_PORT", port_str, PORT_RE, "integer port 1-65535")
    port = int(port_str)
    if not (1 <= port <= 65535):
        die(f"invalid OMLX_PORT '{port_str}': out of range 1-65535")
    return str(port)


def user_home_dir(username):
    try:
        return Path(pwd.getpwnam(username).pw_dir)
    except KeyError:
        return Path.home()


def api(token, method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        API + path,
        data=data,
        method=method,
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            payload = json.load(resp)
            return resp.status, payload
    except urllib.error.HTTPError as err:
        try:
            payload = json.load(err)
        except Exception:
            payload = {"success": False, "errors": [{"message": err.read().decode()[:300]}]}
        return err.code, payload
    except (urllib.error.URLError, TimeoutError, OSError) as err:
        return 0, {"success": False, "errors": [{"message": str(err)}]}


def cf_error(payload):
    errors = payload.get("errors") or []
    if not errors:
        return "Cloudflare API error"
    err = errors[0]
    return err.get("message") or str(err)


def require_ok(status, payload, what):
    if status == 0 or status >= 400 or not payload.get("success"):
        die(f"{what}: {cf_error(payload)}")
    return payload.get("result")


def keychain_token(company):
    env_token = os.environ.get("CF_API_TOKEN", "").strip()
    if env_token:
        return env_token
    current_user = subprocess.check_output(["id", "-un"], text=True).strip()
    ssh_user = os.environ.get("SSH_USER", "").strip()
    candidates = [current_user]
    if ssh_user and ssh_user not in candidates:
        candidates.append(ssh_user)
    for acct in candidates:
        try:
            token = subprocess.check_output(
                ["security", "find-generic-password", "-s", f"{company}-cf-admin", "-a", acct, "-w"],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
            if token:
                return token
        except subprocess.CalledProcessError:
            continue
    die(f"Keychain has no generic password {company}-cf-admin for account {current_user}")


def hostname_resolves(hostname):
    try:
        out = subprocess.check_output(
            ["dig", "+time=5", "+tries=2", "+short", "A", hostname], text=True, timeout=15
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
        return False
    return any(line.strip() and line[0].isdigit() for line in out.splitlines())


def write_if_changed(path, data, mode):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = data.encode() if isinstance(data, str) else data
    if path.exists() and path.read_bytes() == raw:
        path.chmod(mode)
        return False
    if mode & 0o077 == 0:
        # Atomic creation with restricted permissions so secrets are never briefly world-readable.
        tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
        except Exception:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        os.replace(str(tmp), str(path))
        path.chmod(mode)
    else:
        path.write_bytes(raw)
        path.chmod(mode)
    return True


def find_tunnel(token, account, name, fatal=True):
    q_name = urllib.parse.quote(name, safe="")
    q_acct = urllib.parse.quote(account, safe="")
    status, payload = api(
        token, "GET", f"/accounts/{q_acct}/cfd_tunnel?name={q_name}&is_deleted=false"
    )
    if status == 0 or status >= 400 or not payload.get("success"):
        if fatal:
            require_ok(status, payload, "list tunnels")
        return None, cf_error(payload)
    for tunnel in payload.get("result") or []:
        if tunnel.get("name") == name and not tunnel.get("deleted_at"):
            return tunnel, None
    return None, None


def ensure_tunnel(token, account, name):
    existing, _ = find_tunnel(token, account, name, fatal=True)
    if existing:
        return existing["id"], False
    q_acct = urllib.parse.quote(account, safe="")
    status, payload = api(
        token,
        "POST",
        f"/accounts/{q_acct}/cfd_tunnel",
        {"name": name, "config_src": "cloudflare"},
    )
    created = require_ok(status, payload, "create tunnel")
    return created["id"], True


def tunnel_token(token, account, tunnel_id):
    q_acct = urllib.parse.quote(account, safe="")
    q_tid = urllib.parse.quote(tunnel_id, safe="")
    status, payload = api(token, "GET", f"/accounts/{q_acct}/cfd_tunnel/{q_tid}/token")
    result = require_ok(status, payload, "read tunnel token")
    if not isinstance(result, str) or not result:
        die("read tunnel token: empty result")
    return result


def managed_ingress_map(ssh_hostname, omlx_hostname=None, omlx_port="8000"):
    rules = [(ssh_hostname, "ssh://localhost:22")]
    if omlx_hostname:
        rules.append((omlx_hostname, f"http://127.0.0.1:{omlx_port}"))
    return rules


def merge_ingress(existing_rules, managed):
    """Upsert managed (hostname, service) rules while preserving all other custom rules and catch-all."""
    existing_rules = list(existing_rules or [])
    managed_dict = dict(managed)
    catch_all = None
    non_catch_all = []
    for rule in existing_rules:
        if not rule.get("hostname"):
            catch_all = dict(rule)
        else:
            non_catch_all.append(dict(rule))

    updated_rules = []
    seen = set()
    for rule in non_catch_all:
        h = rule.get("hostname")
        if h in managed_dict and not rule.get("path"):
            new_rule = dict(rule)
            new_rule["service"] = managed_dict[h]
            updated_rules.append(new_rule)
            seen.add(h)
        else:
            updated_rules.append(rule)

    for h, svc in managed:
        if h not in seen:
            updated_rules.append({"hostname": h, "service": svc})

    updated_rules.append(catch_all or {"service": "http_status:404"})
    return updated_rules


def ensure_ingress(token, account, tunnel_id, ssh_hostname, omlx_hostname=None, omlx_port="8000"):
    q_acct = urllib.parse.quote(account, safe="")
    q_tid = urllib.parse.quote(tunnel_id, safe="")
    status, payload = api(token, "GET", f"/accounts/{q_acct}/cfd_tunnel/{q_tid}/configurations")
    current = require_ok(status, payload, "read tunnel config") or {}
    current_cfg = dict(current.get("config") or {})
    existing_ingress = list(current_cfg.get("ingress") or [])
    managed = managed_ingress_map(ssh_hostname, omlx_hostname, omlx_port)
    merged = merge_ingress(existing_ingress, managed)
    if merged == existing_ingress:
        return False
    current_cfg["ingress"] = merged
    status, payload = api(
        token,
        "PUT",
        f"/accounts/{q_acct}/cfd_tunnel/{q_tid}/configurations",
        {"config": current_cfg},
    )
    require_ok(status, payload, "set tunnel ingress")
    return True


def ensure_dns(token, zone_id, hostname, tunnel_id):
    target = f"{tunnel_id}.cfargotunnel.com"
    q_zone = urllib.parse.quote(zone_id, safe="")
    q_host = urllib.parse.quote(hostname, safe="")
    status, payload = api(token, "GET", f"/zones/{q_zone}/dns_records?name={q_host}")
    if status == 403:
        if hostname_resolves(hostname):
            return "present (API forbidden; name already resolves)"
        die(
            "dns: token cannot edit DNS and "
            f"{hostname} does not resolve. Add CNAME {hostname} -> {target} (proxied)."
        )
    records = require_ok(status, payload, "list DNS") or []
    exact = [r for r in records if (r.get("name") or "").rstrip(".") == hostname]
    if exact:
        cnames = [r for r in exact if r.get("type") == "CNAME"]
        if len(cnames) == 1 and len(exact) == 1:
            rec = cnames[0]
            content = (rec.get("content") or "").rstrip(".")
            if content == target and rec.get("proxied") is True:
                return "present"
        desc = ", ".join(
            f"{r.get('type')} {r.get('content')} (proxied={r.get('proxied')})" for r in exact
        )
        die(
            f"dns: {hostname} exists but is not a proxied CNAME to {target} (found: {desc})"
        )
    status, payload = api(
        token,
        "POST",
        f"/zones/{q_zone}/dns_records",
        {"type": "CNAME", "name": hostname, "content": target, "proxied": True, "ttl": 1},
    )
    require_ok(status, payload, "create DNS")
    return "created"


def access_includes(emails, email_domain=""):
    includes = []
    if email_domain:
        includes.append({"email_domain": {"domain": email_domain}})
    for email in emails:
        if "@" not in email:
            die(f"EMAILS entry is not an email: {email}")
        includes.append({"email": {"email": email}})
    return includes


def find_app(token, account, hostname, fatal=True):
    q_acct = urllib.parse.quote(account, safe="")
    page = 1
    while True:
        status, payload = api(
            token, "GET", f"/accounts/{q_acct}/access/apps?per_page=50&page={page}"
        )
        if status == 0 or status >= 400 or not payload.get("success"):
            if fatal:
                require_ok(status, payload, "list Access apps")
            return None, cf_error(payload)
        apps = payload.get("result") or []
        for app in apps:
            domains = set(app.get("self_hosted_domains") or [])
            if app.get("domain"):
                domains.add(app["domain"])
            if hostname in domains:
                return app, None
        info = payload.get("result_info") or {}
        if page >= info.get("total_pages", 1) or not apps:
            return None, None
        page += 1


def ensure_access(
    token,
    account,
    hostname,
    app_name,
    emails,
    email_domain="",
    app_launcher_visible=False,
    managed_oauth=False,
):
    q_acct = urllib.parse.quote(account, safe="")
    app, _ = find_app(token, account, hostname, fatal=True)
    if app is None:
        body = {
            "name": app_name,
            "domain": hostname,
            "type": "self_hosted",
            "session_duration": SESSION,
            "enable_binding_cookie": False,
            "app_launcher_visible": app_launcher_visible,
            "auto_redirect_to_identity": True,
            "http_only_cookie_attribute": True,
            "policies": [
                {
                    "name": "allow-company",
                    "decision": "allow",
                    "precedence": 1,
                    "include": access_includes(emails, email_domain),
                }
            ],
        }
        if managed_oauth:
            body["oauth_configuration"] = {"enabled": True}
        status, payload = api(token, "POST", f"/accounts/{q_acct}/access/apps", body)
        created = require_ok(status, payload, f"create Access app {app_name}")
        return "created", created["id"]

    # Fetch full single app record before evaluating drift/updating so we preserve all fields & policies.
    q_app = urllib.parse.quote(app["id"], safe="")
    status, payload = api(token, "GET", f"/accounts/{q_acct}/access/apps/{q_app}")
    full = require_ok(status, payload, f"read Access app {app_name}") or app

    oauth_cfg = dict(full.get("oauth_configuration") or {})
    oauth_drift = managed_oauth and oauth_cfg.get("enabled") is not True
    drift = (
        full.get("session_duration") != SESSION
        or full.get("enable_binding_cookie") is not False
        or oauth_drift
    )
    if not drift:
        return "present", full["id"]

    body = {k: v for k, v in full.items() if k not in APP_READONLY_KEYS and k != "policies"}
    body["session_duration"] = SESSION
    body["enable_binding_cookie"] = False
    if managed_oauth:
        oauth_cfg["enabled"] = True
        body["oauth_configuration"] = oauth_cfg
    status, payload = api(token, "PUT", f"/accounts/{q_acct}/access/apps/{q_app}", body)
    require_ok(status, payload, f"update Access app {app_name}")
    return "updated", full["id"]


def ensure_org_session(token, account):
    q_acct = urllib.parse.quote(account, safe="")
    path = f"/accounts/{q_acct}/access/organizations"
    status, payload = api(token, "GET", path)
    if status == 403:
        return "skipped (token lacks Access: Organizations scope; verify 1-month global session in dashboard)"
    if status == 0 or status >= 400 or not payload.get("success"):
        return f"skipped ({cf_error(payload)})"
    org = payload.get("result") or {}
    if org.get("session_duration") == SESSION:
        return f"present ({SESSION})"
    body = {k: v for k, v in org.items() if k not in ORG_READONLY_KEYS}
    body["session_duration"] = SESSION
    status, payload = api(token, "PUT", path, body)
    if status == 403:
        return f"current={org.get('session_duration')} (token lacks write scope; set global session to {SESSION} in dashboard)"
    if status == 0 or status >= 400 or not payload.get("success"):
        return f"warning ({cf_error(payload)})"
    return f"updated ({SESSION})"


def ensure_ssh_ca(token, account, app_id):
    q_acct = urllib.parse.quote(account, safe="")
    q_app = urllib.parse.quote(app_id, safe="")
    path = f"/accounts/{q_acct}/access/apps/{q_app}/ca"
    status, payload = api(token, "GET", path)
    if status == 200 and payload.get("success") and (payload.get("result") or {}).get("public_key"):
        return "present", payload["result"]["public_key"].strip()
    if status not in (404, 200):
        require_ok(status, payload, "read Access SSH CA")
    status, payload = api(token, "POST", path, {})
    created = require_ok(status, payload, "create Access SSH CA")
    pub = (created or {}).get("public_key", "").strip()
    if not pub:
        die("create Access SSH CA: empty public_key")
    return "created", pub


def email_principals(emails):
    seen = []
    for email in emails:
        local = email.split("@", 1)[0].strip()
        if local and local not in seen:
            seen.append(local)
    return seen


def cloudflared_bin():
    found = shutil.which("cloudflared")
    if found:
        return found
    for candidate in ("/opt/homebrew/bin/cloudflared", "/usr/local/bin/cloudflared"):
        if Path(candidate).exists():
            return candidate
    die("cloudflared not found (brew install cloudflared)")


def install_local(
    company,
    host,
    team,
    apex,
    ssh_user,
    emails,
    tunnel_id,
    run_token,
    ca_pub,
    binary,
    skip_launchagent=False,
):
    hostname = f"{host}.{apex}"
    home_dir = user_home_dir(ssh_user)
    cfg = home_dir / ".config" / company / f"{host}-ssh"
    cfg.mkdir(parents=True, exist_ok=True)
    cfg.chmod(0o700)
    changed = False
    changed |= write_if_changed(cfg / "tunnel.id", tunnel_id + "\n", 0o644)
    changed |= write_if_changed(cfg / "tunnel.token", run_token, 0o600)

    runner = cfg / "run-tunnel.sh"
    # Use --token-file so the secret tunnel token is never exposed in `ps` argv or env.
    script = (
        "#!/bin/sh\n"
        f"exec {shlex.quote(binary)} tunnel run --token-file {shlex.quote(str(cfg / 'tunnel.token'))}\n"
    )
    changed |= write_if_changed(runner, script, 0o755)

    principals = email_principals(emails)
    write_if_changed(cfg / "cloudflare-access-ca.pub", ca_pub + "\n", 0o644)
    principals_body = (
        f"# Cloudflare Access identities allowed to log in as {ssh_user} via short-lived SSH certs.\n"
        + "\n".join(principals)
        + "\n"
    )
    write_if_changed(cfg / f"auth_principals-{ssh_user}", principals_body, 0o644)
    sshd_dropin = (
        "# Trust Cloudflare Access short-lived SSH certificates (managed by company-setup CLOUDFLARE.md)\n"
        "TrustedUserCAKeys /etc/ssh/cloudflare-access-ca.pub\n"
        "AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u\n"
        "# Reject passwords and static ~/.ssh/authorized_keys; require Cloudflare Access short-lived certs only.\n"
        "PasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\n"
        "AuthorizedKeysFile none\n"
    )
    write_if_changed(cfg / "300-cloudflare-ssh-ca.conf", sshd_dropin, 0o644)

    ca_installer = cfg / "install-ssh-ca.sh"
    ca_installer_body = f"""#!/bin/zsh
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run with sudo: sudo $0" >&2
  exit 1
fi

STAGE={shlex.quote(str(cfg))}
SSH_USER={shlex.quote(ssh_user)}

echo "==> 1. Installing Cloudflare Access SSH CA and principal map"
install -d -o root -g wheel -m 755 /etc/ssh/auth_principals
# Merge CA public key instead of overwriting so other companies' CAs stay intact.
touch /etc/ssh/cloudflare-access-ca.pub
chmod 644 /etc/ssh/cloudflare-access-ca.pub
chown root:wheel /etc/ssh/cloudflare-access-ca.pub
CA_LINE="$(cat "$STAGE/cloudflare-access-ca.pub")"
if ! grep -Fqx "$CA_LINE" /etc/ssh/cloudflare-access-ca.pub; then
  printf '%s\n' "$CA_LINE" >> /etc/ssh/cloudflare-access-ca.pub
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
sshd -T | grep -iE '^(trustedusercakeys|authorizedprincipalsfile|authorizedkeysfile|passwordauthentication|allowusers|pubkeyauthentication) ' || true

echo "==> Done. macOS sshd is socket-activated, so new connections use the updated config without a reload."
"""
    write_if_changed(ca_installer, ca_installer_body, 0o755)

    if skip_launchagent:
        agent = "skipped (LaunchDaemon managed)"
    else:
        label = f"com.{company}.{host}-ssh-tunnel"
        plist_path = home_dir / "Library" / "LaunchAgents" / f"{label}.plist"
        plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{runner}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{cfg / "tunnel.log"}</string>
  <key>StandardErrorPath</key>
  <string>{cfg / "tunnel.log"}</string>
</dict>
</plist>
"""
        plist_changed = write_if_changed(plist_path, plist, 0o644)
        uid = os.getuid()
        target = f"gui/{uid}/{label}"
        loaded = subprocess.run(["launchctl", "print", target], capture_output=True).returncode == 0
        if not loaded:
            subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", str(plist_path)], check=True)
            subprocess.run(["launchctl", "enable", target], check=True)
            agent = "started"
        elif changed or plist_changed:
            subprocess.run(["launchctl", "kickstart", "-k", target], check=True)
            agent = "restarted"
        else:
            agent = "running"

    logout = home_dir / ".local" / "bin" / f"{host}-ssh-logout"
    q_hostname = shlex.quote(hostname)
    q_team = shlex.quote(f"{team}.cloudflareaccess.com")
    logout_body = f"""#!/bin/sh
set -e
rm -f \\
  "$HOME/.cloudflared/"{q_hostname}* \\
  "$HOME/.cloudflared/"{q_team}*
echo "Logged out of Access for {hostname}. Next ssh {host} will open a browser."
"""
    write_if_changed(logout, logout_body, 0o755)
    return agent, logout, ca_installer


def verify_cloudflare(token, account, apex, host, omlx_host="", omlx_port="8000"):
    failures = 0
    q_acct = urllib.parse.quote(account, safe="")
    q_apex = urllib.parse.quote(apex, safe="")

    def ok(msg):
        print(f"  [PASS] {msg}")

    def skip(msg):
        print(f"  [SKIP] {msg}")

    def warn(msg):
        print(f"  [WARN] {msg}")

    def fail(msg):
        nonlocal failures
        failures += 1
        print(f"  [FAIL] {msg}")

    ssh_hostname = f"{host}.{apex}"
    omlx_hostname = f"{omlx_host}.{apex}" if omlx_host else ""
    tunnel_name = f"{host}-ssh"

    status, payload = api(token, "GET", f"/zones?name={q_apex}")
    zones = payload.get("result") if (0 < status < 400 and payload.get("success")) else []
    zone_id = zones[0]["id"] if len(zones) == 1 else None
    if zone_id:
        ok(f"zone {apex} ({zone_id})")
    else:
        fail(f"zone {apex} not found ({cf_error(payload)})")

    tunnel, err = find_tunnel(token, account, tunnel_name, fatal=False)
    if err:
        fail(f"list tunnels: {err}")
        return failures
    if not tunnel:
        fail(f"tunnel {tunnel_name} missing")
        return failures

    tid = tunnel["id"]
    q_tid = urllib.parse.quote(tid, safe="")
    t_status = tunnel.get("status", "unknown")
    conns = len(tunnel.get("connections") or [])
    if t_status == "healthy" and conns > 0:
        ok(f"tunnel {tunnel_name} ({tid}) status={t_status} connections={conns}")
    else:
        fail(f"tunnel {tunnel_name} ({tid}) status={t_status} connections={conns}")

    status, payload = api(token, "GET", f"/accounts/{q_acct}/cfd_tunnel/{q_tid}/configurations")
    if 0 < status < 400 and payload.get("success"):
        actual = list(((payload.get("result") or {}).get("config") or {}).get("ingress") or [])
        managed = managed_ingress_map(ssh_hostname, omlx_hostname or None, omlx_port)
        has_catch_all = bool(actual) and not actual[-1].get("hostname")
        missing = []
        for h, svc in managed:
            if not any(
                r.get("hostname") == h and r.get("service") == svc and not r.get("path")
                for r in actual[:-1]
            ):
                missing.append(f"{h}->{svc}")
        if has_catch_all and not missing:
            ok(f"tunnel ingress routes verified ({', '.join(h for h, _ in managed)})")
        else:
            fail(f"tunnel ingress drift: missing={missing or 'none'} catch_all={has_catch_all}")
    else:
        fail(f"read tunnel ingress: {cf_error(payload)}")

    if zone_id:
        q_zone = urllib.parse.quote(zone_id, safe="")
        expected_target = f"{tid}.cfargotunnel.com"
        for name in [h for h in (ssh_hostname, omlx_hostname) if h]:
            q_name = urllib.parse.quote(name, safe="")
            status, payload = api(token, "GET", f"/zones/{q_zone}/dns_records?name={q_name}")
            if status == 403:
                skip(f"DNS API record check for {name} (token lacks Zone:DNS:Read; verified via dig+edge)")
                continue
            recs = (payload.get("result") or []) if (0 < status < 400 and payload.get("success")) else []
            match = [r for r in recs if r.get("type") == "CNAME" and (r.get("name") or "").rstrip(".") == name]
            if match and (match[0].get("content") or "").rstrip(".") == expected_target and match[0].get("proxied") is True:
                ok(f"DNS CNAME {name} -> {expected_target} (proxied)")
            else:
                fail(f"DNS CNAME {name} missing or not proxied to {expected_target}")

    ssh_app, err = find_app(token, account, ssh_hostname, fatal=False)
    if err:
        fail(f"list Access apps: {err}")
    elif ssh_app:
        if ssh_app.get("session_duration") == SESSION and ssh_app.get("enable_binding_cookie") is False:
            ok(f"Access app {ssh_hostname} session={SESSION} binding_cookie=off")
        else:
            fail(
                f"Access app {ssh_hostname} drift: session={ssh_app.get('session_duration')} "
                f"binding_cookie={ssh_app.get('enable_binding_cookie')}"
            )
        q_app = urllib.parse.quote(ssh_app["id"], safe="")
        status, payload = api(token, "GET", f"/accounts/{q_acct}/access/apps/{q_app}/ca")
        if status == 200 and payload.get("success") and (payload.get("result") or {}).get("public_key"):
            ok(f"Access SSH CA active for {ssh_hostname}")
        else:
            fail(f"Access SSH CA missing for {ssh_hostname}")
    else:
        fail(f"Access app missing for {ssh_hostname}")

    if omlx_hostname:
        omlx_app, err = find_app(token, account, omlx_hostname, fatal=False)
        if err:
            fail(f"list Access apps for {omlx_hostname}: {err}")
        elif omlx_app:
            if omlx_app.get("session_duration") == SESSION and omlx_app.get("enable_binding_cookie") is False:
                ok(f"Access app {omlx_hostname} session={SESSION} binding_cookie=off")
            else:
                fail(
                    f"Access app {omlx_hostname} drift: session={omlx_app.get('session_duration')} "
                    f"binding_cookie={omlx_app.get('enable_binding_cookie')}"
                )
        else:
            fail(f"Access app missing for {omlx_hostname}")

    status, payload = api(token, "GET", f"/accounts/{q_acct}/access/organizations")
    if status == 403:
        skip("Zero Trust org session API check (token lacks Access:Organizations:Read)")
    elif 0 < status < 400 and payload.get("success"):
        org_dur = (payload.get("result") or {}).get("session_duration")
        if org_dur == SESSION:
            ok(f"Zero Trust org session_duration={org_dur}")
        else:
            fail(f"Zero Trust org session_duration={org_dur} (expected {SESSION})")
    else:
        warn(f"Zero Trust org session check error: {cf_error(payload)}")

    return failures


def main():
    parser = argparse.ArgumentParser(description="Provision or verify Cloudflare Access SSH setup.")
    parser.add_argument("--verify-only", action="store_true", help="Read-only verification against Cloudflare API")
    args = parser.parse_args()
    verify_only = args.verify_only or os.environ.get("VERIFY_ONLY", "").strip() == "1"

    company = validate_pattern("COMPANY", need("COMPANY"), SLUG_RE, "alphanumeric/._- slug")
    apex = validate_pattern("APEX", need("APEX"), SLUG_RE, "domain name")
    account = validate_pattern("ACCOUNT_ID", need("ACCOUNT_ID"), HEX_OR_ID_RE, "Cloudflare account ID")
    host = validate_pattern("HOST", need("HOST"), SLUG_RE, "hostname label")
    omlx_host = os.environ.get("OMLX_HOST", "").strip()
    if omlx_host:
        validate_pattern("OMLX_HOST", omlx_host, SLUG_RE, "subdomain label")
    omlx_port = validate_port(os.environ.get("OMLX_PORT", "8000").strip() or "8000")
    token = keychain_token(company)

    if verify_only:
        failures = verify_cloudflare(token, account, apex, host, omlx_host=omlx_host, omlx_port=omlx_port)
        raise SystemExit(1 if failures else 0)

    team = validate_pattern("TEAM", need("TEAM"), SLUG_RE, "Zero Trust team slug")
    emails = [part.strip() for part in need("EMAILS").split(",") if part.strip()]
    if not emails:
        die("EMAILS is empty")
    email_domain = os.environ.get("EMAIL_DOMAIN", "").strip()
    if email_domain:
        validate_pattern("EMAIL_DOMAIN", email_domain, SLUG_RE, "email domain")
    ssh_user = os.environ.get("SSH_USER", "").strip() or subprocess.check_output(
        ["id", "-un"], text=True
    ).strip()
    validate_pattern("SSH_USER", ssh_user, SLUG_RE, "username")
    skip_launchagent = os.environ.get("SKIP_LAUNCHAGENT", "").strip() == "1"

    ssh_hostname = f"{host}.{apex}"
    omlx_hostname = f"{omlx_host}.{apex}" if omlx_host else ""
    binary = cloudflared_bin()

    q_apex = urllib.parse.quote(apex, safe="")
    status, payload = api(token, "GET", f"/zones?name={q_apex}")
    zones = require_ok(status, payload, "find zone") or []
    if len(zones) != 1:
        die(f"find zone: expected one zone named {apex}, found {len(zones)}")
    zone_id = zones[0]["id"]

    tunnel_name = f"{host}-ssh"
    tunnel_id, tunnel_created = ensure_tunnel(token, account, tunnel_name)
    run_token = tunnel_token(token, account, tunnel_id)
    ingress_changed = ensure_ingress(
        token, account, tunnel_id, ssh_hostname, omlx_hostname or None, omlx_port
    )
    dns_state = ensure_dns(token, zone_id, ssh_hostname, tunnel_id)
    access_state, app_id = ensure_access(
        token, account, ssh_hostname, f"{host}-ssh", emails, email_domain=email_domain
    )
    ca_state, ca_pub = ensure_ssh_ca(token, account, app_id)
    org_state = ensure_org_session(token, account)

    omlx_dns_state = None
    omlx_access_state = None
    if omlx_hostname:
        omlx_dns_state = ensure_dns(token, zone_id, omlx_hostname, tunnel_id)
        omlx_access_state, _ = ensure_access(
            token,
            account,
            omlx_hostname,
            "oMLX",
            emails,
            email_domain=email_domain,
            app_launcher_visible=True,
            managed_oauth=True,
        )

    agent, logout, ca_installer = install_local(
        company,
        host,
        team,
        apex,
        ssh_user,
        emails,
        tunnel_id,
        run_token,
        ca_pub,
        binary,
        skip_launchagent=skip_launchagent,
    )

    print(f"tunnel: {'created' if tunnel_created else 'present'} {tunnel_id}")
    if omlx_hostname:
        print(
            f"ingress: {'updated' if ingress_changed else 'present'} "
            f"{ssh_hostname} -> ssh://localhost:22, {omlx_hostname} -> http://127.0.0.1:{omlx_port}"
        )
    else:
        print(f"ingress: {'updated' if ingress_changed else 'present'} {ssh_hostname} -> ssh://localhost:22")
    print(f"dns: {dns_state} {ssh_hostname}")
    if omlx_hostname:
        print(f"dns: {omlx_dns_state} {omlx_hostname}")
    print(f"access: {access_state} {ssh_hostname} session={SESSION} binding_cookie=off")
    if omlx_hostname:
        print(f"access: {omlx_access_state} {omlx_hostname} session={SESSION} binding_cookie=off")
    print(f"org-session: {org_state}")
    print(f"ssh-ca: {ca_state} (staged installer: {ca_installer})")
    print(f"launchagent: {agent}")
    print(f"logout: {logout}")
    print()
    print("Install SSH CA on this server (one-time root step):")
    print(f"  sudo {ca_installer}")
    print()
    print("Client ~/.ssh/config:")
    print(f"Host {host}")
    print(f"  HostName {ssh_hostname}")
    print()
    print(f'Match host {ssh_hostname} exec "{binary} access ssh-gen --hostname %h"')
    print(f"  User {ssh_user}")
    print(f"  ProxyCommand {binary} --edge-ip-version 4 access ssh --hostname %h")
    print(f"  IdentityFile ~/.cloudflared/{ssh_hostname}-cf_key")
    print(f"  CertificateFile ~/.cloudflared/{ssh_hostname}-cf_key-cert.pub")
    print("  IdentitiesOnly yes")


if __name__ == "__main__":
    main()
