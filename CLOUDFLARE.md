# Cloudflare for a company

One playbook for any **company**: one Cloudflare account, one apex zone, one Zero Trust team. Product accounts stay separate and keep their own tokens.

The primary entrypoint is [`setup.js`](setup.js) (`bun setup.js host` / `bun setup.js client` / `bun setup.js verify`, with [`setup.sh`](setup.sh) as a thin Bun bootstrap shim), backed by [`scripts/access-ssh-setup.js`](scripts/access-ssh-setup.js): a remotely managed tunnel, proxied CNAME(s), self-hosted Access app(s), and Access short-lived SSH certificates. No origin cert, no local ingress file, no static SSH keys.

Replace placeholders throughout:

| Placeholder | Meaning |
|---|---|
| `{company}` | Short company slug (Keychain, LaunchDaemon/LaunchAgent, config-dir prefix) |
| `{apex}` | Apex DNS zone on Cloudflare |
| `{account_id}` | Cloudflare account id (dashboard URL segment after `/`) |
| `{host}` | Machine short name used in `ssh {host}` |
| `{user}` | SSH login user on that machine |
| `{team}` | Zero Trust auth-domain prefix (`{team}.cloudflareaccess.com`) |
| `{emails}` | Comma-separated emails allowed through Access |

Published SSH hostname: `{host}.{apex}`.

---

## What a company is

- **Account** — Cloudflare account that owns the apex zone and Zero Trust team.
- **Apex zone** — `{apex}` on Cloudflare DNS.
- **Zero Trust team** — auth domain `https://{team}.cloudflareaccess.com`.
- **Naming** — tunnel `{host}-ssh`, Access app `{host}-ssh`, system LaunchDaemon `com.{company}.{host}-tunnel` (or standalone per-user LaunchAgent `com.{company}.{host}-ssh-tunnel` when running `access-ssh-setup.js` without `SKIP_LAUNCHAGENT=1`), config dir `~/.config/{company}/{host}-ssh/`.

WARP / Mesh is optional and separate. Company SSH must work with **Access + cloudflared only**. Do not require WARP for `{host}.{apex}`.

---

## Multi-company support (`companies.local.json` & `access` mode)

Multiple companies can share the same machines without overwriting each other's SSH CAs, tunnels, or Access tokens:

- **`companies.local.json`** (gitignored; copy from [`companies.example.json`](companies.example.json)) declares each company's `slug`, `apex`, `team`, `mode` (`ssh` or `access`), `session_duration` (`720h`), `keychain_service` (`<company>-cf-admin`), and optional `ssh_alias` / `apps`.
- **App-only companies (`access` mode)**: run `bun setup.js access --company <slug> [--ssh-alias studio]` to verify `cloudflared`, check Keychain `<company>-cf-admin` (by name only), install `~/.local/bin/<company>-access-logout` (removes only that company's `~/.cloudflared` tokens), and check cached app tokens — with **no new tunnel** and reusing existing SSH hosts.
- **CA merge**: `scripts/access-ssh-setup.js` appends new Access SSH CAs to `/etc/ssh/cloudflare-access-ca.pub` instead of overwriting, keeping existing company CAs intact.

---

## Company admin token

Store the API token as a generic password. Never use a catch-all service named `cloudflare`.

| Service (`-s`) | Account (`-a`) | Purpose |
|---|---|---|
| `{company}-cf-admin` | `$USER` | Company account: Zone DNS, Cloudflare Tunnel, Access apps and policies |
| `{product}-cf-admin` | `$USER` | Product account only. Not a substitute for the company token |

Create it in the dashboard for **this company account**:

```text
https://dash.cloudflare.com/{account_id}/settings/profile/api-tokens
```

Account API token permissions:

- Account → Cloudflare Tunnel → Edit
- Account → Access: Apps and Policies → Edit
- Account → Access: Organizations, Identity Providers, and Groups → Edit *(recommended; lets the script automate and verify the 1-month global session duration)*
- Zone → DNS → Edit (include `{apex}`)
- Zone → Zone → Read

After a **roll**, the previous secret stops working immediately. Store the new value before running the script.

```bash
security add-generic-password -U \
  -s '{company}-cf-admin' \
  -a "$(id -un)" \
  -w 'PASTE_API_TOKEN_HERE'
```

Read:

```bash
security find-generic-password -s '{company}-cf-admin' -a "$(id -un)" -w
```

Set the Zero Trust **global** session duration to 1 month (`720h`, Zero Trust → Settings → Authentication). That is the ceiling for minting a new app JWT without another IdP login. `scripts/access-ssh-setup.js` sets this automatically when the token has `Access: Organizations: Edit`, sets each Access app session to 1 month (`720h`), and turns the binding cookie **off** (required for `cloudflared` header auth).

---

## Server

For an always-on headless Mac, prefer running `bun setup.js host` (see [`README.md`](README.md)), which invokes `scripts/access-ssh-setup.js` with `SKIP_LAUNCHAGENT=1`, installs the system LaunchDaemons per [`PLIST.md`](PLIST.md), and verifies everything end-to-end.

To run `scripts/access-ssh-setup.js` directly on a machine with Remote Login enabled and `cloudflared` installed (`brew install cloudflared`):

```bash
export COMPANY='{company}'
export APEX='{apex}'
export ACCOUNT_ID='{account_id}'
export HOST='{host}'
export SSH_USER='{user}'
export TEAM='{team}'
export EMAILS='{emails}'
# Optional:
# export EMAIL_DOMAIN='{apex}'
# export OMLX_HOST='omlx'
# export OMLX_PORT='8000'
# export TUNNEL_PROTOCOL='http2'
# export SKIP_LAUNCHAGENT='1'   # when promoting tunnel to a system LaunchDaemon
bun scripts/access-ssh-setup.js --format text
```

The script is idempotent. It reads `{company}-cf-admin` from Keychain and:

1. Creates tunnel `{host}-ssh` if missing, and upserts `{host}.{apex}` → `ssh://localhost:22` (plus optional `{omlx_host}.{apex}` → `http://127.0.0.1:{omlx_port}`) while preserving any other custom ingress rules.
2. Creates proxied CNAME `{host}.{apex}` → `{tunnel_id}.cfargotunnel.com` if missing. If a different record already owns that name, it stops. If the token cannot edit DNS but the name already resolves, it leaves DNS alone.
3. Creates Access app `{host}-ssh` for `{emails}` if missing (session 1 month, binding cookie off). If the app exists with drift, it merges only the drifted fields while preserving existing policies and settings.
4. Creates (or reads) the Cloudflare Access short-lived SSH CA for `{host}-ssh` (`/access/apps/{app_id}/ca`) and stages `/etc/ssh/` files + installer under `~/.config/{company}/{host}-ssh/`.
5. Writes `~/.config/{company}/{host}-ssh/` (`tunnel.token` mode `600`, `run-tunnel.sh` using `cloudflared tunnel --protocol http2 run --token-file` so the token never appears in `ps` and TCP/HTTP2 avoids UDP/QUIC NAT idle drops) and LaunchAgent `com.{company}.{host}-ssh-tunnel` unless `SKIP_LAUNCHAGENT=1`.
6. Writes `~/.local/bin/{host}-ssh-logout`.

Install the staged SSH CA and principal map on the server (one-time `sudo` step):

```bash
sudo ~/.config/{company}/{host}-ssh/install-ssh-ca.sh
```

That writes:

- `/etc/ssh/cloudflare-access-ca.pub` — the Access SSH CA public key
- `/etc/ssh/auth_principals/{user}` — allowed Access identities, namespaced as `{company}:{email-local-part}` plus the full email (never bare local-part alone, so multi-company CAs on one host cannot collide on `alice`)
- `/etc/ssh/sshd_config.d/300-cloudflare-ssh-ca.conf`:
  ```sshconfig
  TrustedUserCAKeys /etc/ssh/cloudflare-access-ca.pub
  AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  AuthorizedKeysFile none
  ClientAliveInterval 30
  ClientAliveCountMax 6
  ```

`sshd` now trusts **only** short-lived certificates signed by Cloudflare Access for the listed principals. No passwords or static keys in `~/.ssh/authorized_keys` are needed or accepted (keep physical console or Screen Sharing available for break-glass recovery if Cloudflare is unreachable). macOS `sshd` is socket-activated, so new connections pick up the drop-in immediately after `sshd -t` passes.

---

## Client

Prefer running `bun setup.js client` (see [`README.md`](README.md)), or manually add to `~/.ssh/config` on any machine with `cloudflared` installed (keeping any global `KexAlgorithms` line above `Host`/`Match` blocks):

```sshconfig
KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512

Host {host}
  HostName {host}.{apex}

Match host {host}.{apex} exec "/opt/homebrew/bin/cloudflared access ssh-gen --hostname %h"
  User {user}
  ProxyCommand /opt/homebrew/bin/cloudflared --edge-ip-version 4 access ssh --hostname %h
  IdentityFile ~/.cloudflared/{host}.{apex}-cf_key
  CertificateFile ~/.cloudflared/{host}.{apex}-cf_key-cert.pub
  IdentitiesOnly yes
  ServerAliveInterval 30
  ServerAliveCountMax 6
```

`Host {host}` maps the short alias to `{host}.{apex}` so `Match host {host}.{apex}` runs for both `ssh {host}` and `ssh {host}.{apex}`. On every connect, `cloudflared access ssh-gen` mints a short-lived (~4-minute) ECDSA user certificate from the cached 1-month Access session — no static SSH keys to distribute or rotate.

`--edge-ip-version 4` selects an IPv4 edge. `cloudflared` still resolves `{host}.{apex}` itself. If that dial fails on an unroutable IPv6 address, pin the A record in `/etc/hosts` or fix IPv6 on the client. An anycast address in `/etc/hosts` goes stale; refresh it when SSH stops resolving.

```bash
ssh {host}
```

The first connect opens a browser. Later connects reuse the cached 1-month Access session to mint fresh short-lived SSH certs silently until the session ends or you log out.

---

## Logout

`cloudflared` stores Access JWTs and short-lived SSH certs under `~/.cloudflared/`:

- `{host}.{apex}-<aud>-token` — application token
- `{host}.{apex}-cf_key` / `{host}.{apex}-cf_key-cert.pub` — ephemeral keypair and short-lived SSH cert
- `{team}.cloudflareaccess.com-org-token` — org session
- matching `.lock` / `.url` files

Access caps session duration at one month (`720h` on both the Zero Trust organization and the SSH app). While the global session is valid, a new application JWT and short-lived SSH cert are minted without another browser login. There is no forever refresh token for Access SSH.

```bash
{host}-ssh-logout
```

That removes `~/.cloudflared/{host}.{apex}*` and `~/.cloudflared/{team}.cloudflareaccess.com*`. The next `ssh {host}` opens a browser.

---

## Keychain hygiene

```bash
security dump-keychain ~/Library/Keychains/login.keychain-db 2>/dev/null \
  | awk '/"svce"<blob>=/{print}' | sort -u
```

Keep `{company}-cf-admin` and each `{product}-cf-admin` still in use. Delete the legacy catch-all `cloudflare` item and any obsolete company tokens once the replacements work:

```bash
security delete-generic-password -s cloudflare
```

Do not delete unrelated product secrets.

---

## Verification

1. Zero Trust → Networks → Tunnels → `{host}-ssh` is healthy.
2. `dig {host}.{apex}` returns Cloudflare anycast addresses (not Mesh `100.96.0.0/12`).
3. On the server: `sudo sshd -T | grep -iE '^(trustedusercakeys|authorizedprincipalsfile|authorizedkeysfile|passwordauthentication|clientaliveinterval|clientalivecountmax) '` shows the CA, `/etc/ssh/auth_principals/%u`, `PasswordAuthentication no`, `ClientAliveInterval 30`, `ClientAliveCountMax 6`, and omits `AuthorizedKeysFile` (`none`).
4. Cold client: `ssh {host}` → browser → shell (no static key required).
5. On the client: `ssh-keygen -L -f ~/.cloudflared/{host}.{apex}-cf_key-cert.pub` shows your email as `Key ID`, the matching principal, and a ~4-minute validity window.
6. Second `ssh {host}` → no browser, fresh cert minted silently.
7. `{host}-ssh-logout`, then `ssh {host}` → browser again.
8. An unauthenticated request to the hostname is an Access login, not raw SSH.
