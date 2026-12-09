# company-setup

Single-script bootstrap, verification, and playbooks for standing up a **company** (shared Cloudflare account, zone, and Zero Trust team), its always-on macOS hosts, and client Macs.

## Quick Start (`curl`)

Any missing flags are prompted interactively (including hiding the Cloudflare API token and storing it directly in Keychain).

### 1. Set up an always-on macOS host (e.g. Mac Studio)

```bash
curl -fsSL https://raw.githubusercontent.com/jewell-labs/company-setup/main/setup.sh | bash -s -- host \
  --company {company} \
  --apex {apex} \
  --account-id {account_id} \
  --host {host} \
  --team {team} \
  --emails {emails} \
  --email-domain {apex} \
  --omlx-host omlx
```

Add `--no-omlx` for hosts that do not run oMLX.

### 2. Set up a client Mac (e.g. MacBook Pro)

```bash
curl -fsSL https://raw.githubusercontent.com/jewell-labs/company-setup/main/setup.sh | bash -s -- client \
  --host {host} \
  --apex {apex} \
  --user {user} \
  --team {team}
```

### 3. Verify an entire host or client setup (read-only)

```bash
# On the host (pass --account-id as well to include Cloudflare API control-plane verification):
curl -fsSL https://raw.githubusercontent.com/jewell-labs/company-setup/main/setup.sh | bash -s -- verify \
  --company {company} \
  --apex {apex} \
  --host {host} \
  --omlx-host omlx

# On a client Mac:
curl -fsSL https://raw.githubusercontent.com/jewell-labs/company-setup/main/setup.sh | bash -s -- verify \
  --role client \
  --host {host} \
  --apex {apex} \
  --user {user}
```

---

## Playbooks & Templates

- **[`setup.sh`](setup.sh)** — Single-script installer and end-to-end verifier (`host`, `client`, `verify`).
- **[`CLOUDFLARE.md`](CLOUDFLARE.md)** — Cloudflare Tunnel, DNS, Zero Trust Access apps, and short-lived SSH certificates (implemented by [`scripts/access-ssh-setup.py`](scripts/access-ssh-setup.py)).
- **[`PLIST.md`](PLIST.md)** — Always-on macOS `launchd` LaunchDaemons (`caffeinate`, GPU wired limit, `portless`, oMLX, and system-level `cloudflared` tunnel) that survive reboots with no user login required.
- **[`.omlx/`](.omlx/)** — Templated oMLX configuration (`settings.json`, `model-catalog.json`, `bin/run-omlx-serve.sh`) using loopback-only binding + Cloudflare Access as the auth front.
- **[`.portless/`](.portless/)** — System `portless` HTTPS proxy setup and standard local service aliases (`https://omlx.localhost`).
