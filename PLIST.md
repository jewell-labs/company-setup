# macOS Always-On Host (`launchd` Plists)

Playbook for running a headless, always-on macOS **company** host (e.g., Apple Silicon Mac Studio) that survives reboots and power loss with **no interactive user login required**.

Combine this guide with **[CLOUDFLARE.md](CLOUDFLARE.md)** to stand up a complete host:
1. Run **[CLOUDFLARE.md](CLOUDFLARE.md)** to provision the Cloudflare Tunnel, DNS, Access app, and tunnel token.
2. Follow this guide to configure power management, system-level `LaunchDaemons`, `portless` local naming, and cleanup of legacy `LaunchAgents`.

Replace placeholders throughout (matching `CLOUDFLARE.md`):

| Placeholder | Meaning |
|---|---|
| `{company}` | Short company slug (reverse-DNS plist prefix, config dir) |
| `{host}` | Machine short name (e.g., `studio`) |
| `{user}` | Local macOS service user (e.g., `studio`) |
| `{group}` | Primary group for `{user}` (usually `staff`) |
| `{wired_mb}` | Apple Silicon GPU wired memory ceiling in MB (e.g., `29696` on 32 GB Mac) |

---

## LaunchDaemons vs. LaunchAgents

| Location | Domain | Runs at boot without login? | Use for |
|---|---|---|---|
| `/Library/LaunchDaemons/` | `system` | **Yes** | Always-on host services: tunnel, `portless`, model server, `caffeinate`, `sysctl` |
| `~/Library/LaunchAgents/` | `gui/{uid}` | **No** (waits for GUI login) | Interactive desktop-only helpers |

**Rule:** Anything that must come up after an unattended reboot belongs in `/Library/LaunchDaemons/` (owned by `root:wheel`, mode `644`). Drop privileges to `{user}` with `<key>UserName</key>` and `<key>GroupName</key>` instead of running user services as `root`.

Never leave `.bak*` files inside `/Library/LaunchDaemons/` or `~/Library/LaunchAgents/` — keep backups outside `LaunchDaemons/` / `LaunchAgents/` or in git.

---

## 1. Host Always-On Prerequisites

Verify unattended boot & power settings:

```bash
# Disable sleep and enable automatic restart after power failure + Wake on LAN
sudo pmset -a sleep 0 disksleep 0 standby 0 powernap 0 displaysleep 0 \
  autorestart 1 womp 1 tcpkeepalive 1

# Confirm FileVault is Off (if FileVault is On, macOS pauses at pre-boot unlock on reboot)
fdesetup status
```

---

## 2. Standard Host LaunchDaemons

All plists below live in `/Library/LaunchDaemons/` (`chown root:wheel`, `chmod 644`).

### A. Keep Host Awake (`com.{company}.keepawake.plist`)

Replaces any per-user `Aqua` `caffeinate` LaunchAgent so sleep prevention is active at boot without a GUI session.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.{company}.keepawake</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/caffeinate</string>
    <string>-dims</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
```

### B. Apple Silicon Metal Wired Memory (`com.{company}.iogpu-wired-limit.plist`)

Raises the GPU wired memory ceiling on every boot so local MLX/oMLX models do not hit macOS's default cap.

- 32 GB Mac: `29696` (29.0 GB — matches oMLX's expected ceiling without startup warnings)
- 64 GB Mac: `59392` (58.0 GB)
- 128 GB Mac: `118784` (116.0 GB)

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.{company}.iogpu-wired-limit</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/sbin/sysctl</string>
    <string>-w</string>
    <string>iogpu.wired_limit_mb={wired_mb}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
```

### C. System `portless` Proxy (`sh.portless.proxy.plist`)

Provides stable, port-free local HTTPS hostnames (`https://<service>.localhost`) on `:443` at boot:

```bash
brew install portless
sudo portless service install --https --port 443
```

`portless service install` writes `/Library/LaunchDaemons/sh.portless.proxy.plist`. Verify its node binary path points to `/opt/homebrew/opt/node/bin/node` (stable symlink) rather than a versioned Cellar path so `brew upgrade node` never breaks it.

Register static routes for system services (e.g., oMLX):

```bash
portless alias omlx 8000 --force
# -> https://omlx.localhost -> localhost:8000
```

### D. oMLX Model Server (`com.{company}.omlx.plist`)

Runs oMLX headless-capable on loopback (`127.0.0.1:8000`) as `{user}`, surviving reboots with no login required, and registers its `portless` alias (`omlx.localhost`) on start.

Wrapper script `/Users/{user}/.omlx/bin/run-omlx-serve.sh` (`chmod 755`):

```bash
#!/bin/zsh
set -euo pipefail
export HOME="/Users/{user}"
export PATH="$HOME/.omlx/bin:$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
export OMLX_SUPERVISED="launchd"

# Ensure stable system portless route (https://{omlx_host}.localhost -> 127.0.0.1:{omlx_port})
if command -v portless >/dev/null 2>&1; then
  portless alias "{omlx_host}" "{omlx_port}" --force >/dev/null 2>&1 || true
fi

exec "$HOME/.omlx/bin/omlx" serve \
  --model-dir "$HOME/.omlx/models" \
  --host 127.0.0.1 \
  --port "{omlx_port}" \
  --memory-guard balanced \
  --paged-ssd-cache-dir "$HOME/.omlx/cache" \
  --max-concurrent-requests 4
```

LaunchDaemon `/Library/LaunchDaemons/com.{company}.omlx.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.{company}.omlx</string>
  <key>UserName</key>
  <string>{user}</string>
  <key>GroupName</key>
  <string>{group}</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/{user}/.omlx/bin/run-omlx-serve.sh</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key>
    <string>/Users/{user}</string>
    <key>PATH</key>
    <string>/Users/{user}/.omlx/bin:/Users/{user}/.local/bin:/opt/homebrew/bin:/usr/bin:/bin</string>
    <key>OMLX_SUPERVISED</key>
    <string>launchd</string>
  </dict>
  <key>WorkingDirectory</key>
  <string>/Users/{user}/.omlx</string>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>StandardOutPath</key>
  <string>/Users/{user}/.omlx/logs/launchd.log</string>
  <key>StandardErrorPath</key>
  <string>/Users/{user}/.omlx/logs/launchd.log</string>
</dict>
</plist>
```

> **Note:** Keep oMLX bound to `127.0.0.1:8000` (not `0.0.0.0`). Local consumers reach it via `https://omlx.localhost` (through `portless`) or `http://127.0.0.1:8000`; remote machines reach it exclusively through the Cloudflare Tunnel + Cloudflare Access.

### E. Cloudflare Tunnel (`com.{company}.{host}-tunnel.plist`)

`scripts/access-ssh-setup.py` (from `CLOUDFLARE.md`) installs a per-user LaunchAgent by default so it runs without `sudo`. For an always-on headless host that must come online before any user logs in, promote the tunnel to a system LaunchDaemon using the same runner script (`~/.config/{company}/{host}-ssh/run-tunnel.sh`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.{company}.{host}-tunnel</string>
  <key>UserName</key>
  <string>{user}</string>
  <key>GroupName</key>
  <string>{group}</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/{user}/.config/{company}/{host}-ssh/run-tunnel.sh</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key>
    <string>/Users/{user}</string>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/bin:/bin</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>StandardOutPath</key>
  <string>/Users/{user}/.config/{company}/{host}-ssh/tunnel.log</string>
  <key>StandardErrorPath</key>
  <string>/Users/{user}/.config/{company}/{host}-ssh/tunnel.log</string>
</dict>
</plist>
```

> When promoting the tunnel to `/Library/LaunchDaemons/`, **boot out and remove** the old `~/Library/LaunchAgents/com.{company}.{host}-ssh-tunnel.plist` so two `cloudflared` instances do not compete for the same tunnel.

---

## 3. Installing, Reloading & Cleaning Up Plists

Always lint every plist before loading:

```bash
plutil -lint /Library/LaunchDaemons/com.{company}.*.plist
```

Load or reload a system LaunchDaemon:

```bash
LABEL="com.{company}.omlx"
PLIST="/Library/LaunchDaemons/${LABEL}.plist"

sudo chown root:wheel "$PLIST"
sudo chmod 644 "$PLIST"
sudo launchctl bootout "system/${LABEL}" 2>/dev/null || true
sudo launchctl bootstrap system "$PLIST"
sudo launchctl enable "system/${LABEL}"
sudo launchctl kickstart -k "system/${LABEL}"
```

Remove a superseded user LaunchAgent:

```bash
LABEL="com.{company}.keepdisplayawake"
launchctl bootout "gui/$(id -u)/${LABEL}" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/${LABEL}.plist"
```

Remove stale backup files in `/Library/LaunchDaemons/` (e.g., `*.bak*`) and prune dead `portless` routes (`portless doctor`, `portless alias --remove <name>`).

---

## 4. Verification Checklist

1. **No stale plists**:
   - `ls -la /Library/LaunchDaemons/` contains only active daemons (no `.bak*` files).
   - `ls -la ~/Library/LaunchAgents/` contains no duplicate tunnel, `caffeinate`, or retired model-server agents.
2. **All system daemons running**:
   ```bash
   for label in \
     com.{company}.keepawake \
     com.{company}.iogpu-wired-limit \
     sh.portless.proxy \
     com.{company}.omlx \
     com.{company}.{host}-tunnel; do
     echo "=== $label ==="
     launchctl print "system/$label" | grep -E 'state =|pid =|last exit code'
   done
   ```
3. **GPU wired limit applied**: `sysctl iogpu.wired_limit_mb` matches `{wired_mb}`.
4. **oMLX healthy locally and via `portless`**:
   - `curl -fsS http://127.0.0.1:8000/health`
   - `curl -fsS https://omlx.localhost/health`
   - `portless doctor` reports `0 failures, 0 warnings`.
5. **Cloudflare edge healthy**:
   - Tunnel shows `healthy` in Zero Trust (`4` active connections).
   - SSH (`ssh {host}`) and web/API hostnames (e.g., `https://omlx.{apex}`) respond behind Cloudflare Access.
6. **Reboot survival test**: Reboot the host without logging into the GUI, wait ~30 seconds, and verify `ssh {host}` and `https://omlx.{apex}` both come back automatically.
