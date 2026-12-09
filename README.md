# company-setup

Single-repo bootstrap, configuration, verification, and playbooks for standing up a **company** (shared Cloudflare account, zone, and Zero Trust team), its always-on macOS host (**Mac Studio**), client Macs (**MacBook Pro**), and a **deterministic Grok Build + local oMLX + MCP** developer environment.

All scripts and tooling standardize on **Bun + JavaScript** (`setup.js`, hooks, and MCP servers). macOS system Python (`/usr/bin/python3`) is noted in `versions.json` as **do not use**.

---

## Quick Start (`bun setup.js`)

Configuration defaults live in [`config.toml`](config.toml) (zero comments; every variable has a structured `value`, `description`, `options`, and `recommended` schema). Override locally in `config.local.toml` (gitignored) or via CLI flags.

### 1. Always-on macOS Host (e.g. Mac Studio)

```bash
bun setup.js host --non-interactive
```

Provisions:
- Always-on `launchd` LaunchDaemons (`caffeinate`, GPU wired memory ceiling, `portless` HTTPS proxy, `omlx` loopback server, system `cloudflared` tunnel)
- Cloudflare Tunnel, DNS, Zero Trust Access apps, and short-lived SSH certificates
- Deterministic `~/.grok/` (config, permissions, statusline, `versions.json`, `SessionStart` hooks, `omlx-local` MCP server, and `local-first-coding` skill)

### 2. Client Mac (e.g. MacBook Pro)

```bash
bun setup.js client --non-interactive
```

Add `--bidirectional` to also expose the client Mac back over Cloudflare Access SSH (laptop-safe: skips `pmset`, FileVault, `portless`, and `omlx`).

### 3. Grok Build Only (Sync & Verify)

```bash
bun setup.js grok
```

Installs and verifies the complete `~/.grok/` environment on any machine in ~1 second.

### 4. Read-Only Verification

```bash
bun setup.js verify --role host --non-interactive
bun setup.js verify --role client --non-interactive
```

---

## Running `grok` From Anywhere (Git & Non-Git Directories)

After running `bun setup.js grok` (or `host` / `client`), running `grok` from **any directory** — inside a Git repo, a worktree, or a non-Git folder like `/tmp` — works immediately with zero extra steps:

1. **Deterministic Lockdown (`.grok/config.toml`):**
   - Disables remote `[managed_mcps]`, console `managed_config`, and external Cursor/Claude/Codex compatibility imports so every account (`@jewell-labs.com` or personal) behaves identically.
2. **Worktree-First `[permission]` Rules (`permission_mode = "auto"`):**
   - **`allow`**: `bun`, `bunx`, local Git worktree/branch/commit/rebase/feature-branch `git push` (including `--force-with-lease`), and `gh pr` read/create/edit/comment/review commands.
   - **`ask`**: pushing directly to `main`/`master`, `gh pr merge`/`close`, `brew`/`npm -g`, `launchctl`, `ssh`/`scp`, `rm`, `sudo`.
   - **`deny`**: Python/uv/pip (`python*`, `uv*`, `pip*`, `poetry*`), destructive Git (`--force`/`-f`, `reset --hard`, `clean -fd`, `branch -D`), destructive shell (`rm -rf /*`, `curl | sh`), and reading private keys/auth files.
3. **Custom Status Line (`.grok/statusline.sh` + `.grok/hooks/statusline-state.*`):**
   - Active on every session; displays Git branch, resolved `Auto` model name, `% ctx left`, and live compaction state (`compacts at Xk (Yk free)` / `N× compacted`).
4. **Always-On `SessionStart` Hooks:**
   - **Version Drift Check (`.grok/hooks/check-versions.js`):** compares installed packages against static [`versions.json`](versions.json) and cached 24h upstream releases; warns agents on discrepancies or newer stable releases.
   - **Repo / Worktree / PR Context (`.grok/hooks/repo-context.js`):** when launched inside a Git repo, injects current branch/dirty status, all active `git worktree` paths, and all open GitHub PRs (`gh pr list`) with review & CI check summaries. Returns `{}` cleanly outside Git repos.

---

## Local oMLX & MCP (`stdio` + Cloudflare Streamable HTTP / `mcpfs`)

### 1. oMLX Dashboard, Chat UI & API (`https://omlx.jewell-labs.com`)

- **Web Dashboard & Chat UI:** Open [`https://omlx.jewell-labs.com`](https://omlx.jewell-labs.com) (automatically redirects `/` → `/admin/dashboard` behind Cloudflare Access SSO for `@jewell-labs.com` and approved emails).
- **Local Loopback Access:**
  - On **Mac Studio**: oMLX binds loopback-only at `http://127.0.0.1:8000/v1` (and `https://omlx.localhost` via `portless`).
  - On **MacBook Pro**: `ssh studio` automatically forwards `127.0.0.1:8000` over `ControlMaster` + Cloudflare Access SSH, so `http://127.0.0.1:8000/v1` works identically on both machines.

### 2. `omlx-local` MCP Server (`.grok/mcp/omlx-local-mcp.js`)

Pure Bun JS JSON-RPC 2.0 MCP server exposing `list_local_models`, `load_local_model`, `unload_local_model`, `run_local_coder`, and resource `omlx://models/status`:

- **Grok Build (automatic, zero setup):** Configured in `~/.grok/config.toml` under `[mcp_servers.omlx-local]` over `stdio` via `/opt/homebrew/bin/bun ~/.grok/mcp/omlx-local-mcp.js`.
- **Local `openai/mcpfs` mount (`stdio`):**
  ```bash
  mcpfs-fusefs mount stdio:// /tmp/mcp -- /opt/homebrew/bin/bun ~/.grok/mcp/omlx-local-mcp.js
  ```
- **Cloudflare-Hosted Streamable HTTP (`/mcp`) for Remote `openai/mcpfs`:**
  - Mac Studio runs `omlx-local-mcp.js --http --host 127.0.0.1 --port 8010` via LaunchAgent `com.jewell-labs.omlx-mcp`.
  - Cloudflare Tunnel routes `https://omlx.jewell-labs.com/mcp` → `http://127.0.0.1:8010` behind the `oMLX` Cloudflare Access OAuth app (with Dynamic Client Registration enabled):
  ```bash
  mcpfs-fusefs mount https://omlx.jewell-labs.com/mcp /tmp/mcp
  ```

---

## Bi-Directional SSH (`studio` ↔ `mbp`)

- **`mbp` → `studio`**: `ssh studio` (`studio.jewell-labs.com` via Cloudflare Access short-lived SSH certs + `LocalForward 127.0.0.1:8000` + `ControlMaster`).
- **`studio` → `mbp`**:
  - Over Cloudflare Access from anywhere: `ssh mbp` (`mbp.jewell-labs.com`, served by `com.cloudflare.cloudflared-mbp` LaunchAgent using `--token-file ~/.cloudflared/mbp-tunnel.token`).
  - Over same-LAN IPv4: `ssh mbp.local` (`Tylers-MacBook-Pro.local`, `AddressFamily inet`).

---

## Repository Map

| Path | Purpose |
| --- | --- |
| [`setup.js`](setup.js) | Pure Bun JS installer & verifier (`host`, `client`, `grok`, `verify`) |
| [`config.toml`](config.toml) | Zero-comment structured company & machine configuration |
| [`versions.json`](versions.json) | Static package version lockfile & Bun-only runtime policy |
| [`.grok/config.toml`](.grok/config.toml) | Deterministic Grok Build config, `[permission]` rules, `[ui.status_line]`, oMLX models & MCP |
| [`.grok/mcp/omlx-local-mcp.js`](.grok/mcp/omlx-local-mcp.js) | Pure Bun JS MCP server (`stdio` + Streamable HTTP `--http`) |
| [`.grok/hooks/check-versions.js`](.grok/hooks/check-versions.js) | `SessionStart` hook checking installed versions vs `versions.json` & upstream |
| [`.grok/hooks/repo-context.js`](.grok/hooks/repo-context.js) | `SessionStart` hook injecting Git branch, worktrees, and open GitHub PRs |
| [`.grok/statusline.sh`](.grok/statusline.sh) | Custom Grok Build status line (branch, routed model, context %, compaction) |
| [`.grok/skills/local-first-coding/SKILL.md`](.grok/skills/local-first-coding/SKILL.md) | Skill guiding cloud orchestrators to delegate routine coding to local oMLX |
| [`CLOUDFLARE.md`](CLOUDFLARE.md) | Cloudflare Tunnel, DNS, Zero Trust Access & SSH CA reference |
| [`PLIST.md`](PLIST.md) | Always-on macOS `launchd` LaunchDaemon reference |
| [`.omlx/`](.omlx/) | oMLX config templates (`settings.json`, `model-catalog.json`, `bin/run-omlx-serve.sh`) |
| [`.portless/`](.portless/) | System `portless` HTTPS proxy setup (`https://omlx.localhost`) |
