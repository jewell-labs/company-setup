# company-setup

Public, generic, forkable single-repo bootstrap, configuration, verification, and playbooks for standing up **any company** (whether starting from zero or syncing an already-operating team) — shared Cloudflare account, zone, and Zero Trust team, always-on macOS hosts, client Macs, and a **deterministic `.agents/` + Grok Build + local oMLX + MCP** developer environment.

## Public Template Philosophy & Local Overrides

- **Designed for anyone to extend, rename, or fork:** Every tracked file in this repository is 100% generic — no PII, no secrets, no hardcoded user paths, and no company-specific identifiers. A pre-commit hook (`.githooks/pre-commit` → `bun scripts/pre-commit-check.js --staged`) enforces this automatically on every commit.
- **Feed your own company config locally:** Put your company's slug, apex domain, Zero Trust team, and multi-company entries in gitignored `config.local.toml` and `companies.local.json` (copied from `companies.example.json`). Running `bun setup.js` reads your local config and syncs your hosts and coding agents (`.grok`, `.claude`, `.pi`, `.cursor`) so every host and agent follows the exact same rules.

All scripts and tooling standardize on **Bun + JavaScript** (`setup.js`, hooks, evals, and MCP servers). macOS system Python (`/usr/bin/python3`), `node`, and `pnpm` are blocked by policy.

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

### 4. Update & Verify All Pinned Packages (`versions.json`)

```bash
bun setup.js update --check   # Read-only: extract every package version via CLI and check against versions.json
bun setup.js update           # Update any drifted package to versions.json and re-verify via CLI
```

### 5. Read-Only Verification

```bash
bun setup.js verify --role host --non-interactive
bun setup.js verify --role client --non-interactive
```

---

## Running `grok` From Anywhere (Git & Non-Git Directories)

After running `bun setup.js grok` (or `host` / `client`), running `grok` from **any directory** — inside a Git repo, a worktree, or a non-Git folder like `/tmp` — works immediately with zero extra steps:

1. **Deterministic Lockdown (`.grok/config.toml`):**
   - Disables remote `[managed_mcps]`, console `managed_config`, and external Cursor/Claude/Codex compatibility imports so every account (`@acme.example` or personal) behaves identically.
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

### 1. oMLX Dashboard, Chat UI & API (`https://omlx.acme.example`)

- **Web Dashboard & Chat UI:** Open `https://omlx.acme.example` (automatically redirects `/` → `/admin/dashboard` behind Cloudflare Access SSO for `@acme.example` and approved emails).
- **Local Loopback Access:**
  - On **Mac Studio**: oMLX binds loopback-only at `http://127.0.0.1:8000/v1` (and `https://omlx.localhost` via `portless`).
  - On **MacBook Pro**: `ssh studio` automatically forwards `127.0.0.1:8000` over `ControlMaster` + Cloudflare Access SSH, so `http://127.0.0.1:8000/v1` works identically on both machines.

### 2. `omlx-local` MCP Server (`.grok/mcp/omlx-local-mcp.js`)

Pure Bun JS JSON-RPC 2.0 MCP server exposing `list_local_models`, `load_local_model`, `unload_local_model`, `run_local_coder`, `decide_multimodal`, `recommend_model`, and resource `omlx://models/status`:

- **Grok Build (automatic, zero setup):** Configured in `~/.grok/config.toml` under `[mcp_servers.omlx-local]` over `stdio` via `/opt/homebrew/bin/bun ~/.grok/mcp/omlx-local-mcp.js` (and declared in canonical `~/.agents/mcpfs.json` v2.0).
- **Central `mcpfs` Gateway & Telemetry (`05-mcpfs.md`):** Remote SaaS and child-app tools route through `https://mcp.acme.example/mcp` (`[mcp_servers.mcpfs]`, strict 4-tool Code Mode, machine OAuth via `~/.agents/mcpfs/broker.sock`). `omlx-local` stays zero-hop local for execution and emits optional, fire-and-forget metadata-only call telemetry (`MCPFS_LOCAL_TELEMETRY=0` to disable) to the central dashboard.
- **Optional Streamable HTTP (`--http`):** Run `MCP_HTTP_TOKEN=<secret> bun .grok/mcp/omlx-local-mcp.js --http --host 127.0.0.1 --port 8010` for authenticated loopback/Cloudflare Access `POST /mcp` and `GET /health`.

---

## Bi-Directional SSH (`studio` ↔ `mbp`)

- **`mbp` → `studio`**: `ssh studio` (`studio.acme.example` via Cloudflare Access short-lived SSH certs + `LocalForward 127.0.0.1:8000` + `ControlMaster`).
- **`studio` → `mbp`**:
  - Over Cloudflare Access from anywhere: `ssh mbp` (`mbp.acme.example`, served by `com.cloudflare.cloudflared-mbp` LaunchAgent using `--token-file ~/.cloudflared/mbp-tunnel.token`).
  - Over same-LAN IPv4: `ssh mbp.local` (`<laptop-hostname>.local`, `AddressFamily inet`).

---

## Multiple Companies (`companies.local.json`)

One machine can work for more than one company. Copy [`companies.example.json`](companies.example.json) to `companies.local.json` (gitignored) to declare one entry per company, keyed by `slug`.

| Field | Meaning |
| --- | --- |
| `slug` | Company id used in `--company <slug>`, Keychain names, and `~/.config/<slug>` |
| `apex` | Company apex domain (for example `beta.example`) |
| `team` | Cloudflare Zero Trust team slug (for example `beta` → `beta.cloudflareaccess.com`) |
| `mode` | `ssh` (company owns a tunnel and SSH CA) or `access` (app-only; no tunnel) |
| `session_duration` | Access session length, `720h` |
| `keychain_service` | Keychain item holding the company admin token, default `<slug>-cf-admin` |
| `ssh_alias`, `apps` | Optional. Existing SSH host to reuse, and the Access-protected app URLs to check |

Each company's Access tokens and SSH CA stay separate, so one company's login or logout never touches another's.

### `access` mode (app-only company)

```bash
bun setup.js access --company beta --ssh-alias studio
```

For a company whose apps are behind Cloudflare Access but that does not need a new tunnel:

- Verifies `cloudflared` and that the Keychain item `<company>-cf-admin` exists (by name only; no value is printed).
- Installs `~/.local/bin/<company>-access-logout`, which removes only that company's `~/.cloudflared` tokens.
- Checks for a cached Access token per app. A missing one prints the `cloudflared access login <url>` command to run.
- Reuses existing SSH hosts. It does not create a tunnel.

### CA merge for SSH

[`scripts/access-ssh-setup.js`](scripts/access-ssh-setup.js) appends a new company's Access SSH CA to `/etc/ssh/cloudflare-access-ca.pub` when that CA line is not already present. It does not overwrite the file, so existing company CAs stay in place.

See [`CLOUDFLARE.md`](CLOUDFLARE.md#multi-company-support-companieslocaljson--access-mode) for the Cloudflare side.

---

## Repository Map

| Path | Purpose |
| --- | --- |
| [`setup.js`](setup.js) | Pure Bun JS installer & verifier (`host`, `client`, `access`, `grok`, `verify`) |
| [`config.toml`](config.toml) | Zero-comment structured company & machine configuration |
| [`companies.example.json`](companies.example.json) | Example multi-company registry (copy to gitignored `companies.local.json`) |
| [`scripts/access-ssh-setup.js`](scripts/access-ssh-setup.js) | Pure Bun Access SSH CA setup (typed NDJSON); merges new CAs into `/etc/ssh/cloudflare-access-ca.pub` |
| [`versions.json`](versions.json) | Static package version lockfile & Bun-only runtime policy |
| [`templates/grok/config.toml`](templates/grok/config.toml) | Deterministic Grok Build config template (`[permission]`, `[ui.status_line]`, oMLX, `sem`, `mcpfs`) |
| [`templates/grok/mcp/omlx-local-mcp.js`](templates/grok/mcp/omlx-local-mcp.js) | Pure Bun JS MCP server (`stdio` + Streamable HTTP `--http`) |
| [`templates/grok/hooks/check-versions.js`](templates/grok/hooks/check-versions.js) | `SessionStart` hook checking installed versions vs `versions.json` & upstream |
| [`templates/grok/hooks/repo-context.js`](templates/grok/hooks/repo-context.js) | `SessionStart` hook injecting Git branch, worktrees, and open GitHub PRs |
| [`templates/grok/statusline.sh`](templates/grok/statusline.sh) | Custom Grok Build status line (branch, routed model, context %, compaction) |
| [`.agents/`](.agents/) | Canonical agent instructions (`AGENTS.md`), `skills/`, `agents/`, and `sync-symlinks.js` (runtime-symlinked into `.grok`, `.claude`, `.pi`, `.cursor`) |
| [`factory.yaml`](factory.yaml) | Root `open-factory-spec` (`v0.1`) manifest linking [`workers/`](workers/), [`stages/`](stages/), [`scorers/`](scorers/), and [`benchmarks/`](benchmarks/) |
| [`scripts/ofs.js`](scripts/ofs.js) | Bun OFS runtime & validator (`bun scripts/ofs.js validate`, `inspect`, `run-scorer <slug>`) emitting canonical typed NDJSON |
| [`CLOUDFLARE.md`](CLOUDFLARE.md) | Cloudflare Tunnel, DNS, Zero Trust Access & SSH CA reference |
| [`PLIST.md`](PLIST.md) | Always-on macOS `launchd` LaunchDaemon reference |
| [`.omlx/`](.omlx/) | oMLX config templates (`settings.json`, `model-catalog.json`, `bin/run-omlx-serve.sh`) |
| [`.portless/`](.portless/) | System `portless` HTTPS proxy setup (`https://omlx.localhost`) |
