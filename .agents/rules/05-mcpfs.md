# Central `mcpfs` Gateway & App Manifest Rules

Standard for consuming the central Cloudflare `mcpfs` gateway (`mcp.<company.apex>`), declaring child-app manifests (`<repo>/.agents/mcpfs.json` v2.0), and keeping machine OAuth & local MCPs fail-closed. *(Internal gateway architecture lives in `apps/mcpfs/README.md`.)*

```mermaid
flowchart TD
  Need[Agent Needs Tool] --> Scope{Tool Origin}
  Scope -->|Local stdio| Local[mcp-proxy.js -> omlx-local / app MCP\nRecords local-stdio via broker.sock]
  Scope -->|Direct remote MCP| Direct[Harness PostToolUse hook\nRecords remote-direct via broker.sock]
  Scope -->|Company / Child App| Gateway[POST https://mcp.<apex>/mcp\nStrict 4-Tool Code Mode remote-gateway]
  Gateway --> Auth[headers_helper / stdio-shim\n-> ~/.agents/mcpfs/broker.sock 0600]
  Gateway --> Mode{Tool Mode}
  Mode -->|remote-http| Remote[Public HTTPS Worker / SaaS\nVault creds + host allowlist]
  Mode -->|bundled-ts| Dyn[Zero-egress Dynamic Worker\nglobalOutbound: null]
```

## 1. Consuming Tools & Universal Telemetry

- `POST https://mcp.<company.apex>/mcp` exposes **only** `search_tools`, `describe_tool`, `call_tool`, and `run_code`. Never emit dynamic native tool lists (`tools/list_changed`).
- Prefer `search_tools` → `describe_tool` before calling; use `run_code` (`mcpfs.<app>.<tool>(args)`) to compose multi-tool workflows inside an ephemeral zero-egress Dynamic Worker (`globalOutbound: null`).
- Keep local MCP servers (`omlx-local`, child-app local MCPs) 100% decoupled from `mcpfs` auth/telemetry by wrapping stdio servers with `~/.agents/mcpfs/mcp-proxy.js` (`source: "local-stdio"`); direct remote MCPs are recorded automatically via `.grok/hooks/mcp-telemetry-hook.js` (`source: "remote-direct"`). All local events spool to `~/.agents/mcpfs/telemetry-local.jsonl` (`0600`) and batch to `/api/telemetry/batch` via `broker.sock` (disableable via `MCPFS_LOCAL_TELEMETRY=0`).
- Every recorded call carries an allowlisted `source` (`remote-gateway`, `remote-direct`, `local-stdio`, `local-http`) and strict `error_class` enum — zero prompts or payloads.

## 2. Zero-Keychain Machine OAuth 2.1

- Authenticate each machine once manually via browser OAuth 2.1 (PKCE S256) against `/oauth/authorize`, gated by cryptographically verified Cloudflare Access JWTs and explicit `ALLOWED_EMAILS`.
- Only the local Bun broker (`~/.agents/mcpfs/broker.sock`, mode `0600` in a non-symlinked invoker-owned `0700` dir) owns `~/.agents/mcpfs/oauth.json` (`0600`) and coalesces concurrent refreshes in-memory. Agents are blocked by `.grok/config.toml` from accessing `~/.agents/mcpfs/*`, `broker.sock`, or `headers-helper*` directly.

## 3. Child App Manifests (`<repo>/.agents/mcpfs.json` v2.0)

- Register each child app under a **flat `<app>.<tool>` namespace** using `remote-http` (stateful Workers with D1/R2/KV bindings) and/or `bundled-ts` (`.agents/tools/*.ts` pure logic/macros <= 64 KiB).
- Sync via `mcpfs-cli.js sync-app` (or push to the single central `mcpfs-catalog` Cloudflare Artifacts repo) for live catalog updates across all running agent sessions.
- **Fail-closed invariants:** Reject plaintext `http://`, private/disallowed hosts, redirects (`redirect: "manual"`), inline credential fields, secrets, symlinks escaping repo root, and intra-app `<app>.<tool>` collisions. Store metadata-only call logs (`error_class` enum, never payloads/free-text errors) and scrub all secrets on responses.
