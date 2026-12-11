# Central `mcpfs` Gateway & App Manifest Rules

Lean, self-hosted Cloudflare `mcpfs` standard for all company applications, remote SaaS connectors, and local agent harnesses (`mcp.<company.apex>`). Combines zero-Keychain machine OAuth, instant live catalog updates on Cloudflare Artifacts push, strict 4-tool Code Mode, and zero-hop local MCPs.

```mermaid
flowchart TD
  subgraph Central["mcp.<company.apex> (Single Cloudflare Worker — wrangler.jsonc)"]
    Entry["Stateless Worker Entrypoint\n• GET /health (SemVer + X-Request-Id)\n• OAuth 2.1 AS (PKCE + Refresh Rotation)\n• POST /mcp (Strict 4-Tool Code Mode:\n  search_tools · describe_tool · call_tool · run_code)\n• POST /api/telemetry/batch (omlx-local)\n• GET /api/events (Hibernatable WS)"]
    Loader["Dynamic Workers (env.LOADER.load)\n• Zero egress (globalOutbound: null)\n• Executes run_code + child bundled-ts tools\n• RpcTarget bridge -> McpfsAccount DO"]
    DO[("McpfsAccount SQLite DO\n• AES-GCM Upstream Vault\n• tool_catalog (live)\n• machine_sessions (1-click revoke)\n• call_log (ROWID, 30d prune, error_class enum)\n• call_stats_hourly (WITHOUT ROWID, 365d)\n• Hibernatable WS Hub (tagged fan-out)")]
    SPA["Live Observability SPA (Workers Static Assets)\n• Real-time MCP call stream (remote + omlx-local)\n• 24h/7d/30d stats, machines & child apps"]
    Entry -->|run_code / bundled-ts| Loader
    Loader -->|RpcTarget only| DO
    Entry <--> DO
    DO -->|Tagged WS & rollups| SPA
  end

  subgraph Artifacts["Cloudflare Artifacts + Queue"]
    ArtRepo["Single Catalog Repo: mcpfs-catalog\n• apps/<app>/manifest.json\n• apps/<app>/tools/*.ts"]
    Queue["1 Queue Subscription\ncf.artifacts.repo.pushed (max_batch_timeout=0)"]
    ArtRepo --> Queue -->|"Live catalog refresh (~300-600ms)"| DO
  end

  subgraph ChildApps["Child Apps (<repo>/.agents/mcpfs.json — flat <app>.<tool>)"]
    AppRepo["App Repo\n• remote-http &/or bundled-ts (.agents/tools/*.ts)"]
    AppWorker["Child App Worker (Optional)\nhttps://<app>.<company.apex>/mcp (D1/R2/KV)"]
    AppRepo -->|Push / sync-app| ArtRepo
  end

  subgraph Machine["Client Machine (Auth Once -> Shared by All Isolated Workers)"]
    Broker["Local Bun Auth Broker (~/.agents/mcpfs/broker.sock, 0600)\n• Owns ~/.agents/mcpfs/oauth.json (0600)\n• Single-flight refresh rotation (0 races)\n• Issues short-lived access tokens ONLY"]
    Helper["headers_helper (Grok/Claude)\n+ 40-line stdio shim (Cursor/Codex/Pi)\nInjects Bearer + X-MCPFS-Machine/Worker/Repo/Request-Id"]
    Agents["Interactive Agents & Parallel Workers\n(0ms live updates via 4-tool Code Mode)"]
    LocalMCP["Local-Only MCPs (stdio://)\n• omlx-local -> async telemetry batch (<0.001ms)\n• sem mcp (100% local, unwrapped)"]
    Broker --> Helper --> Agents
    Agents -->|Local stdio| LocalMCP
  end

  Entry <-->|"1-time browser OAuth 2.1 (PKCE)"| Broker
  Agents -->|"POST /mcp (Native Streamable HTTP)"| Entry
  LocalMCP -.->|"Opt-in fire-and-forget batch"| Entry
  DO -->|"Scoped token + X-Request-Id"| AppWorker
```

## 1. Central Gateway Architecture (`mcp.<company.apex>`)

- **Workers-only `wrangler.jsonc` (`02-cloudflare-cd.md`, `THREAT-MODEL.md` I5):** Single Cloudflare Worker declaring `worker_loaders` (`LOADER`), `artifacts` (`ARTIFACTS`), SQLite Durable Object (`McpfsAccount`), Queue consumer, Workers Static Assets (observability SPA), `"observability": { "enabled": true }`, `"workers_dev": false`, `"preview_urls": false`, and `"compatibility_flags": ["nodejs_compat", "global_fetch_strictly_public"]`.
- **Fail-closed HTTP & SSRF boundaries (`THREAT-MODEL.md` I1–I4):** Constant-time token comparison (`timingSafeEqualStr`), streaming byte-bounded request body reads (`readBoundedBodyText` → HTTP `413`), linear-time `search_tools` matching (never user-supplied `RegExp`), and public `https://`-only outbound calls rejecting private/disallowed hosts, embedded credentials, and redirects (`redirect: "manual"`).
- **Strict 4-tool Code Mode only:** `POST /mcp` exposes **only** `search_tools`, `describe_tool`, `call_tool`, and `run_code`. Never emit dynamic native tool lists (`tools/list_changed` is unsupported by Grok Build and causes reconnect backoff cliffs on other harnesses). Every call queries live `McpfsAccount` DO state, so pushed changes are immediately callable in all running sessions.
- **Zero-egress Dynamic Workers:** Invoke `env.LOADER.load()` in the **stateless Worker `fetch()` handler** (never inside the DO, which caps at 10 concurrent isolates org-wide) with `globalOutbound: null` and a per-request `McpfsToolBridge extends RpcTarget` enforcing call, concurrency, timeout, and output budgets.
- **Untrusted metadata sanitization (`THREAT-MODEL.md` I12):** Strip ANSI/control/bidi characters and enforce strict length bounds on external tool descriptions, server names, and dashboard labels to prevent indirect prompt injection and UI spoofing.
- **Health & Logging (`02-cloudflare-cd.md`, `06-logging.md`):** Expose `GET /health` returning `{ "ok": true, "name": "...", "version": "<bare-semver>", "commit": "<short-sha>" }` and propagate `X-Request-Id` on every request, upstream hop, and structured JSON log.

## 2. Zero-Keychain Machine OAuth 2.1 & Worker Inheritance

- **No macOS Keychain for MCP auth:** Authenticate each machine **once** manually via browser OAuth 2.1 (PKCE) against `https://mcp.<company.apex>/oauth/authorize`, gated by explicit allowlisted `emails` (never loose domain-only principal matching).
- **Single-flight Unix socket auth broker (`THREAT-MODEL.md` I10/I13):** Only the local Bun broker (`~/.agents/mcpfs/broker.sock`, mode `0600` inside a non-symlinked invoker-owned `0700` directory) owns `~/.agents/mcpfs/oauth.json` (`0600`). Agents and isolated workers are blocked via `.grok/config.toml` `deny` rules from reading `oauth*.json`, calling `headers-helper*`, or accessing `broker.sock` directly (`Bash(bun *)` requires `ask`, `bun -e` is denied) — only the harness host runtime invokes `headers_helper` to fetch short-lived `access_token`s. The broker coalesces concurrent refreshes in-memory (zero OAuth 2.1 token-family revocation under 100 parallel workers) and never exposes `refresh_token`.
- **Minimal local footprint (zero local TS cache):**
  - Grok Build and Claude Code connect natively via Streamable HTTP (`url = "https://mcp.<company.apex>/mcp"`) using `headers_helper` to attach `Authorization: Bearer <access_token>`, `X-MCPFS-Machine`, `X-MCPFS-Worker`, `X-MCPFS-Repo`, and `X-Request-Id` (auto-retrying on `401`/`403`).
  - Harnesses without `headers_helper` (Cursor, Codex, Pi) use a minimal (~40-line) Bun `stdio` shim talking to the same `broker.sock`.

## 3. Live Sync via Single Central Artifacts Repo (`mcpfs-catalog`)

- Because Cloudflare Artifacts push events (`cf.artifacts.repo.pushed`) subscribe per repository, all child app manifests and bundled tools live inside **one central Artifacts repository** (`mcpfs-catalog`) wired to **one Queue subscription** (`max_batch_timeout = 0`) plus a write-through API fast path.
- Pushing changes to `mcpfs-catalog` refreshes `McpfsAccount.tool_catalog` immediately and broadcasts metadata events over Hibernatable WebSockets to live dashboards. Running agent sessions see the updated tools on their very next `search_tools`, `call_tool`, or `run_code` invocation.

## 4. Child App Manifest (`<repo>/.agents/mcpfs.json` v2.0)

- **Global manifest (`~/.agents/mcpfs.json`):** Declares the central `gateway` URL, `oauth-broker` socket/helper paths, and machine-local `local-stdio` servers (`omlx-local`, `sem`).
- **Child app manifest (`<repo>/.agents/mcpfs.json`):** Each company app registers its own tools under a **flat `<app>.<tool>` namespace** using either or both modes:
  1. **`remote-http` (`https://<app>.<company.apex>/mcp`):** For stateful app tools requiring direct access to that app's Cloudflare Worker bindings (D1, R2, KV, secrets).
  2. **`bundled-ts` (`.agents/tools/*.ts`):** For zero-deploy pure logic or macro tools composing existing connectors inside `mcp.<company.apex>` Dynamic Workers (`globalOutbound: null`).
- **Safety invariants:** Reject plaintext `http://` (outside loopback), inline tokens/secrets, invalid app slugs, and intra-app tool name collisions. Stage per-app updates **atomically** before committing to the catalog.

## 5. Observability, Secret Redaction & Local-Only Tools

- **Metadata-only SQLite observability:**
  - `call_log` uses standard **`ROWID`** (never `WITHOUT ROWID`, which bloats secondary indexes) with a 30-day DO Alarm prune, storing strictly metadata (`id: act_<base62>`, `request_id`, `ts`, `machine_id`, `worker_id`, `repo`, `app`, `tool`, `source`, `status`, `error_class`, `duration_ms`).
  - Persist **only** an allowlisted `error_class` enum (`timeout`, `auth_failed`, `rate_limited`, `upstream_5xx`, `upstream_4xx`, `invalid_args`, `network`, `policy_denied`, `internal`) — **never** request/response payloads or free-text error strings.
  - Inline-upsert `call_stats_hourly` (`WITHOUT ROWID`, 365-day retention, 5 latency histogram buckets) on every call for sub-3 ms dashboard stats.
- **Secret redaction:** Scrub registered secrets (`>= 12` chars across raw, URL-encoded, base64, and base64url forms) and structural token patterns (Bearer/Basic headers, JWTs, PATs, API keys) on all responses, errors, and ephemeral WS frames.
- **Local-only tools (`omlx-local`, `sem`):**
  - `omlx-local` executes locally over `stdio://` (and optional loopback `--http`) and emits opt-in, fire-and-forget metadata-only telemetry batches (`source: "local"`, `<0.001 ms` enqueue, silent drop offline, disableable via `MCPFS_LOCAL_TELEMETRY=0`) to `/api/telemetry/batch` so the dashboard tracks local-first delegation savings.
  - `sem mcp` stays 100% local and unwrapped.
