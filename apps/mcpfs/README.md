# `apps/mcpfs` — Central Cloudflare `mcpfs` Gateway

Self-hosted Cloudflare Worker (`mcp.<company.apex>`) providing strict 4-tool Code Mode, zero-Keychain machine OAuth 2.1, Cloudflare Artifacts live catalog sync, and metadata-only live observability.

## Architecture

- **`src/index.js`:** Stateless Worker HTTP router (`fetch`) and Cloudflare Queues consumer (`queue` pinned to `ARTIFACTS_CATALOG_REPO` + `refs/heads/main`).
- **`src/mcp.js`:** Strict 4-tool Code Mode JSON-RPC 2.0 handler (`search_tools`, `describe_tool`, `call_tool`, `run_code`) and `remote-http` / `bundled-ts` dispatcher.
- **`src/codemode.js`:** Ephemeral zero-egress Dynamic Workers (`env.LOADER.load`, `globalOutbound: null`) invoked from stateless `fetch()` (never inside the DO) with `McpfsToolBridge extends RpcTarget` enforcing call, concurrency, recursion depth, timeout, and output budgets.
- **`src/oauth.js`:** OAuth 2.1 Authorization Server (PKCE S256 + refresh rotation) with cryptographic RS256 Cloudflare Access JWT verification (`Cf-Access-Jwt-Assertion` via team JWKS + `CF_ACCESS_AUD` + `ALLOWED_EMAILS`).
- **`src/artifacts.js`:** `mcpfs-catalog` snapshot parser (`apps/<app>/manifest.json` + `apps/<app>/tools/*.js`) and atomic DO reconciler.
- **`src/account-do.js` + `src/do/{schema,sessions,catalog,telemetry}.js`:** SQLite Durable Object & Hibernatable WebSocket hub:
  - `call_log`: standard `ROWID` table, metadata-only (`id: act_<base62>`, allowlisted `error_class` enum, zero payloads/free-text errors), 30-day DO Alarm retention.
  - `call_stats_hourly`: `WITHOUT ROWID`, inline-upserted on every call with 5 latency histogram buckets (`<=10`, `<=50`, `<=200`, `<=1000`, `>1000` ms), 365-day retention.
  - `machine_sessions` & `refresh_token_history`: SHA-256 token hashes only, synchronous compare-and-swap rotation revoking the full session family and closing live WebSockets (`4401`) on reuse or 1-click revoke.
  - `vault_credentials`: AES-GCM-256 encrypted upstream tokens (`MCPFS_MASTER_KEY`) with mandatory non-empty `allowedHosts`.
- **`client/`:** Self-contained Bun local auth broker (`broker.js`, `0600` Unix socket with single-flight refresh coalescing), `headers-helper.js`, `stdio-shim.js`, and `mcpfs-cli.js` (`login`, `broker`, `status`, `logout`, `sync-app`).
- **`dist/`:** Zero-dependency, XSS-safe (`createElement`/`textContent`, zero `.innerHTML`) Live Observability SPA (`index.html`, `styles.css`, `app.js`).

## Local Verification & Deployment

```bash
# Run real-runtime Wrangler + broker + Artifacts/SPA tests
cd apps/mcpfs && bun test tests/

# Validate bundle without deploying
cd apps/mcpfs && bunx wrangler deploy --dry-run

# Deploy to mcp.<company.apex> (reads wrangler.jsonc + Keychain token)
bun apps/mcpfs/deploy.js --allowed-emails "you@company.example"
```
