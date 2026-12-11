# Cloudflare Continuous Deployment Rules

Opinionated Cloudflare deployment policy building on `00-core.md` and `01-semver.md`.

```mermaid
flowchart TD
  App[Web App / SPA / API] --> Cfg[wrangler.jsonc only\nWorkers Static Assets + observability]
  Cfg --> Auth[CLOUDFLARE_API_TOKEN via Keychain/CI]
  Auth --> Mode{Target environment?}
  Mode -->|Ephemeral Preview / Eval| Ephem[workers_dev: true\ndeploy -> verify -> delete --force]
  Mode -->|Production preview_urls: false| Strict[Pre-deploy: dry-run + wrangler dev E2E\ndeploy -> verify custom domain /health]
  Mode -->|Production preview_urls: true| Gradual[versions upload -> verify preview\n-> versions deploy gradual rollout]
  Strict & Gradual -->|Unhealthy| Rollback[Rollback to last good version]
```

## 1. Workers-Only Architecture (No Legacy Pages)

- Deploy **all** SPAs, web apps, and APIs on **Cloudflare Workers** using **Workers Static Assets** (never legacy Cloudflare Pages).
- Use **`wrangler.jsonc`** (never `wrangler.toml`) with:
  - Pinned `compatibility_date` and `"observability": { "enabled": true }`
  - For SPAs: `"assets": { "directory": "./dist", "not_found_handling": "single-page-application", "binding": "ASSETS" }`
  - Production Workers: `"workers_dev": false` with explicit custom domains/routes, plus `"preview_urls": false` and `"global_fetch_strictly_public"` on security-sensitive Workers (no unauthenticated `*.workers.dev` exposure).
  - Ephemeral preview/eval Workers only: `"workers_dev": true`, deleted immediately after verification.

## 2. SemVer-Driven Releases & Verification (`01-semver.md`)

- Every deployable Worker must expose **`GET /health`** returning `application/json`:
  ```json
  { "ok": true, "name": "<worker-name>", "version": "<bare-semver-from-package.json>", "commit": "<short-sha>" }
  ```
- Deploy helper scripts must be written in **Bun + JS/TS** and emit canonical typed NDJSON (`{"type":...,"ts":...,"data":{...}}`).
- **Production deploys** require a reviewed Release PR or explicit human approval:
  - For security-sensitive Workers with `"preview_urls": false`: gate with `bunx wrangler deploy --dry-run` + real-runtime `wrangler dev` E2E tests pre-deploy, deploy to the custom domain (or an authenticated staging custom domain first), and verify live HTTP checks.
  - For public Workers with `"preview_urls": true`: use `bunx wrangler versions upload` → verify Preview URL `/health` → `bunx wrangler versions deploy` gradual rollout.

## 3. Credential Hygiene & Mandatory Live Verification

- Never hardcode `CLOUDFLARE_API_TOKEN`, account IDs, or secrets in `wrangler.jsonc` or tracked files. Locally inject from macOS Keychain (`<company>-cf-admin`); in CI use scoped GitHub Actions secrets; manage Worker secrets with `bunx wrangler secret put`.
- A deployment is complete only after live HTTP checks pass: `GET /` (`200` HTML), `GET /<client-route>` (`200` SPA fallback), and `GET /health` (`200` JSON with `ok: true` and matching bare SemVer).
- Ephemeral test/eval Workers must be deleted immediately after verification (`bunx wrangler delete <name> --force`).
