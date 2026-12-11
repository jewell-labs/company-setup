# Cloudflare Continuous Deployment Rules

Hardened, opinionated Cloudflare deployment policy building directly on `00-core.md` and `01-semver.md`.

```mermaid
flowchart TD
  App[Web App / SPA / API] --> Cfg[wrangler.jsonc only — no wrangler.toml\nWorkers Static Assets + observability]
  Cfg --> Auth[Inject CLOUDFLARE_API_TOKEN\nKeychain locally / CI secret — zero hardcoded]
  Auth --> Target{Target environment?}
  Target -->|Preview / Eval| DevDeploy[workers_dev: true\nbunx wrangler deploy]
  Target -->|Production SemVer Release| ProdUpload[workers_dev: false + custom domain\nbunx wrangler versions upload]
  DevDeploy --> Verify[Live HTTP Verify:\nGET / 200 HTML\nGET /client-route 200 SPA fallback\nGET /health 200 JSON ok + bare SemVer]
  ProdUpload --> PreviewCheck[Verify Preview URL /health\nmatches SemVer release]
  PreviewCheck -->|Pass| Gradual[bunx wrangler versions deploy\nGradual rollout + post-deploy check]
  PreviewCheck -->|Fail| Abort[Abort rollout — zero prod impact]
  Gradual -->|Breach| Rollback[Auto-rollback to last good version\nBlock recursive rollbacks]
  Gradual -->|Healthy| ProdDone[Production Release Live]
  Verify -->|Pass| Cleanup[bunx wrangler delete --force\nConfirm Worker absent]
  Verify -->|Fail| FailClean[Fail + force-delete ephemeral Worker]
```

## 1. Workers-Only Architecture (No Legacy Pages)

- Deploy **all** SPAs, web apps, and APIs on **Cloudflare Workers** using **Workers Static Assets** (never legacy Cloudflare Pages).
- Use **`wrangler.jsonc`** (never legacy `wrangler.toml`) with:
  - Pinned `compatibility_date`
  - `"observability": { "enabled": true }`
  - For SPAs: `"assets": { "directory": "./dist", "not_found_handling": "single-page-application", "binding": "ASSETS" }`
  - `"workers_dev": false` for production Workers (use explicit custom domains/routes); `"workers_dev": true` is allowed **only** for ephemeral preview/staging/eval Workers.

## 2. SemVer-Driven Continuous Deployment (`01-semver.md`)

- Every deployable Worker must expose **`GET /health`** returning `application/json`:
  ```json
  { "ok": true, "name": "<worker-name>", "version": "<bare-semver-from-package.json>", "commit": "<short-sha>" }
  ```
- Every deploy or release helper script must be written in **Bun + JS/TS** and emit **typed NDJSON events** (`start`, `build`, `deploy`, `verify`, `cleanup`, `done`) per `00-core.md`.
- **Production deploys** map 1:1 to SemVer releases (`01-semver.md`): use `bunx wrangler versions upload` → verify preview URL `/health` → `bunx wrangler versions deploy` (gradual rollout), gated by a reviewed Release PR or explicit human approval.
- **Preview / feature / eval deploys** must use isolated ephemeral Worker names or Worker Preview URLs and must never overwrite production.

## 3. Credential & Secret Hygiene

- Never hardcode `CLOUDFLARE_API_TOKEN`, account IDs, or secrets in `wrangler.jsonc` or any committed file.
- Locally, inject `CLOUDFLARE_API_TOKEN` from macOS Keychain (`<company>-cf-admin`, e.g. `acme-cf-admin`) at invocation time; in CI, use scoped GitHub Actions secrets.
- Manage runtime secrets exclusively with `bunx wrangler secret put`.

## 4. Mandatory Live Verification & Ephemeral Cleanup

- A deployment is **not complete** until live HTTP checks pass against the deployed URL:
  1. `GET /` returns `HTTP 200` with SPA HTML.
  2. `GET /<client-route>` (a non-existent asset path) returns `HTTP 200` with SPA fallback HTML.
  3. `GET /health` returns `HTTP 200` with JSON `{ "ok": true, "version": "<bare-semver>" }`.
- Ephemeral test/eval Workers **must** be deleted immediately after verification (`bunx wrangler delete <name> --force`), with deletion confirmed (absent from `wrangler deployments list`).
