# Threat model: company-setup
<!-- threat-model-format: 1 -->

## System
`company-setup` is a public, forkable macOS host/client provisioning toolkit and canonical multi-harness AI agent configuration repository (Bun + JS/TS). It ships seven runtime components: (1) a Cloudflare Workers + SQLite Durable Object evals & routing platform (`apps/evals-bench`), (2) a stdio/Streamable-HTTP MCP server for local Apple Silicon oMLX models (`templates/grok/mcp/omlx-local-mcp.js`), (3) Grok Build permission config, `SessionStart`/`PostToolUse` hooks, and canonical `.agents/` symlink sync, (4) macOS host/client provisioning CLIs configuring Cloudflare Tunnels, Cloudflare Access short-lived SSH certificates, LaunchDaemons, and oMLX, (5) Git pre-commit/CI hygiene, rule-compliance, and Open Factory Spec (`scripts/ofs.js`) gates, (6) the central Cloudflare `mcpfs` gateway (`apps/mcpfs/src/**`), and (7) the local `mcpfs` auth broker, harness helpers, and operator CLI (`apps/mcpfs/client/**`). The `evals/` directory is operator-invoked evaluation and benchmark tooling that does not ship.

## Principals
- P1 Unauthenticated remote internet attacker: anyone able to reach deployed Cloudflare Workers (`apps/evals-bench`) or Cloudflare Access edge hostnames over HTTPS. Controls: HTTP method, path, headers, query parameters, and request body. Trusted for: nothing.
- P2 External GitHub contributor / untrusted repository author: any party able to open a pull request on a public GitHub repository or supply a cloned repository opened in Grok Build. Controls: PR titles, branch names, file paths, symlinks, and repository contents. Trusted for: nothing.
- P3 Prompt-injected or compromised coding agent: an AI coding agent operating under `.grok/config.toml` after ingesting untrusted code, docs, or PR metadata. Controls: tool arguments, Bash commands permitted by `[permission]`, and stdio MCP calls to `omlx-local`. Trusted for: scoped edits inside the active workspace subject to `[permission]` ask/deny rules.
- P4 Authenticated API / HTTP MCP caller: a client presenting a valid `EVALS_INGEST_TOKEN` (to `apps/evals-bench`) or `MCP_HTTP_TOKEN` (to `omlx-local-mcp.js --http`). Controls: JSON-RPC tool arguments, eval payloads, and routing queries. Trusted for: invoking authorized endpoints within declared bounds; not trusted for SSRF, arbitrary host file read, or shell execution.
- P5 Local unprivileged macOS service user (`sshUser` / `localUser`): a non-admin local user targeted by `setup.js host --user` or `setup.js client --bidirectional --local-user`. Controls: files and symlinks inside their own home directory. Trusted for: running unprivileged user/LaunchDaemon services; not trusted for `root` execution or `/etc/ssh/` writes.
- P6 Trusted operator / macOS administrator: the human owner running `setup.js`, managing macOS Keychain tokens, and holding `sudo`. Controls: CLI flags, `config.local.toml`, `companies.local.json`, and `versions.json`. Trusted for: host administration and deployment.

## Assets
- A1 Host `root` and administrator execution on provisioned macOS machines (`/etc/ssh/`, `/Library/LaunchDaemons/`, admin shell).
- A2 Credentials and local secrets (`~/.ssh/*_ed25519`, `~/.ssh/*_rsa`, `~/.grok/auth*.json`, `~/.grok/mcp_credentials.json`, `~/.agents/mcpfs/oauth*.json`, `~/.agents/mcpfs/broker.sock`, `~/.omlx/api-key`, Keychain `<company>-cf-admin`, `MCP_HTTP_TOKEN`, `EVALS_INGEST_TOKEN`).
- A3 Cloudflare Access SSH and oMLX authorization boundaries (short-lived SSH certs, `auth_principals`, Access policies).
- A4 `apps/evals-bench` SQLite Durable Object records, model-routing decisions, and Worker availability.
- A5 Public template repository hygiene (zero committed secrets, PII, hardcoded user paths, or company-specific identifiers).

## Wanted
- W1 Privilege escalation from P5 (`sshUser`/`localUser`) to `root` or arbitrary `/etc/ssh/` modification during host/client provisioning. Where: S4. Why: admins may provision distinct non-admin service accounts with `sudo`. (assumed)
- W2 Bypass of `.grok/config.toml` permission deny/ask rules or `omlx-local` workspace confinement allowing P3 or P4 to read A2 secrets or execute arbitrary host commands. Where: S2, S3. Why: prompt-injected agents and HTTP MCP callers must stay confined. (assumed)
- W3 Authentication bypass, SSRF, ReDoS, SQL injection, or unbounded memory buffering on `apps/evals-bench` or `omlx-local --http`. Where: S1, S2. Why: internet-reachable and token-gated endpoints must fail closed. (assumed)
- W4 Symlink traversal or arbitrary file deletion/overwrite outside project or `$HOME` harness roots during `SessionStart` sync. Where: S3. Why: opening an untrusted repo runs `.agents/sync-symlinks.js` automatically. (assumed)
- W5 Indirect prompt injection from untrusted external GitHub metadata into `SessionStart` agent context. Where: S3. Why: `repo-context.js` runs automatically on every session start. (assumed)
- W6 Unauthorized SSH certificate acceptance or bypass of pre-commit/CI secret hygiene checks. Where: S4, S5. Why: protects SSH access boundaries and prevents leaking secrets into public forks. (assumed)

## Not wanted
- N1 Defects inside `evals/` benchmark/harness scripts (such as `--permission-mode bypassPermissions` in `evals/lib/harness.js`).
  Reason: does not ship; operator-invoked local evaluation tooling only. Source: `README.md`.
- N2 Unauthenticated loopback inference in `.omlx/settings.json` (`allow_unauthenticated_inference: true`, sentinel `api_key: "cf-access"`).
  Reason: handled elsewhere; oMLX binds strictly to `127.0.0.1` and remote access is gated by Cloudflare Access. Source: `config.toml`, `scripts/lib/host.js`.
- N3 Self-impact requiring P6 (the trusted operator) to pass malicious CLI flags, `--repo`, or local config files to their own machine.
  Reason: trusted principal; P6 already controls local execution and Keychain. Source: `README.md`.

## Validation
- V1 Every finding must name the least-trusted principal (P1–P5), the attacker-controlled input, the missing or bypassed control with exact `file:line`, and the concrete security gain over what that principal can already do.
- V2 Findings against S1–S7 must account for fail-closed defaults (`EVALS_INGEST_TOKEN`, `MCP_HTTP_TOKEN`, `OMLX_ALLOWED_ROOT`, `WORK_DIR` `0o700`, `-z` NUL-delimited git paths).
- V3 Hygiene check command: `bun scripts/pre-commit-check.js --all` (must exit `0` with `violations: 0`).

## Surfaces

### S1 Cloudflare Workers Evals Platform
- paths: `apps/evals-bench/**`
- reached by: P1, P4
- input: HTTP requests to `/api/*`, `POST /mcp`, `POST /api/playground/run`, `POST /api/decide`, `/health`, `/api/stream`, and static SPA routes; JSON payloads, query parameters, and outbound inference target URLs.
- invariants:
  - I1 Every write endpoint and protected read endpoint fails closed unless `EVALS_INGEST_TOKEN` matches in constant time (or explicit `ALLOW_UNAUTHENTICATED_DEV`/`PUBLIC_READ` is `"true"`). Enforced: `apps/evals-bench/src/security.js` `checkIngestAuth`, `checkReadAuth`, `timingSafeEqualStr`.
  - I2 Request bodies are read via streaming byte-bounded chunks and rejected with HTTP 413 as soon as `maxBytes` is exceeded. Enforced: `apps/evals-bench/src/security.js` `readBoundedBodyText`.
  - I3 Outbound inference requests enforce public HTTPS endpoints, reject private/disallowed hosts and embedded credentials, disable redirects (`redirect: "manual"`), and enforce timeouts. Enforced: `apps/evals-bench/src/security.js` `resolveSafeEndpoint`, `isPrivateOrDisallowedHost`.
  - I4 Pattern matching against eval outputs runs in linear time without user-supplied `RegExp` evaluation. Enforced: `apps/evals-bench/src/security.js` `compileSafeMatcher`.
  - I5 Production Worker config disables `workers_dev` and `preview_urls` and enables `global_fetch_strictly_public`. Enforced: `apps/evals-bench/wrangler.jsonc`.
- sinks: SQLite Durable Object queries, outbound `fetch()`, SSE stream fan-out, HTTP responses.

### S2 Local oMLX MCP Server
- paths: `templates/grok/mcp/**`
- reached by: P3, P4
- input: JSON-RPC 2.0 `tools/call` arguments over stdio or `POST /mcp` (`--http` mode): `prompt`, `cwd`, `images`, `documents`, `evals_url`, `model_id`.
- invariants:
  - I6 `--http` mode refuses to start without `MCP_HTTP_TOKEN`, validates `Host`, `Origin`, `Content-Type: application/json`, constant-time bearer auth, and streams request bodies bounded to `MAX_HTTP_BODY_BYTES`. Enforced: `templates/grok/mcp/http-transport.js` `runHttp`, `readBoundedBodyText`, `timingSafeEqualStr`.
  - I7 `run_local_coder` is disabled in `--http` mode, confines `cwd` strictly inside `OMLX_ALLOWED_ROOT` (never `$HOME` or `/`) via lexical + `realpathSync` + secret-dir checks, spawns `grok` with `--permission-mode auto`, and passes only `CHILD_ENV_ALLOWLIST`. Enforced: `templates/grok/mcp/local-coder.js` `toolRunLocalCoder`, `buildSafeChildEnv`; `templates/grok/mcp/workspace-guard.js` `resolveSafeLocalDir`.
  - I8 Local file reads for `decide_multimodal` enforce lexical confinement and secret denylist before `existsSync` and after `realpathSync`, and disable remote image URLs. Enforced: `templates/grok/mcp/workspace-guard.js` `resolveSafeLocalFile`; `templates/grok/mcp/multimodal.js` `encodeImageInput`.
  - I9 `recommend_model` pins outbound requests to the configured `COMPANY_EVALS_URL` HTTPS origin with `redirect: "manual"` and private-host rejection; universal local/direct MCP telemetry enforces I21 dir/spool confinement, `redirect: "manual"`, socket type check on `broker.sock`, and strict allowlisted `source` & `error_class` metadata only. Enforced: `templates/grok/mcp/omlx-local-mcp.js` `toolRecommendModel`, `apps/mcpfs/client/telemetry.js`, `apps/mcpfs/client/broker.js`, `apps/mcpfs/client/mcp-proxy.js`.
- sinks: `Bun.spawnSync` (`grok`), `readFileSync`, outbound `fetch()`.

### S3 Agent Config, Symlink Sync & SessionStart Hooks
- paths: `templates/grok/config.toml`, `templates/grok/hooks/**`, `templates/grok/statusline.sh`, `.agents/sync-symlinks.js`, `.agents/mcpfs.json`
- reached by: P2, P3
- input: Untrusted repo `.agents/` trees and symlinks; external GitHub PR metadata (`gh pr list`); agent Bash/Read tool invocations.
- invariants:
  - I10 `templates/grok/config.toml` denies `python`/`node`/`pnpm`, `git stash`, destructive git/rm commands, inline `bun -e`/`--eval`, dangerous git execution/read flags (`--exec`, `--upload-pack`, `--receive-pack`, `--no-index`, `-c`), `curl --unix-socket`/`--abstract-unix-socket`, direct agent access to `agents/mcpfs/*`/`broker.sock`/`headers-helper`, and private-key/auth reads (`oauth*.json`, `mcp_credentials.json`, `auth*.json`); `curl` allow rules are pinned to exact oMLX `/v1/models` URLs and general `bun`/`bunx` require `ask`. Enforced: `templates/grok/config.toml` `[permission]`.
  - I11 `sync-symlinks.js` confines all target paths and project-scope canonical sources within their root (rejecting symlinked ancestors) and writes `.pi/APPEND_SYSTEM.md` via `randomBytes(16)` + `O_CREAT | O_EXCL | O_NOFOLLOW` + atomic rename. Enforced: `.agents/sync-symlinks.js` `assertTargetWithinRoot`, `assertCanonicalSourceWithinRoot`, `syncScope`.
  - I12 `repo-context.js` strips ANSI/control/bidi characters, bounds lengths, validates GitHub URLs, and wraps external PR metadata in explicit untrusted-data delimiters. Enforced: `templates/grok/hooks/repo-context.js` `sanitizeUntrustedText`, `sanitizeGitHubUrl`.
- sinks: `symlinkSync`, `rmSync`, `renameSync`, Grok Build `SessionStart` `additionalContext`, agent shell execution.

### S4 Host & Client Provisioning and Cloudflare Access Control Plane
- paths: `setup.sh`, `setup.js`, `scripts/access-ssh-setup.js`, `scripts/lib/**`, `.omlx/**`, `config.toml`, `versions.json`, `companies.example.json`
- reached by: P5, P6
- input: Local filesystem state under `~sshUser/`, Cloudflare API responses, operator CLI flags and config files.
- invariants:
  - I13 `install-ssh-ca.sh` and its staged `/etc/ssh/` inputs are staged in an invoker-owned `0o700` directory (`WORK_DIR` or invoker `~/.config`), never inside `sshUser`'s home directory, and verify non-symlink + root/invoker ownership before installing as `root`. Enforced: `scripts/lib/cloudflare-access.js` `installLocal`, `scripts/lib/host.js` `runHostSetup`, `scripts/lib/client.js` `setupInboundSshPeer`.
  - I14 The SSH Access app policy authorizes only explicit `emails` entries (never `email_domain`) to prevent local-part principal collisions against `/etc/ssh/auth_principals`. Enforced: `scripts/lib/cloudflare-access.js` `provisionCloudflareAccess`.
  - I15 `WORK_DIR` is created exclusively with `mkdtempSync` and mode `0o700`, and `setup.sh` / `common.js` / `setup.js` fail closed on unset or placeholder `your-org/*` / `your-company/*` repos. Enforced: `scripts/lib/common.js` `WORK_DIR`, `fetchAsset`; `setup.js` `loadConfig`; `setup.sh`.
  - I16 `security-audit` skill installation verifies the pinned commit SHA from `versions.json` before copying into `~/.agents/skills/`. Enforced: `scripts/lib/grok.js`, `versions.json`.
- sinks: `sudo` execution, `/etc/ssh/*`, `/Library/LaunchDaemons/*`, macOS Keychain, Cloudflare API mutations.

### S5 Repository Security, Compliance & OFS Gates
- paths: `.githooks/**`, `scripts/pre-commit-check.js`, `scripts/scan-rules.js`, `scripts/ofs.js`, `factory.yaml`, `workers/**`, `stages/**`, `scorers/**`, `benchmarks/**`
- reached by: P2, P3
- input: Git-tracked, untracked, and staged repository file paths and contents; OFS scorer manifests and target repositories.
- invariants:
  - I17 File enumeration uses NUL-delimited `-z` Git output (preventing C-quoting bypasses), `--staged` reads Git index blobs via `git show :<file>` (preventing TOCTOU), enumeration or read failures fail closed with non-zero exit, and `scripts/ofs.js` enforces loopback-only `x-omlx.endpoint`, slug/symlink confinement (`resolveContained`), inline-secret scanning, and fail-closed SystemOne gating. Enforced: `scripts/pre-commit-check.js` `getFiles`, `main`; `scripts/scan-rules.js` `listScanFiles`, `main`; `scripts/ofs.js` `parseLoopbackEndpoint`, `resolveContained`, `runScorer`.
- sinks: Pre-commit / CI / OFS pass-fail exit codes.

### S6 Central `mcpfs` Gateway
- paths: `apps/mcpfs/src/**`, `apps/mcpfs/wrangler.jsonc`, `apps/mcpfs/dist/**`, `apps/mcpfs/deploy.js`
- reached by: P1, P3, P4
- input: OAuth 2.1 browser/token flows, `/.well-known/oauth-protected-resource*` & `/.well-known/oauth-authorization-server`, Streamable HTTP `POST /mcp` JSON-RPC 2.0 (`search_tools`, `describe_tool`, `call_tool`, `run_code`), `/api/telemetry/batch`, `/api/apps/sync`, `/api/artifacts/sync`, `/api/tools`, `/api/events` WebSockets, and `cf.artifacts.repo.pushed` Queue messages.
- invariants:
  - I18 Operator authentication cryptographically verifies `Cf-Access-Jwt-Assertion` (RS256 against `CF_ACCESS_TEAM_DOMAIN` JWKS, validating `aud`, `iss`, `exp`, `nbf` and explicit `ALLOWED_EMAILS`; never trusts raw `Cf-Access-Authenticated-User-Email`), static admin tokens are removed and replaced by scope-gated OAuth 2.1 (`catalog:write` required for machine Bearer tokens on `/api/apps/sync` and `/api/artifacts/sync`, never granted by default), enforces operator-only authorization + CSRF/Origin/`Content-Type` checks on admin routes (`DELETE /api/apps/:app`, `/api/machines*`, `/api/stats`, `/api/activity`) and WebSocket Origin validation (`/api/events`), and runs OAuth 2.1 PKCE S256 with synchronous compare-and-swap refresh rotation + full `refresh_token_history` family revocation closing machine WebSockets (`4401`). Enforced: `apps/mcpfs/src/oauth.js`, `apps/mcpfs/src/do/sessions.js`, `apps/mcpfs/src/account-do.js`, `apps/mcpfs/src/index.js`.
  - I19 `run_code` and child-app `bundled-ts` tools execute exclusively inside ephemeral Dynamic Workers (`env.LOADER.load()` from stateless `fetch()`, `globalOutbound: null`, `McpfsToolBridge` call/concurrency/depth/timeout/output budgets); vault credentials require non-empty `allowedHosts` both on write and before attaching outbound `Authorization` headers and are purged on `deleteApp`; all responses/keys/sensitive fields pass through fail-closed Varlock + structural secret redaction (`depth > 16` redacted), `call_log` stores strictly metadata + allowlisted `error_class` enum only, and the Live Observability SPA constructs DOM exclusively via `createElement`/`textContent` (zero `.innerHTML`). Enforced: `apps/mcpfs/src/codemode.js`, `apps/mcpfs/src/mcp.js`, `apps/mcpfs/src/security.js`, `apps/mcpfs/src/do/catalog.js`, `apps/mcpfs/src/do/telemetry.js`, `apps/mcpfs/dist/app.js`.
  - I20 Inherits `I1`–`I5` (`timingSafeEqualStr`, streaming `readBoundedBodyText`, public HTTPS + `redirect: "manual"` upstream calls, linear-time `scoreLinearQuery` with zero user `RegExp`, `workers_dev: false`, `preview_urls: false`, `global_fetch_strictly_public`), `I12` (`sanitizeUntrustedText`), and validates Artifacts catalog snapshots (`$schema_version === "2.0"`, secret scan, collision rejection, path-traversal block) before reconciling Durable Object state. Enforced: `apps/mcpfs/src/security.js`, `apps/mcpfs/src/artifacts.js`, `apps/mcpfs/src/index.js`, `apps/mcpfs/wrangler.jsonc`.
- sinks: SQLite Durable Object queries, Cloudflare Dynamic Workers (`env.LOADER`), outbound upstream `fetch()`, Hibernatable WebSockets, Cloudflare Artifacts.

### S7 Local `mcpfs` Auth Broker, Harness Helpers & Operator CLI
- paths: `apps/mcpfs/client/**`
- reached by: P2, P3, P5, P6
- input: Local Unix socket requests on `~/.agents/mcpfs/broker.sock`, stdin JSON-RPC 2.0 lines (`stdio-shim.js`), OAuth 2.1 loopback callbacks (`login`), and child repository `.agents/mcpfs.json` + `.agents/tools/*.ts` trees (`sync-app`).
- invariants:
  - I21 `~/.agents/mcpfs/` must be a non-symlinked, invoker-owned `0700` directory (and `installGrokConfig` validates every ancestor component with `lstatSync` and installs assets via atomic `O_CREAT | O_EXCL | O_NOFOLLOW`); `oauth.json` (`0600`) is read via `O_NOFOLLOW` and written atomically; `broker.sock` is bound `0600` with `Host: localhost` + `X-MCPFS-Broker: 1` enforcement, single-flight refresh coalescing, and `GET /token` never exposes `refresh_token`. Enforced: `apps/mcpfs/client/common.js`, `apps/mcpfs/client/broker.js`, `apps/mcpfs/client/headers-helper.js`, `scripts/lib/safe-fs.js`, `scripts/lib/grok.js`.
  - I22 `mcpfs-cli.js sync-app` enumerates repository files fail-closed via `git ls-files -z`, rejects symlinked files or paths escaping `repoRootReal`, scans manifests and bundled tools fail-closed for secret patterns and inline credential fields, enforces `https://` without embedded credentials for `remote-http`, and atomically rejects intra-app `<app>.<tool>` collisions. Enforced: `apps/mcpfs/client/mcpfs-cli.js` `stageChildApp`, `assertConfinedFile`, `listRepoFilesFailClosed`, `scanForSecrets`.
- sinks: `~/.agents/mcpfs/oauth.json`, `~/.agents/mcpfs/broker.sock`, outbound HTTPS calls to `mcp.<apex>`, Artifacts working directory writes.

## Global invariants
- G1 No tracked file contains real secrets, private keys, PII, hardcoded `/Users/<name>` paths, or company-specific identifiers from `*.local.*`. Enforced: `scripts/pre-commit-check.js` `main`, `.githooks/pre-commit`.
- G2 Subprocess invocations use argument arrays (`Bun.spawnSync([...])`) rather than interpolated shell strings whenever any variable crosses a boundary. Enforced: `scripts/lib/common.js` `sh`, `templates/grok/hooks/repo-context.js` `run`.
- G3 Security-sensitive secrets and tokens are compared in constant time and never logged or emitted to stdout. Enforced: `apps/evals-bench/src/security.js` `timingSafeEqualStr`, `apps/mcpfs/src/security.js` `timingSafeEqualStr`, `templates/grok/mcp/http-transport.js` `timingSafeEqualStr`.
