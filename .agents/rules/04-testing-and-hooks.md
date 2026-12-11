# Minimalist Testing & Verification Hook Rules

High-signal testing strategy and layered verification gates preventing test bloat, brittle mocks, and slow agent loops.

```mermaid
flowchart TD
  Edit[Agent Edits Code] --> Fast[Fast Local Checks\noxlint --format=agent <files>]
  Fast -->|Fail| Fix[Fix immediately]
  Fix --> Edit
  Fast -->|Pass| Tests{Touching tests?}
  Tests -->|Refactoring| KeepStrong[FORBIDDEN: weaken assertions or\ndelete failing tests to pass]
  Tests -->|New flow / tightened contract| HighSignal[Write ONLY High-Signal Tests:\nreal-runtime E2E, invariants, contracts]
  KeepStrong & HighSignal --> Commit[Pre-Commit Gate\npre-commit-check.js --staged]
  Commit --> Push[Pre-Push / CI Gate\npre-commit-check --all · bun test · dry-run]
```

## 1. High-Signal Minimalist Testing

- **MUST NOT (anti-bloat & anti-recursion):**
  - Never chase raw line/branch coverage targets with shallow unit tests.
  - Never mock internal helpers or private collaborators just to satisfy a runner — prefer real runtimes (`wrangler dev`, local `Bun.serve`) or minimal fakes at external boundaries.
  - Never weaken assertions or delete failing tests to make a refactor pass; update existing tests **only** when changing or tightening a documented public/security contract.
- **MUST (real-world protection):**
  - Verify critical user-facing flows against a **real runtime** (boot `wrangler dev` / local server and exercise real HTTP, WebSocket, SQLite, and Dynamic Worker paths).
  - Test parsers, security boundaries, and state machines with **invariant & negative tests** (SSRF, auth/authz, redaction, symlink confinement, collision rejection).

## 2. Layered Verification Pipeline

- **Enforced in this repo today:**
  1. **On-Edit / Local fast loop:** Run `bunx oxlint --format=agent <changed-files>` for immediate `file:line`, rule, and fix guidance. Do not spin up persistent LSP daemons on small/medium repos.
  2. **Pre-Commit (`.githooks/pre-commit`):** `bun scripts/pre-commit-check.js --staged` (zero PII, secrets, hardcoded paths, or company-specific terms).
  3. **Pre-Push / CI:** `bun scripts/pre-commit-check.js --all`, `bun test` in touched apps, and `bunx wrangler deploy --dry-run` on Cloudflare Workers apps.
- **Optional upgrades for larger TypeScript/monorepo apps:** Add file-scoped `PostToolUse` `oxlint` hooks, `bunx wrangler types --check`, `oxlint --type-aware --type-check`, and cached `knip` dead-code checks when repo scale justifies them.
