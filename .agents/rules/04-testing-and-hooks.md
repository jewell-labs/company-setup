# Minimalist Testing & Sub-Second Hook Rules

High-signal testing strategy and universal three-tier hook pipeline preventing test bloat, `update code -> update test` recursion, and slow agent loops.

```mermaid
flowchart TD
  Edit[Agent Edits File] --> T1[Tier 1: PostToolUse / On-Edit ~6ms\nJS/TS only -> oxlint --format=agent <file>]
  T1 -->|Fail| FixFast[Actionable Output: file:line, rule, help\nAgent fixes immediately]
  FixFast --> Edit
  T1 -->|Pass| TestType{Writing or touching tests?}
  TestType -->|Refactoring existing code| LockTests[FORBIDDEN: Edit/delete existing unit tests\nor acceptance specs except explicit rename]
  TestType -->|New critical flow / logic| HighSignal[Write ONLY High-Signal Tests:\n1. Real-runtime / browser E2E\n2. Property-based invariants\n3. Boundary / contract tests\nNO internal mocks or coverage padding]
  HighSignal & LockTests --> T2[Tier 2: PreCommit — Staged\n1. pre-commit-check.js --staged\n2. wrangler types --check if Workers\n3. oxlint --type-aware --type-check]
  T2 -->|Fail| FixFast
  T2 -->|Pass| T3[Tier 3: PrePush / CI — Full Repo\n1. pre-commit-check.js --all\n2. bun test --parallel isolated\n3. E2E + property/mutation + knip\n4. wrangler deploy --dry-run]
  T3 -->|Pass| Ready[Ready for Review & Merge Queue]
  T3 -->|Fail| FixFast
```

## 1. Minimalist Testing: What Agents MUST vs. MUST NOT Test

- **MUST NOT (anti-bloat & anti-recursion):**
  - Never chase raw line/branch coverage targets with shallow unit tests.
  - Never mock internal hooks, private helpers, or collaborators just to satisfy a runner — prefer fakes or real runtimes.
  - Never edit, delete, or weaken existing unit tests, assertions (`atLeastOnce()` / dropping `never()`), or acceptance specs during refactoring (except explicit symbol renames).
- **MUST (high-signal real-world protection):**
  - Verify critical user-facing flows against a **real runtime / real browser** (boot dev server or deployed preview + locked acceptance specs).
  - Test core algorithms, parsers, and state machines with **property-based invariants** rather than brittle example lists.
  - Test public contracts and trust boundaries (HTTP/MCP schemas, `/health`, auth boundaries), and prune weak tests periodically with mutation checks.

## 2. Universal Three-Tier Core Hook Architecture

Every repository uses three fast, structured tiers where every failure emits exact `file:line`, `rule`, and fix guidance:

1. **Tier 1 — PostToolUse / On-Edit (Sub-Second, File-Scoped):**
   - Triggered only on matching JS/TS edits (never spawn on unrelated files).
   - Run stateless `oxlint --format=agent <file>` (~6 ms single file) so agents get immediate file, line, column, rule code, and `help` fix instructions with near-zero overhead on pass.
   - **LSP Policy:** Do **not** run a persistent LSP server on small/medium repos (stateless CLI checks match accuracy with lower overhead); enable a persistent LSP/daemon (`tsgo` / `oxlint` / `knip` daemon) only on large repos where cold-load latency dominates.
2. **Tier 2 — PreCommit (Staged Files & Bindings):**
   - `bun scripts/pre-commit-check.js --staged` (zero PII, secrets, hardcoded paths, or company-specific terms).
   - `bunx wrangler types --check` on Cloudflare Workers repos (non-mutating binding check).
   - Single-pass `oxlint --type-aware --type-check` for fast type + lint safety.
3. **Tier 3 — PrePush / CI (Full Repo):**
   - `bun scripts/pre-commit-check.js --all`
   - Isolated `bun test --parallel` (reserve `--no-isolate` for trusted fast local loops only)
   - Real-runtime/browser E2E + property/mutation checks, cached `knip`, and `bunx wrangler deploy --dry-run`.
