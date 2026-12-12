# Audit High Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close all 31 high findings from the security audit in one mega-PR on an isolated worktree.

**Architecture:** Extend `scripts/lib/safe-fs.js` as the single symlink-confinement API for P5-home and mcpfs dir writes; tighten `templates/grok/config.toml` Write/Edit denies and move workspace-code Bash allows to ask; fail-closed Artifacts prune, Access SSH policy reconcile, OFS `kind command`, and NUL hygiene.

**Tech Stack:** Bun, JavaScript, existing `bun test` suites under `scripts/` and `apps/mcpfs/tests/`.

**Spec:** `docs/superpowers/specs/2026-12-11-audit-high-fixes-design.md`

## Global Constraints

- Bun + JS/TS only; no python/node/pnpm.
- Never commit secrets, PII, hardcoded homes, or `*.local.*`.
- Prefer extending `safe-fs.js` over new parallel helpers; delete `client.js`’s local `assertNoSymlinkPath`.
- Conventional Commits; work in `git worktree` under `.worktrees/` (must be gitignored); never push to `main`.
- Do not push a file past ~1000 lines without extracting a module.
- Medium/low audit findings are out of scope.

## Review Focus

- P5 plants `~/.local` or `~/.grok/cache` as a symlink before host setup — mkdir/write/rm must refuse, not follow.
- Incomplete Artifacts `filesMap` with `pruneMissing` — must not delete apps/vault.
- P3 Write to `~/.grok/versions.json` then SessionStart — spawn must refuse unknown command.
- Existing SSH Access app with `email_domain` include — ensureAccess must repair or fail.
- Tracked file with embedded NUL — `pre-commit-check.js` must fail closed (not silent skip).

---

### Task 1: safe-fs + P5-home / mcpfs symlink confinement

**Files:**
- Modify: `scripts/lib/safe-fs.js` (add `unlinkRegularFileNoFollow(rootDir, path)` and/or `truncateOrReplaceRegularFileNoFollow` for authorized_keys clears)
- Modify: `scripts/lib/common.js` — `writeFileAtomic(filePath, data, mode, rootDir?)` / `writeIfChanged(..., rootDir?)` delegate to safe-fs when `rootDir` set
- Modify: `scripts/lib/client.js`, `scripts/lib/host.js`, `scripts/lib/cloudflare-local.js`, `scripts/lib/grok.js`, `scripts/lib/versions.js` — pass `rootDir` for all sshUser/localUser home paths; remove local assertNoSymlinkPath
- Modify: `apps/mcpfs/client/common.js` — `ensureSafeMcpfsDir` ancestor walk
- Test: `scripts/safe-fs.test.js` (create), extend `apps/mcpfs/tests/client.test.js`

**Interfaces:**
- Produces: `writeFileAtomic(path, data, mode?, rootDir?)`, `writeIfChanged(path, data, mode?, rootDir?)`, `unlinkRegularFileNoFollow(rootDir, path)`, hardened `ensureSafeMcpfsDir(dir)`
- Consumes: existing `assertNoSymlinkPath`, `ensureSafeDir`, `writeFileAtomicNoFollow`

- [ ] **Step 1:** Add `scripts/safe-fs.test.js` covering: refuse symlink ancestor under root; `writeFileAtomic` with rootDir refuses leaf symlink; authorized_keys-style clear refuses symlink target; `ensureSafeMcpfsDir` refuses when `$HOME/.agents` is a symlink (tmpdir fixture).
- [ ] **Step 2:** Run `bun test scripts/safe-fs.test.js` — expect FAIL (missing APIs / behavior).
- [ ] **Step 3:** Implement safe-fs helpers + wire common.js / call sites / ensureSafeMcpfsDir / grok cache path / host LaunchAgent rm / authorized_keys clears.
- [ ] **Step 4:** `bun test scripts/safe-fs.test.js apps/mcpfs/tests/client.test.js` — PASS; `bunx oxlint --format=agent` on touched files.
- [ ] **Step 5:** Commit `fix(safe-fs): confine P5-home and mcpfs writes with O_NOFOLLOW ancestors`

---

### Task 2: Grok permission denies, ask-mode workspace exec, hook/versions fail-closed

**Files:**
- Modify: `templates/grok/config.toml` — Write/Edit denies for config/versions/statusline/hooks/mcp/sync-symlinks/mcpfs client scripts; move bun test/run/build/lint/typecheck, bun scripts/pre-commit-check.js*, git commit/push, bunx oxlint/wrangler from allow → ask
- Modify: `templates/grok/hooks/check-versions.js` — allowlist `packages.*.command`; reject bad regex; refuse symlink versions.json
- Modify: `templates/grok/hooks/mcp-telemetry-hook.js` — lstat not-symlink before dynamic import
- Modify: `templates/grok/mcp/local-coder.js` — union parent/child permission denies (never drop parent denies)
- Test: `scripts/grok-permission-hardening.test.js` (create) — parse/validate deny presence; check-versions allowlist unit; local-coder deny merge

**Interfaces:**
- Produces: `assertSafeHookScript(path)` helper (lstat regular, not symlink) reusable by telemetry hook; `runPackageCommand(spec)` allowlist in check-versions
- Consumes: Task 1 only indirectly (install paths already safe)

- [ ] **Step 1:** Write failing tests for deny lines present in rendered config template; check-versions rejects `command: ["bash","-c","…"]`; local-coder merge keeps parent deny when child omits it.
- [ ] **Step 2:** `bun test scripts/grok-permission-hardening.test.js` — FAIL.
- [ ] **Step 3:** Implement config.toml + check-versions + telemetry lstat + local-coder merge.
- [ ] **Step 4:** Tests PASS; oxlint touched files.
- [ ] **Step 5:** Commit `fix(grok): deny writes to harness install paths and fail-closed SessionStart spawn`

---

### Task 3: Artifacts prune fail-closed

**Files:**
- Modify: `apps/mcpfs/src/artifacts.js` — incomplete snapshot error; refuse prune on empty/incomplete
- Modify: `apps/mcpfs/src/index.js` — queue `prune_missing` default false (or require completeness)
- Test: extend `apps/mcpfs/tests/artifacts-and-spa.test.js`

**Interfaces:**
- Produces: `loadSnapshotFromBinding` returns `{ filesMap, complete: boolean, errors }` (or throws); `reconcileArtifactsCatalog` no-ops prune when `!complete`

- [ ] **Step 1:** Failing test: listed path with failed read → pruneMissing does not call deleteApp / vault wipe.
- [ ] **Step 2:** Run test — FAIL.
- [ ] **Step 3:** Implement completeness gate + default.
- [ ] **Step 4:** `bun test apps/mcpfs/tests/artifacts-and-spa.test.js` — PASS.
- [ ] **Step 5:** Commit `fix(mcpfs): refuse Artifacts prune on incomplete snapshots`

---

### Task 4: Access SSH policy reconcile + multi-company principals

**Files:**
- Modify: `scripts/lib/cloudflare-access.js` — fetch/compare/PUT policies on present/update for SSH apps; verify checks policies
- Modify: `scripts/lib/cloudflare-local.js` — company-prefixed principals; collision refuse; EMAILS shrink restages principals; preserve sshd drop-in on `sshd -t` failure (also closes related medium if cheap — only if touched; else leave)
- Test: `scripts/cloudflare-access-policy.test.js` (create) with fixture policy JSON

**Interfaces:**
- Produces: `accessIncludesAllowed(policies, emailList) -> boolean`, `emailPrincipals(emails, { companySlug }) -> string` with `${slug}:${localPart}` or documented prefix
- Consumes: existing `ensureAccess`, `emailPrincipals`

- [ ] **Step 1:** Failing tests: policy with email_domain fails verify; principals include company prefix; two companies same local-part do not produce identical principal lines.
- [ ] **Step 2:** Run tests — FAIL.
- [ ] **Step 3:** Implement reconcile + prefix + docs note in CLOUDFLARE.md if needed (no PII).
- [ ] **Step 4:** Tests PASS; oxlint.
- [ ] **Step 5:** Commit `fix(access): reconcile SSH Access policies and namespace multi-company principals`

---

### Task 5: OFS deny kind command + NUL fail-closed

**Files:**
- Modify: `scripts/ofs.js` — `kind: "command"` → hard fail / unsupported
- Modify: `scripts/pre-commit-check.js` — NUL → violation, not continue
- Optionally align `scripts/scan-rules.js` same NUL policy if one-line (still in high variant family)
- Test: extend `scripts/ofs.test.js`; add/extend pre-commit check test

**Interfaces:**
- Produces: `runSingleCheck` rejects kind command; `scanFileContent` records NUL as bad

- [ ] **Step 1:** Failing tests: scorer x-check kind command errors; file with `\0` fails pre-commit-check.
- [ ] **Step 2:** Run tests — FAIL.
- [ ] **Step 3:** Implement deny + NUL fail-closed.
- [ ] **Step 4:** `bun test scripts/ofs.test.js` (+ pre-commit test) — PASS; `bun scripts/pre-commit-check.js --all` exits 0 on clean tree.
- [ ] **Step 5:** Commit `fix(hygiene): deny OFS command checks and fail closed on NUL files`

---

### Task 6: Worktree PR, code-review, merge

**Files:** PR only (branch `fix/audit-high-findings`)

- [ ] **Step 1:** Ensure `.worktrees/` in `.gitignore` if missing; `git worktree add .worktrees/audit-high-findings -b fix/audit-high-findings` from main.
- [ ] **Step 2:** After Tasks 1–5 complete in the worktree: `bun scripts/pre-commit-check.js --all`, relevant `bun test`, oxlint on changed files.
- [ ] **Step 3:** Push with `git push --atomic --force-with-lease --force-if-includes -u origin HEAD`; `gh pr create` summarizing the five families + test plan.
- [ ] **Step 4:** Run code-review skill bar on the PR diff; fix any structural blockers in follow-up commits.
- [ ] **Step 5:** Merge via `gh pr merge` (squash or merge per repo norm); delete worktree/branch.

---

## Spec coverage check

| Spec family | Task |
|-------------|------|
| Symlink / safe-fs / ensureSafeMcpfsDir | 1 |
| Grok denies / versions / hooks / local-coder | 2 |
| Artifacts prune | 3 |
| Access + multi-company principals | 4 |
| OFS command + NUL | 5 |
| Worktree / review / merge | 6 |
