# Design: Fix all 31 high security-audit findings (single PR)

**Status:** draft — awaiting approval  
**Source:** security-audit run-1 `FINAL-REPORT.md` @ `9e6d385` (outside repo)  
**Approach:** B — one mega-PR covering every high finding

## Intent

Close every **high** confirmed finding from the unit-review audit so P3/P5 cannot turn provisioning, Grok permissions, SessionStart hooks, Artifacts prune, Access SSH policy, or OFS scorers into privilege escalation or secret read. Medium/low findings are out of scope for this PR.

## Why

The audit showed repeated missing controls (O_NOFOLLOW under P5 homes, writable install paths that SessionStart executes, allowlisted bun/git that load workspace code, fail-open Artifacts prune). Owners asked for one PR that lands all highs, then code-review and merge.

## Goals

- Every high finding in `FINAL-REPORT.md` (§1–§31) has a source fix that enforces the missing control at the last trusted decision point.
- Prefer extending existing helpers (`scripts/lib/safe-fs.js`, `assertNoSymlinkPath`) over new parallel APIs.
- High-signal tests only: invariant/negative tests for symlink refusal, prune fail-closed, NUL fail-closed, versions.json command allowlist, Access policy reconcile shape.
- Isolated worktree → one feature branch → PR → code-review skill bar → merge to `main` (no force-push to main).

## Non-goals

- Medium/low findings (§32–§52), cross-unit round 2, OSV dependency scan, entry-point pass.
- Changing Cloudflare dashboard state for existing Access apps beyond what deploy/provision scripts already can PUT.
- Full integrity hashing of every hook binary (deny Write + fail-closed spawn allowlists are the chosen control; optional hash verify is a follow-up).
- Rewriting Grok Build itself; we only change templates and install scripts this repo ships.

## Anti-goals

- A “works on my machine” patch that still follows leaf/ancestor symlinks under `userHomeDir(sshUser)`.
- Allowlisting more Bun/git while leaving Write open on the scripts those commands load.
- Silent skips (NUL, incomplete Artifacts snapshots) that make gates look green.

## Constraints

- Bun + JS/TS only; no python/node/pnpm.
- Never commit secrets, PII, hardcoded homes, or `*.local.*`.
- Edit agent rules only under `.agents/` when rules change.
- Threat model principals P3/P5/P6 and invariants I10/I13/W1/W2/W6 remain authoritative; if a fix contradicts a `Not wanted` entry only for critical/high with a full path, keep the fix and note the tension.
- Mega-PR will be large; keep modules cohesive — do not push any single file past ~1k lines without extracting helpers.

## Approaches considered

| Approach | Tradeoff |
|----------|----------|
| **A** Multi-PR by family | Reviewable slices; slower to “all highs closed.” |
| **B** One mega-PR (chosen) | Single merge closes all highs; harder review; higher revert risk. |
| **C** Top ~10 only | Faster; leaves many highs open. |

**Chosen: B.** Implement by family *inside* the PR (ordered commits) so review can still walk root causes, but ship as one PR.

## Design (how)

### Family 1 — Symlink confinement for provisioning (findings 1,3,4,6,9–14,29)

- **Canonical API:** `scripts/lib/safe-fs.js` already has `assertNoSymlinkPath`, `ensureSafeDir`, `writeFileAtomicNoFollow`.
- **Extend `common.js`:** Make `writeFileAtomic` / `writeIfChanged` take an optional `rootDir`; when provided, delegate to `writeFileAtomicNoFollow`. Call sites under `sshUser`/`localUser` homes must pass `rootDir`. Keep operator-homedir / `WORK_DIR` paths on the old API only where the threat model trusts P6 (N3) and no P5 home is involved — or pass root anyway for consistency.
- **Replace duplicate `assertNoSymlinkPath` in `client.js`** with the safe-fs export (walk every ancestor). Fix logout `mkdirSync` / authorized_keys clear / SSH config paths to use `ensureSafeDir` + O_NOFOLLOW truncate/unlink-recreate for clears.
- **`cloudflare-local.js` / `host.js` / `grok.js` / `versions.js`:** Route home-relative mkdir/write/rm/chmod through safe-fs; `installOrUpdateSecurityAuditSkill` must `ensureSafeDir` on `~/.grok/cache/...` before mkdir/rm/git; LaunchAgent `rmSync` must refuse symlinked ancestors; authorized_keys clears must lstat + refuse symlink.
- **`ensureSafeMcpfsDir` (`apps/mcpfs/client/common.js`):** Walk/lstat every ancestor from `$HOME` (or MCPFS root) and refuse symlink components before mkdir/chmod/write (same shape as `assertNoSymlinkPath`).

### Family 2 — Grok permission store + hook/MCP integrity (findings 17–28,30–31)

- **`templates/grok/config.toml`:**
  - Add **Write/Edit deny** for: `~/.grok/config.toml`, `~/.grok/versions.json`, `~/.grok/statusline.sh`, `~/.grok/hooks/**`, `~/.grok/mcp/**`, `~/.agents/sync-symlinks.js`, `~/.agents/mcpfs/**` client scripts (mirror existing Bash denies).
  - Move **workspace-code execution** off auto-allow: `bun test/run/build/lint/typecheck`, `bun scripts/pre-commit-check.js*`, `git commit`/`push`, `bunx oxlint`/`wrangler` → **ask** (or allow only absolute immutable paths if we can document them without home hardcoding).
  - Keep narrow allows that do not load workspace code (e.g. `bun --version`) if still needed.
- **`check-versions.js`:** Allowlist exact binaries/args for `packages.*.command`; reject unknown `regex` or compile with size/complexity bounds; refuse to spawn if `versions.json` is a symlink or not owner-only when possible.
- **Hook JSON / statusline / omlx-local MCP:** Prefer deny-Write as the primary fix. Add a tiny shared pre-exec check where hooks already run Bun (lstat: not symlink, regular file) before `import`/`spawn` of `telemetry.js` / hook scripts — fail closed.
- **`local-coder.js` GROK_CONFIG overlay:** Merge permission deny lists so child overlay cannot drop parent denies (union denies; never replace wholesale).

### Family 3 — Artifacts prune fail-closed (finding 2)

- `loadSnapshotFromBinding`: if any listed path fails to load as string/ArrayBuffer, treat snapshot as incomplete.
- `reconcileArtifactsCatalog` with `pruneMissing`: refuse prune when `filesMap` is empty/incomplete unless an explicit confirmed-empty marker is present; default queue `prune_missing` to false or require completeness.

### Family 4 — Access SSH policy + multi-company principals (findings 5,7,8)

- **`ensureAccess` / verify:** For SSH apps, fetch policies on present/update; require allow includes ⊆ configured email list (no lingering `email_domain`/`everyone`); PUT repair or fail closed.
- **Multi-company CA:** Stop sharing one local-part `auth_principals` map across companies when multiple CAs are trusted — namespace principals (e.g. company-prefixed) or refuse merge that would accept foreign CA + colliding local-part. Document operator re-run of sudo install when EMAILS shrink; make provision path restage/install principals when EMAILS changes (best-effort in scripts; document remaining dashboard gap as owner fact if unavoidable).

### Family 5 — OFS spawn + NUL hygiene (findings 15,16)

- **`ofs.js` kind `command`:** Deny by default, or allowlist exact binaries; never pass untrusted argv to `Bun.spawnSync` without an allowlist.
- **`pre-commit-check.js` (and align `scan-rules.js` if touched):** NUL/binary after read → record violation / fail closed, not silent `continue`.

### Docs / rules touched in-scope for highs

- Only if a high finding’s fix requires it (e.g. documenting new Access reconcile behavior). History finding §32 (`run_worker_first` in CD rule) is **medium** — out of scope unless needed as a one-line drive-by; default leave it out.

## Commit strategy inside the mega-PR

Ordered conventional commits by family (1→5), each green under `bun test` / oxlint on touched files / pre-commit-check staged. Squash or keep stacked commits for review clarity; PR title summarizes security hardening of audit highs.

## Test plan

- Unit/invariant: symlink ancestor refusal for safe-fs + ensureSafeMcpfsDir; incomplete Artifacts snapshot refuses prune; NUL file fails pre-commit-check; versions.json unknown command refused; Access policy reconcile rejects email_domain fixture; OFS command kind refused without allowlist.
- No live Cloudflare / production probes.
- `bun scripts/pre-commit-check.js --staged` / `--all` as appropriate before push.

## What’s left to the builder

- Exact allowlist entries for `packages.*.command` and whether OFS `kind command` is deleted vs allowlisted.
- Exact principal namespacing scheme for multi-company SSH (prefix vs separate sshUser).
- Whether `writeFileAtomic` gains a required `rootDir` (breaking internal API) or optional with lint/grep to force call sites.

## Builder calls (proposed defaults)

1. OFS `kind command`: **deny** (fail closed) unless an explicit allowlist file exists — prefer deny for this PR.
2. Multi-company principals: **company slug prefix** on principal lines + document; refuse install when collision detected without prefix migration flag.
3. `writeFileAtomic(rootDir, path, ...)`: **optional rootDir** for one release of internal API; all P5-home call sites must pass it; add a small test that greps dangerous call sites without rootDir under `scripts/lib/{host,client,cloudflare-local,grok}.js`.

## Approval

Approve this design to proceed to an implementation plan and then the mega-PR. Corrections welcome on scope, principal namespacing, or allow→ask moves that would be too painful for daily agent use.
