# SemVer & Release Rules

Standard versioning and commit policy for every repository, app, package, and agent managed by `company-setup`.

```mermaid
flowchart TD
  Change[Code Change] --> Breaking{Breaking public API\nor runtime drop?}
  Breaking -->|Yes| Pre1A{Version < 1.0.0?}
  Pre1A -->|Yes 0.y.z| MinorBump[MINOR bump 0.y+1.0\nCommit: feat! / BREAKING CHANGE]
  Pre1A -->|No >= 1.0.0| MajorBump[MAJOR bump X+1.0.0\nCommit: feat! / BREAKING CHANGE]
  Breaking -->|No| Feature{New backward-compat\nfeature or deprecation?}
  Feature -->|Yes| Pre1B{Version < 1.0.0?}
  Pre1B -->|Yes 0.y.z| PatchPre[PATCH bump 0.y.z+1\nCommit: feat:]
  Pre1B -->|No >= 1.0.0| MinorPost[MINOR bump X.Y+1.0\nCommit: feat:]
  Feature -->|No| PatchFix[PATCH bump X.Y.Z+1\nCommit: fix:]
  MinorBump & MajorBump & PatchPre & MinorPost & PatchFix --> Gate{Human approval or\nreviewed Release PR?}
  Gate -->|No| Wait[STOP: Agents never unilaterally\nrun git tag or gh release]
  Gate -->|Yes| Release[Manifest: bare X.Y.Z\nGit Tag: vX.Y.Z — Immutable]
  Release -->|Bug found later| NewPatch[Ship new PATCH — Never re-tag]
```

## 1. Semantic Versioning 2.0.0

- Every versioned app, service, or package must declare its public API (code exports, CLI flags, HTTP/MCP contracts, or schemas).
- Use bare SemVer strings (`MAJOR.MINOR.PATCH`, e.g. `1.2.3`) in manifests (`package.json`, `versions.json`, metadata) and `v`-prefixed strings (`v1.2.3`) for Git tags and releases.
- Released versions are **immutable**: never re-tag, overwrite, or republish an existing version; ship a new `PATCH` instead.
- Increment strictly by compatibility impact after `1.0.0`:
  - `PATCH` (`1.2.3` → `1.2.4`): backward-compatible bug fixes.
  - `MINOR` (`1.2.3` → `1.3.0`): backward-compatible new features or deprecations.
  - `MAJOR` (`1.2.3` → `2.0.0`): backward-incompatible API changes.
- Pre-release tags (`1.3.0-rc.1`) sort below `1.3.0`. Build metadata (`+build.123`) is ignored for precedence and equality.

## 2. Explicit Policy on SemVer Spec Gaps

- **Pre-`1.0.0` (`0.y.z`):** Treat `0.y.z` as unstable development where breaking changes bump `MINOR` (`0.1.0` → `0.2.0`) and backward-compatible features/fixes bump `PATCH` (`0.1.0` → `0.1.1`). Promote to `1.0.0` once in production or depended on by external consumers.
- **Runtime / platform drops:** Dropping a supported runtime or OS version after `1.0.0` requires a `MAJOR` bump.
- **Experimental APIs post-`1.0.0`:** Allowed only when explicitly prefixed/documented as `experimental` or opt-in behind a flag; breaking changes to stable APIs always require `MAJOR`.
- **Build metadata:** Never rely on `+metadata` to distinguish releases; treat versions differing only in build metadata as equivalent.

## 3. Conventional Commits 1.0.0 & Human Release Gates

- Format all commit messages and squash-merge PR titles as Conventional Commits:
  - `fix:` / `fix(scope):` → `PATCH`
  - `feat:` / `feat(scope):` → `MINOR`
  - `feat!:` / `fix!:` or a `BREAKING CHANGE:` footer → `MAJOR`
  - Non-release types: `chore:`, `docs:`, `refactor:`, `test:`, `ci:`, `build:`, `perf:`.
- Use Git-native SemVer tooling (e.g. `cog bump`) so versioning works identically on GitHub, Cloudflare Artifacts, or local bare remotes.
- Agents must **never** unilaterally create `git tag`s, cut releases, or push directly to `main`/`master`; cutting a release requires explicit human approval or a reviewed Release PR.
