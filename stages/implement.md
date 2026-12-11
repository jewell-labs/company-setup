---
schemaVersion: "0.1"
slug: implement
name: Implement Stage
worker: implement
scorers:
  - core-rules
next: review
---

# Stage: Implement

1. Provision or enter an isolated `git worktree` on a dedicated feature branch from `main`.
2. Implement the task using **Bun + JavaScript/TypeScript** only, emitting canonical typed NDJSON (`{"type":"start"|"step"|"progress"|"warn"|"error"|"done","ts":"...","data":{...}}`) for CLI/automation scripts.
3. Delegate routine scoped edits to `workers/local-coder/worker.md` when local oMLX (`127.0.0.1:8000`) is reachable.
4. Run fast local verification:
   - `bunx oxlint --format=agent <changed-files>`
   - `bun test` on touched modules
   - `bun scripts/pre-commit-check.js --staged`
   - `bun scripts/ofs.js run-scorer core-rules`
5. Commit with Conventional Commits (`01-semver.md`) and publish with `git push --atomic --force-with-lease --force-if-includes`.
