# Parallel Workers & Independent Review Rules

Enforceable isolation, atomic publishing, and adversarial review standards for concurrent agents working on a repository. *(Future multi-worker orchestrator architecture — checkpointers, leases, OCI referrers, speculative merge queues — lives in `docs/parallel-orchestrator.md`.)*

```mermaid
flowchart TD
  Task[Task] --> Worktree[Isolated git worktree / ephemeral branch\nNever share mutable tree or chase main]
  Worktree --> Publish[git push --atomic --force-with-lease --force-if-includes\nOpen PR — never push to main]
  Publish --> Review[Fresh-Session Independent Review\n+ security-audit diff-review/gate.cjs]
  Review --> Verdict{Pass?}
  Verdict -->|Fail & Round <= 3| Fix[Bounded Fix Commit -> Re-review]
  Fix --> Review
  Verdict -->|Fail & Round > 3| Escalate[Fail Fast -> Escalate to Human]
  Verdict -->|Pass| Merge[Ready for Merge -> Cleanup Worktree]
```

## 1. Ephemeral Isolation & Zero-Trace Cleanup

- Run each parallel coding worker in a dedicated ephemeral `git worktree` (or container/microVM on untrusted/high-concurrency hosts) on its own feature branch.
- Workers never share mutable working trees, never chase `main` mid-task, and never manually coordinate edits with sibling workers.
- Once changes are published and merged, remove the temporary worktree and delete the feature branch so completed tasks leave zero local trace.

## 2. Safe Atomic Publishing

- Never push directly to `main`/`master` or use raw `--force`/`-f`. Publish feature branches with:
  ```bash
  git push --atomic --force-with-lease --force-if-includes
  ```
- Keep worker code and scripts forge-agnostic using standard Git primitives so workflows work identically against GitHub, Cloudflare Artifacts, or local bare remotes.

## 3. Independent Adversarial Review Gate (Bounded Repair)

- Every non-trivial change must pass an **independent review in a fresh, context-isolated session** (never solely inside the author's conversation), combining functional/structural review with Cloudflare's fail-closed `security-audit` `diff-review/gate.cjs` (`--fail-on medium`).
- Author agents must never unilaterally dismiss evidence-backed reviewer findings.
- Cap autonomous fix-review loops at **2–3 rounds**; if unresolved after 3 rounds, stop and escalate to a human with the exact findings and verification output.
