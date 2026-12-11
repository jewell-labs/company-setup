# Parallel Workers, Autonomous Delivery & Zero-Trace Isolation Rules

Hard rule enabling up to 100 concurrent agents on a single repository with full isolation, forge-agnostic autonomous delivery, zero information loss, and zero leftover worker trace.

```mermaid
flowchart TD
  Task[Task + Bounded Lease TTL\nHeartbeat / Start-To-Close] --> Sandbox[Spawn Full-Process Ephemeral Sandbox\nContainer / microVM / isolated worktree]
  Sandbox --> Work[Worker Focuses Solely on Task\nCheckpoint steps: save/load/list/delete]
  Work --> Publish[Atomic Compare-and-Swap Push\ngit push --atomic --force-with-lease --force-if-includes\nto pluggable remote: GitHub / CF Artifacts / file:///]
  Publish --> Persist[Attach Logs, SARIF & Provenance\nOCI v1.1 Referrers / git-notes refs/notes/devtools/*]
  Persist --> Teardown[Zero-Sum Teardown\nDestroy ephemeral sandbox — zero local trace]
  Persist --> Review[Fresh-Turn Independent Adversarial Review\n+ security-audit diff-review/gate.cjs]
  Review --> Verdict{Gate Verdict?}
  Verdict -->|Fail & Round <= 3| FixLoop[Spawn Fresh Bounded Fix Worker\nMax 2-3 repair rounds]
  FixLoop --> Publish
  Verdict -->|Fail & Round > 3| Escalate[Fail Fast -> Escalate to Human\nwith Durable Artifacts]
  Verdict -->|Pass| Queue[Speculative Merge Queue\ngit merge-tree --write-tree]
  Queue --> Conflict{Clean merge?}
  Conflict -->|Text conflict| Resolver[Dispatch Gated Text-Conflict Resolver]
  Resolver --> Review
  Conflict -->|Binary / Low-conf| Escalate
  Conflict -->|Clean & CI Green| Merge[Atomic Trunk Advance\nDelete branch -> SemVer CD 01/02]
```

## 1. Ephemeral Full-Process Isolation & Zero-Sum Teardown

- Run each parallel coding worker inside a dedicated ephemeral sandbox (container/microVM for untrusted or high-concurrency hosts; isolated `git worktree` minimum locally) that confines the **entire** agent process — shell, file tools, MCP servers, and hooks.
- Workers never chase `main`, never manually coordinate with sibling workers, and never share mutable working trees.
- Once changes, checkpoints, and artifacts are durably published, **destroy the worker sandbox completely** so completed tasks leave zero local filesystem or process trace behind.

## 2. Worry-Free, Forge-Agnostic Atomic Publishing

- Never push directly to `main`/`master`. Publish every task branch with:
  ```bash
  git push --atomic --force-with-lease --force-if-includes
  ```
- Keep worker logic **100% forge-agnostic** behind a minimal Forge/Queue adapter backed by standard Git primitives (`git merge-tree --write-tree`, `git commit-tree`, `git update-ref`, `git-notes` under `refs/notes/devtools/*`, `git interpret-trailers`) so the same workflow runs on GitHub today, Cloudflare Artifacts / Durable Objects, or a local bare `file:///` remote without changing workers.

## 3. Zero-Loss Durability & Stall-Free Autonomy

- Persist completed workflow milestones via a minimal 4-operation `Checkpointer` contract (`save`, `load`, `list`, `delete`) and attach logs, SARIF reports, and provenance via **OCI v1.1 Referrers** (or `git-notes`) before sandbox teardown — never rely solely on expiring CI logs.
- Enforce bounded liveness on every worker (Heartbeat, Start-To-Close, and Schedule-To-Close timeouts) so stalled tasks are reclaimed automatically.
- Delegate integration to a **speculative merge queue** using lock-free `git merge-tree --write-tree` conflict detection: auto-dispatch text-only conflicts to a gated resolver, eject/bisect failing batches, and deterministically escalate binary or low-confidence conflicts to a human.

## 4. Independent Adversarial Review Gate (Bounded Repair)

- Every change entering the merge queue must pass an **independent review in a fresh, context-isolated session** (never inside the author's conversation), combining functional review with Cloudflare's fail-closed `security-audit` `diff-review/gate.cjs` (emitting portable SARIF 2.1.0).
- Author agents may never unilaterally dismiss evidence-backed reviewer findings.
- Cap autonomous fix-review loops at **2–3 rounds**; if unresolved, fail fast and escalate with full durable evidence instead of looping indefinitely.
