# Future Architecture: High-Concurrency Parallel Orchestrator

Design notes for scaling autonomous coding workers to ~100 concurrent agents per repository. *(Enforceable day-to-day agent rules live in `.agents/rules/03-parallel-workers.md`; the concrete Open Factory Spec `v0.1` manifest and Bun runtime live in [`factory.yaml`](../factory.yaml), [`workers/`](../workers/), [`stages/`](../stages/), [`scorers/`](../scorers/), [`benchmarks/`](../benchmarks/), and [`scripts/ofs.js`](../scripts/ofs.js) — verify via `bun scripts/ofs.js validate`.)*

## Target Platform Primitives

1. **Full-Process Ephemeral Sandboxes:** Container or microVM isolation per worker (confining shell, file tools, MCP servers, and hooks) destroyed immediately after durable artifact publication.
2. **Bounded Liveness & Checkpointing:**
   - Worker lease TTLs (Heartbeat, Start-To-Close, Schedule-To-Close) for automatic stall reclamation.
   - Minimal 4-operation `Checkpointer` contract (`save`, `load`, `list`, `delete`) for resumable milestones.
3. **Durable Provenance:** Attach logs, SARIF 2.1.0 security reports, and review provenance via OCI v1.1 Referrers or `git-notes` (`refs/notes/devtools/*`) before sandbox teardown.
4. **Forge-Agnostic Speculative Merge Queue:**
   - Built on standard Git primitives (`git merge-tree --write-tree`, `git commit-tree`, `git update-ref`, `git interpret-trailers`) so the queue runs identically over GitHub, Cloudflare Artifacts / Durable Objects, or bare remotes.
   - Auto-dispatches text-only conflicts to a gated resolver, bisects/ejects failing batches, and escalates binary or low-confidence conflicts to a human.
