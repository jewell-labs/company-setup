---
schemaVersion: "0.1"
slug: review
name: Independent Review Stage
worker: review
scorers:
  - core-rules
  - security-hygiene
maxRounds: 3
onFail: implement
next: human-merge-gate
---

# Stage: Independent Review

1. Launch the `review` worker in a fresh, context-isolated session with no shared conversation state from the `implement` worker.
2. Run both `core-rules` and `security-hygiene` scorers (`bun scripts/ofs.js run-scorer core-rules` and `bun scripts/ofs.js run-scorer security-hygiene`).
3. Execute Cloudflare's `security-audit` skill (`diff-review/gate.cjs --fail-on medium`) via `bun` against the branch diff.
4. If all gates pass, advance to `human-merge-gate`.
5. If any gate fails and `round < maxRounds`, return to `implement` with exact evidence-backed findings. If unresolved after `maxRounds` (3), stop and escalate to a human.
