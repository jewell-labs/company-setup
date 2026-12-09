---
name: local-first-coding
description: Delegate routine code implementation, boilerplate, unit tests, and scoped file edits to free local oMLX models via the `omlx-local` MCP server before spending cloud tokens. Use whenever implementing or editing code in a local repository.
---

# Local-First Coding Delegation (oMLX)

Use the `omlx-local` MCP server to offload routine implementation work to free Apple Silicon local models on `127.0.0.1:8000` (local on `studio`, SSH-forwarded on client Macs).

## Workflow

1. **Discover resident models first**:
   - Call `omlx-local` -> `list_local_models`.
   - Prefer `recommended_coder` (especially when `loaded: true`, so oMLX's SSD prefix cache delivers ~1s TTFT).
   - If no model is loaded yet and you have multiple coding steps, optionally call `load_local_model` on `Qwen3.5-9B-4bit` once.

2. **Delegate scoped coding tasks**:
   - Call `omlx-local` -> `run_local_coder` with:
     - `model`: `"omlx-qwen3.5-9b"` (primary coding/VLM) or `"omlx-granite-micro"` (fast small edits)
     - `cwd`: absolute path to the repository or target directory
     - `prompt`: crisp, self-contained specification naming exact file paths, function signatures, edge cases, and expected behavior
     - `max_turns`: `6` (or up to `10` for multi-file edits)

3. **Verify locally as the cloud orchestrator**:
   - Inspect the diff/files (`Read` / `git diff`) and run tests or linters (`Shell`).
   - If the local worker's result has a minor bug, give it one targeted follow-up via `run_local_coder`.

## When to Escalate Directly to Cloud

Skip local delegation or take over directly when:
- `list_local_models` reports oMLX is unreachable (e.g. `ssh studio` LocalForward not active on a client Mac).
- The task requires deep cross-repository architectural planning, security auditing, or debugging after 2 failed local attempts.
- The edit is a trivial 1-line fix where calling `StrReplace` directly is faster than spawning a worker.
