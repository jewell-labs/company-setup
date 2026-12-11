# Core Agent Rules

Concise, always-on rules for every agent working across all repositories and applications managed by `company-setup`.

```mermaid
flowchart TD
  Task[Incoming Agent Task] --> EditWhere{Editing agent config?}
  EditWhere -->|Yes| Canonical[Edit .agents/ only\nNever edit .grok/.claude/.pi/.cursor]
  EditWhere -->|No| RunScript{Running code or script?}
  RunScript -->|JS/TS| Bun[Use bun / bunx + emit typed NDJSON\nstart -> step/progress -> done]
  RunScript -->|Other lang needed?| OtherLang{Absolutely required?}
  OtherLang -->|Yes| BunxOther[bunx tool only when unavoidable]
  OtherLang -->|No| Blocked[FORBIDDEN: python3, python, node, pnpm]
  Bun --> Scope{Routine scoped edit &\noMLX 127.0.0.1:8000 up?}
  Scope -->|Yes| Local[Delegate via local-first-coding\n+ omlx-local MCP]
  Scope -->|No| Cloud[Execute directly in worktree branch]
  Cloud --> Sec[Security review via security-audit\nNo secrets or *.local.* committed]
  Local --> Sec
```

## 1. Runtime & Typed Event Streaming (`bun` / `bunx` Only)

- **Always use `bun` or `bunx` with JavaScript/TypeScript scripts.**
- **Emit typed structured events** (NDJSON lines with a consistent schema such as `{"type":"start"|"step"|"progress"|"warn"|"error"|"done","ts":"...","data":{...}}`) throughout script execution — especially for long-running tasks — so any calling agent knows what is coming, what stage is active, and the exact output shape. *(Exception: harness hook protocols such as `SessionStart` hooks that mandate a single JSON object on stdout, e.g. `{"hookSpecificOutput": ...}`, must follow that single-JSON contract.)*
- **`bunx <other-language>`** (invoking non-JS/TS runtimes or tools via `bunx`) is permitted **only** when absolutely required and no native Bun/JS/TS alternative exists.
- **Never use `python3`, `python`, `node`, or `pnpm`** for anything (blocked by permission policy). Run `.cjs`/`.mjs`/`.js`/`.ts` scripts (including `security-audit` helpers) with `bun`.

## 2. Canonical `.agents/` Source of Truth

- Edit agent rules, skills, subagents, and instructions **only** in `.agents/` (repo) or `~/.agents/` (global).
- Never edit files inside runtime-symlinked harness directories (`.grok/rules`, `.grok/skills`, `.grok/agents`, `.claude/`, `.pi/`, `.cursor/`). They are cleared and re-symlinked on every `SessionStart`.
- Every rule file under `.agents/rules/` must include a concise Mermaid diagram showing its flow, rules, and decision forks.

## 3. Git & PR Discipline

- Work in isolated `git worktree` / ephemeral branches and submit changes via the configured Forge/Queue adapter (see `03-parallel-workers.md`).
- **Never use `git stash`** (blocked by permission policy); use isolated `git worktree`s, ephemeral branches, or WIP commits instead so work is never hidden or lost.
- Never push directly to `main`/`master` or use destructive `--force`/`-f` pushes (use `--atomic --force-with-lease --force-if-includes`).

## 4. Security & Secrets

- Use the required Cloudflare `security-audit` skill for security reviews, branch/PR diff reviews, threat models, and codebase audits.
- Never commit secrets, API tokens, private keys, PII, hardcoded user paths, `config.local.toml`, or `companies.local.json`.

## 5. Local-First Delegation

- When local oMLX (`127.0.0.1:8000`) is reachable, prefer the `local-first-coding` skill and `omlx-local` MCP server for routine scoped edits, boilerplate, and unit tests before spending cloud tokens.
