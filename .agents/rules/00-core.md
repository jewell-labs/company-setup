# Core Agent Rules

Concise, always-on rules for every agent working across all repositories and applications managed by `company-setup`.

```mermaid
flowchart TD
  Task[Incoming Task] --> Edit{Editing agent config?}
  Edit -->|Yes| Canonical[Edit .agents/ only\nNever .grok/.claude/.pi/.cursor]
  Edit -->|No| Runtime{Running JS/TS?}
  Runtime -->|Yes| Bun[Use bun / bunx\nNDJSON for CLI/deploy scripts]
  Runtime -->|Other lang?| NeedOther{Unavoidable?}
  NeedOther -->|Yes| BunxTool[bunx only]
  NeedOther -->|No| Deny[FORBIDDEN: python/node/pnpm]
  Bun --> Local{Scoped edit & oMLX up?}
  Local -->|Yes| Delegate[local-first-coding + omlx-local]
  Local -->|No| Direct[Execute in isolated worktree]
  Delegate & Direct --> Sec[Review via security-audit\nZero secrets / *.local.*]
```

## 1. Runtime & Structured Output (`bun` / `bunx` Only)

- **Always use `bun` or `bunx` with JavaScript/TypeScript.** Never use `python3`, `python`, `node`, or `pnpm` (blocked by permission policy). Run `.cjs`/`.mjs`/`.js`/`.ts` scripts (including `security-audit` helpers) with `bun`.
- **`bunx <other-language>`** is permitted only when strictly unavoidable and no native Bun/JS/TS alternative exists.
- **Typed NDJSON for agent-consumed CLI, deploy, and automation scripts:** Emit newline-delimited JSON using the canonical shape `{"type":"start"|"step"|"progress"|"warn"|"error"|"done","ts":"...","data":{...}}` so calling agents can parse lifecycle stages deterministically.
- **Exemptions:** Protocol-bound binaries (MCP `stdio` servers, `SessionStart` hooks expecting one JSON object, `headers_helper`, HTTP servers) and human-interactive setup output follow their native contracts.

## 2. Canonical `.agents/` Source of Truth

- Edit agent rules, skills, subagents, and instructions **only** in `.agents/` (repo) or `~/.agents/` (global) — never inside symlinked harness directories (`.grok/`, `.claude/`, `.pi/`, `.cursor/`).
- Every rule file under `.agents/rules/` must stay concise (~40–55 lines) and include a compact Mermaid flowchart (`<= 15` lines) showing its core decision forks.

## 3. Modularity, Git & PR Discipline

- Keep modules focused and cohesive: decompose files before they pass ~500–600 lines (hard ceiling `< 1,000` lines), separate concerns cleanly, and reuse canonical security/utility helpers instead of copy-pasting them across apps.
- Work in isolated `git worktree` / ephemeral branches; never push directly to `main`/`master` or use `git stash` or raw `--force`/`-f` (use `git push --atomic --force-with-lease --force-if-includes`).

## 4. Security, Secrets & Local-First Delegation

- Use Cloudflare's `security-audit` skill for security reviews, diff reviews, threat models, and audits. Never commit secrets, tokens, private keys, PII, hardcoded user paths, or `*.local.*` files.
- When local oMLX (`127.0.0.1:8000`) is reachable, prefer `local-first-coding` + `omlx-local` MCP for routine scoped edits, boilerplate, and tests before spending cloud tokens.
