# Company Agent Instructions (`company-setup`)

Canonical, generic agent instructions shared across all repositories, hosts, and coding-agent harnesses (Grok Build, Claude Code, Pi, Cursor, Codex).

## Public Template & Local Customization

- **`company-setup` is a public, forkable template repository** meant for anyone — whether starting from zero or syncing an existing company's machines and agents. It is designed to be extended, renamed, and forked.
- **Never commit** PII, secrets, API tokens, hardcoded user home paths (use `__HOME__`, `$HOME`, or `{user}`), or company/project-specific identifiers to tracked files. A pre-commit hook (`.githooks/pre-commit` → `bun scripts/pre-commit-check.js --staged`) enforces this automatically.
- Feed your own company-specific settings (slug, domain, Zero Trust team, Keychain service, multi-company registry) via gitignored `config.local.toml` and `companies.local.json` when running `bun setup.js`.

## Canonical `.agents/` Layout

- `.agents/` is the single source of truth for agent instructions (`AGENTS.md`), core rules (`rules/`), skills (`skills/`), and subagent definitions (`agents/`).
- Harness-specific directories (`.grok/rules`, `.grok/skills`, `.grok/agents`, `.grok/AGENTS.md`, `.claude/`, `.pi/`, `.cursor/`) are **gitignored** and populated at runtime via relative symlinks from `.agents/` (mirroring `vercel-labs/skills`).
- On every `SessionStart`, `~/.agents/sync-symlinks.js` clears all managed symlinked directories first and recreates fresh relative symlinks from `~/.agents/` (global) and `<repo>/.agents/` (project, when present). Any item removed from `.agents/` is automatically removed from all harness directories.
- Never edit files inside symlinked harness directories directly; always edit the canonical source in `.agents/`.

## Engineering Standards (Always-On)

- **Runtime & Typed NDJSON (`00-core.md`):** Standardize on **Bun + JavaScript/TypeScript**. Never use `python3`, `python`, `node`, or `pnpm`. Every script you write MUST emit typed NDJSON lines to stdout with lifecycle events (`{"type":"start","ts":"...","data":{...}}`, `{"type":"step","ts":"...","data":{...}}`, `{"type":"done","ts":"...","data":{...}}`) — even for short/quick scripts.
- **Canonical Rules & Mermaid (`00-core.md`):** Always create or edit rules, skills, and agents ONLY in `.agents/` (never `.grok/`, `.claude/`, `.pi/`, `.cursor/`). Every rule file created or edited under `.agents/rules/` MUST include a ```` ```mermaid ```` flowchart diagram showing its flow, rules, and decision forks.
- **Versioning & Releases (`01-semver.md`):** Follow SemVer 2.0.0 and Conventional Commits 1.0.0; never cut tags or releases unilaterally.
- **Cloudflare CD (`02-cloudflare-cd.md`):** Use Workers-only `wrangler.jsonc`, `/health` SemVer verification, and ephemeral cleanup.
- **Parallel Workers & Autonomy (`03-parallel-workers.md`):** Ephemeral full-process isolation, zero-sum teardown, forge-agnostic atomic publishing, speculative merge queues, and fresh-turn independent adversarial review.
- **Minimalist Testing & Sub-Second Hooks (`04-testing-and-hooks.md`):** High-signal real-runtime/invariant tests (never bloat or weaken tests), backed by sub-second `PostToolUse` + `PreCommit` + `PrePush/CI` hooks.
- **Central `mcpfs` Gateway & App Manifests (`05-mcpfs.md`):** Use the central Cloudflare `mcpfs` gateway (`mcp.<company.apex>`) with strict 4-tool Code Mode (`search_tools`, `describe_tool`, `call_tool`, `run_code`), zero-Keychain machine OAuth 2.1 via `~/.agents/mcpfs/broker.sock`, single central `mcpfs-catalog` Artifacts live sync, and v2.0 `.agents/mcpfs.json` manifests (flat `<app>.<tool>`, `remote-http` + `bundled-ts`, plus local-only `omlx-local`/`sem`).
- **Required Security Skill (`security-audit`):** Cloudflare's official `security-audit` skill (`cloudflare/security-audit-skill`) is required for security reviews, diff reviews, threat models, and codebase audits. Keep it synced to latest `main` via `bun setup.js update` or `bun setup.js grok`.
- **Local-First Delegation:** When local oMLX (`127.0.0.1:8000`) is reachable, use `local-first-coding` + `omlx-local` MCP for routine scoped edits before spending cloud tokens.
