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

- **Runtime & Structured Output (`00-core.md`):** Standardize on **Bun + JavaScript/TypeScript**. Never use `python3`, `python`, `node`, or `pnpm`. Emit canonical typed NDJSON (`{"type":"start"|"step"|"done","ts":"...","data":{...}}`) from agent-consumed CLI/deploy/automation scripts (protocol binaries follow their native contracts).
- **Canonical Rules & Mermaid (`00-core.md`):** Always create or edit rules, skills, and agents ONLY in `.agents/` (never `.grok/`, `.claude/`, `.pi/`, `.cursor/`). Keep rule files concise (~40–55 lines) with a compact ```` ```mermaid ```` decision flowchart (`<= 15` lines).
- **Versioning & Releases (`01-semver.md`):** Follow SemVer 2.0.0 and Conventional Commits 1.0.0; never cut tags or releases unilaterally.
- **Cloudflare CD (`02-cloudflare-cd.md`):** Use Workers-only `wrangler.jsonc`, `/health` SemVer verification, pre-deploy `dry-run` + `wrangler dev` E2E for `preview_urls: false` Workers, and ephemeral cleanup.
- **Parallel Workers & Independent Review (`03-parallel-workers.md`):** Isolated `git worktree`/branches, `--atomic --force-with-lease --force-if-includes`, fresh-session adversarial + `security-audit` review (max 2–3 repair rounds), and zero-trace cleanup.
- **Minimalist Testing & Verification (`04-testing-and-hooks.md`):** High-signal real-runtime/invariant tests (never bloat or weaken assertions), backed by `oxlint`, `.githooks/pre-commit`, `bun test`, and `wrangler deploy --dry-run`.
- **Central `mcpfs` Gateway & App Manifests (`05-mcpfs.md`):** Use `mcp.<company.apex>` with strict 4-tool Code Mode, zero-Keychain machine OAuth 2.1 (`~/.agents/mcpfs/broker.sock`), v2.0 `.agents/mcpfs.json` manifests (flat `<app>.<tool>`), and local-only `omlx-local`/`sem`.
- **Structured Logging (`06-logging.md`):** Propagate `X-Request-Id` and emit single-line JSON server logs with `requestId` (never log secrets, tokens, payloads, or PII).
- **Required Security Skill (`security-audit`):** Cloudflare's official `security-audit` skill (`cloudflare/security-audit-skill`) is required for security reviews, diff reviews, threat models, and codebase audits. Keep it synced via `bun setup.js update` or `bun setup.js grok`.
- **Local-First Delegation:** When local oMLX (`127.0.0.1:8000`) is reachable, use `local-first-coding` + `omlx-local` MCP for routine scoped edits before spending cloud tokens.
