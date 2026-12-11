# Hierarchical MCP Filesystem (`mcpfs`) Rules

Standards for building, mounting, and consuming all MCP servers across `company-setup` and every company application using the **`openai/mcpfs`** hierarchical read-only filesystem model.

```mermaid
flowchart TD
  Start[Agent Needs External Tool / Resource] --> Layer{Scope of MCP Server?}
  Layer -->|Company Global| GlobalCfg[~/.agents/mcpfs.json\nomlx-local, sem, bench]
  Layer -->|App Specific| AppCfg[<repo>/.agents/mcpfs.json\napp-scoped stdio or https /mcp]
  GlobalCfg --> Merge[Hierarchical mcpfs Mount\n<mount>/<server>/tools, resources, skills]
  AppCfg --> Merge
  Merge --> Env{Execution Environment?}
  Env -->|Linux Sandbox / VM| Fuse[Mount RO via mcpfs-fusefs or mcpfs-virtiofs\nUse <mount>/search & <tool> --help]
  Env -->|macOS Host| Native[Direct stdio / Streamable HTTP /mcp\nsame manifest & URI contracts]
  Fuse --> Exec[Invoke Tool w/ Bounded Catalog < 64 MiB\nZero Prompt Tool-Bloat]
  Native --> Exec
  Exec --> Auth{HTTP Bearer Token?}
  Auth -->|Yes| HttpsOnly[HTTPS + --bearer-token-env ONLY\nNever plaintext http://]
  Auth -->|No| LocalStdio[stdio:// or loopback 127.0.0.1]
```

## 1. Universal `mcpfs`-Compatible MCP Server Standard

- Every company or app MCP server **must** be built in **Bun + JS/TS** (or an approved native binary like `sem mcp`) with zero external bloat.
- Support **both** transports cleanly:
  1. **`stdio://`** (default for local `mcpfs-fusefs`, Grok Build, and sandboxed workers).
  2. **Streamable HTTP (`POST /mcp`)** over **`https://`** (for Cloudflare-hosted & remote `mcpfs` mounts).
- **No interactive OAuth or elicitation flows:** `mcpfs` has no interactive UI; authenticate HTTP endpoints exclusively via non-interactive bearer tokens (`--bearer-token-env VAR` over `https://` — never send tokens over plaintext `http://`) or Cloudflare Access service tokens.
- **Bounded catalog & deterministic URIs:** Keep total server catalog well under `mcpfs`'s **64 MiB** / 262,144-node ceiling. Use clean hierarchical resource URIs (`<company>://<domain>/<path>` or `<app>://<resource>/<id>`) and concise, non-colliding snake_case tool names.

## 2. Hierarchical Company → App Mount Topology

- **Global layer (`~/.agents/mcpfs.json`):** Declares shared company-wide MCP servers available in every repo:
  - `omlx-local` (`stdio://` → local oMLX models, `decide_multimodal`, `recommend_model`)
  - `sem` (`stdio://` → `sem mcp` semantic Git & code intelligence)
  - `bench` (`https://bench.<apex>/mcp` when evals are enabled)
- **App layer (`<repo>/.agents/mcpfs.json`):** Each application declares its own domain-specific MCP servers (DB inspection, deployment state, feature flags, domain APIs). App servers compose hierarchically alongside global servers under `<mount>/<server>/tools/`, `<mount>/<server>/resources/`, and `<mount>/<server>/skills/` (with merged top-level `tools/`, `resources/`, `skills/`, and `search`).
- Never bolt app-specific tools onto global company MCP servers; always create a dedicated app-level MCP server declared in `<repo>/.agents/mcpfs.json`.

## 3. How & When Agents Use `mcpfs`

- **Prefer `mcpfs` discovery over dumping giant tool schemas into prompts:**
  1. Discover tools/resources via `<mount>/search --tools '<query>'` or `ls <mount>/<server>/tools`.
  2. Inspect exact JSON schemas via `<mount>/<server>/tools/<tool> --help` before calling.
  3. Read resources and skills as ordinary read-only files (`cat <mount>/resources/...`).
- **Linux sandboxes & parallel workers (`03-parallel-workers.md`):** Mount read-only via `mcpfs-fusefs` (FUSE 3) or `mcpfs-virtiofs` (`mount -t virtiofs -o ro mcpfs /mnt/mcp`). Never mount untrusted third-party MCP servers on the same mountpoint (a slow server stalls catalog discovery for the entire mount).
- **macOS developer hosts:** Because `openai/mcpfs` targets Linux FUSE/virtio-fs, macOS hosts consume the exact same `~/.agents/mcpfs.json` + `<repo>/.agents/mcpfs.json` contracts via direct `stdio`/HTTP MCP bindings locally while Linux VMs/workers mount them via `mcpfs`.
