#!/usr/bin/env bun
/**
 * Harness-level `PostToolUse` hook for automatic MCP tool call telemetry.
 *
 * Captures direct remote MCP calls (e.g., `user-Cloudflare`, `user-GitHub-xai`,
 * `user-Gmail`, etc.) and any unwrapped local MCP calls, emitting metadata-only
 * events (`source: "remote-direct"` or `"local-stdio"`) to `~/.agents/mcpfs/broker.sock`
 * (`POST /telemetry`) with local JSONL spooling fallback (`~/.agents/mcpfs/telemetry-local.jsonl`).
 *
 * Skips:
 *   - Non-MCP built-in harness tools (`Read`, `Write`, `Shell`, `Grep`, `Glob`, etc.)
 *   - `mcpfs` and `omlx-local` (already recorded with exact latency by gateway / mcp-proxy)
 */

import { appendFileSync, chmodSync, existsSync, lstatSync, mkdirSync, statSync } from "node:fs";
import { homedir, hostname } from "node:os";
import { basename, join } from "node:path";

const ALREADY_RECORDED_SERVERS = new Set(["mcpfs", "omlx-local"]);

function parseMcpToolIdentity(payload) {
  const rawName = String(payload?.tool_name || payload?.toolName || payload?.name || "").trim();
  const explicitNamespace = String(payload?.namespace || payload?.server || payload?.mcp_server || "").trim();

  // Case 1: CallDynamicTool wrapper or explicit MCP namespace
  if (rawName === "CallDynamicTool" && payload?.tool_input && typeof payload.tool_input === "object") {
    const ns = String(payload.tool_input.namespace || "").trim();
    const tn = String(payload.tool_input.toolName || "").trim();
    if (!ns || ns === "cursor") return null;
    return { app: ns, tool: tn || "unknown" };
  }

  // Case 2: mcp__<server>__<tool> convention (Claude Code / Cursor / Grok Build)
  if (rawName.startsWith("mcp__")) {
    const parts = rawName.slice(5).split("__");
    if (parts.length >= 2) {
      return { app: parts[0], tool: parts.slice(1).join("__") };
    }
  }

  // Case 3: explicit namespace + tool name
  if (explicitNamespace && explicitNamespace !== "cursor") {
    return { app: explicitNamespace, tool: rawName || "unknown" };
  }

  return null;
}

function inferSource(app) {
  const lower = app.toLowerCase();
  if (lower.includes("local") || lower === "sem") return "local-stdio";
  return "remote-direct";
}

async function emitEvent(ev) {
  if (process.env.MCPFS_LOCAL_TELEMETRY === "0") return;
  const dir = (process.env.MCPFS_DIR || join(homedir(), ".agents", "mcpfs")).trim();
  const socketPath = (process.env.MCPFS_BROKER_SOCKET || join(dir, "broker.sock")).trim();

  if (existsSync(socketPath)) {
    try {
      if (statSync(socketPath).isSocket()) {
        const resp = await fetch("http://localhost/telemetry", {
          unix: socketPath,
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-MCPFS-Broker": "1",
          },
          body: JSON.stringify({ events: [ev] }),
          redirect: "manual",
          signal: AbortSignal.timeout(400),
        });
        if (resp.ok) return;
      }
    } catch {}
  }

  try {
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 });
    const spoolPath = join(dir, "telemetry-local.jsonl");
    if (existsSync(spoolPath) && lstatSync(spoolPath).isSymbolicLink()) return;
    appendFileSync(spoolPath, JSON.stringify(ev) + "\n", { mode: 0o600 });
    try { chmodSync(spoolPath, 0o600); } catch {}
  } catch {}
}

async function main() {
  const raw = await new Response(Bun.stdin.stream()).text();
  if (!raw.trim()) return;
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    return;
  }

  const identity = parseMcpToolIdentity(payload);
  if (!identity) return;
  if (ALREADY_RECORDED_SERVERS.has(identity.app.toLowerCase())) return;

  const isError = Boolean(payload?.is_error || payload?.error || payload?.tool_response?.isError);
  const durationMs = Math.max(0, Math.round(Number(payload?.duration_ms || payload?.durationMs || 0)));

  const ev = {
    request_id: crypto.randomUUID(),
    ts: Date.now(),
    machine_id: (process.env.MCPFS_MACHINE_ID || hostname().split(".")[0] || "local").slice(0, 64),
    worker_id: (process.env.MCPFS_WORKER_ID || `session-${process.ppid}`).slice(0, 64),
    repo: (process.env.MCPFS_REPO || basename(payload?.cwd || process.cwd()) || "unknown").slice(0, 128),
    app: identity.app.slice(0, 64),
    tool: identity.tool.slice(0, 64),
    source: inferSource(identity.app),
    status: isError ? "error" : "ok",
    error_class: isError ? "internal" : null,
    duration_ms: durationMs,
  };

  await emitEvent(ev);
}

main().catch(() => {});
