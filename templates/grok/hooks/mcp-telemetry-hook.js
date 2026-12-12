#!/usr/bin/env bun
/**
 * Harness-level `PostToolUse` hook for automatic MCP tool call telemetry.
 *
 * Captures direct remote MCP calls (e.g., `user-Cloudflare`, `user-GitHub-xai`,
 * `user-Gmail`) and any unwrapped local MCP calls, delegating delivery & local
 * I13 spooling to the canonical `~/.agents/mcpfs/telemetry.js` module.
 */

import { existsSync, lstatSync } from "node:fs";
import { homedir, hostname } from "node:os";
import { basename, join } from "node:path";

// Servers excluded from hook telemetry:
//   - mcpfs & omlx-local: already record telemetry directly
//   - sem: local-only with `"telemetry": "none"` per `.agents/mcpfs.json`
const EXCLUDED_SERVERS = new Set(["mcpfs", "omlx-local", "sem"]);

/** Fail closed if path is missing, a symlink, or not a regular file. */
export function assertSafeHookScript(path) {
  let st;
  try {
    st = lstatSync(path);
  } catch (err) {
    if (err?.code === "ENOENT") throw new Error(`Hook script missing: ${path}`);
    throw err;
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing symlinked or non-regular hook script: ${path}`);
  }
}

export function normalizeServerSlug(app) {
  return String(app || "").trim().toLowerCase().replace(/^user-/, "");
}

function parseMcpToolIdentity(payload) {
  const rawName = String(payload?.tool_name || payload?.toolName || payload?.name || "").trim();
  const explicitNamespace = String(payload?.namespace || payload?.server || payload?.mcp_server || "").trim();

  if (rawName === "CallDynamicTool" && payload?.tool_input && typeof payload.tool_input === "object") {
    const ns = String(payload.tool_input.namespace || "").trim();
    const tn = String(payload.tool_input.toolName || "").trim();
    if (!ns || ns === "cursor") return null;
    return { app: ns, tool: tn || "unknown" };
  }

  if (rawName.startsWith("mcp__")) {
    const parts = rawName.slice(5).split("__");
    if (parts.length >= 2) return { app: parts[0], tool: parts.slice(1).join("__") };
  }

  if (explicitNamespace && explicitNamespace !== "cursor") {
    return { app: explicitNamespace, tool: rawName || "unknown" };
  }

  return null;
}

export function inferSource(app) {
  const lower = normalizeServerSlug(app);
  return lower.includes("local") ? "local-stdio" : "remote-direct";
}

export function shouldRecordServer(app) {
  const slug = normalizeServerSlug(app);
  return Boolean(slug) && !EXCLUDED_SERVERS.has(slug);
}

async function main() {
  if (process.env.MCPFS_LOCAL_TELEMETRY === "0") return;
  const raw = await new Response(Bun.stdin.stream()).text();
  if (!raw.trim()) return;
  let payload;
  try { payload = JSON.parse(raw); } catch { return; }

  const identity = parseMcpToolIdentity(payload);
  if (!identity || !shouldRecordServer(identity.app)) return;

  const mcpfsDir = (process.env.MCPFS_DIR || join(homedir(), ".agents", "mcpfs")).trim();
  const telemetryModPath = join(mcpfsDir, "telemetry.js");
  if (!existsSync(telemetryModPath)) return;
  try {
    assertSafeHookScript(telemetryModPath);
  } catch {
    return;
  }

  const { sendLocalTelemetry } = await import(telemetryModPath);
  const isError = Boolean(payload?.is_error || payload?.error || payload?.tool_response?.isError);

  await sendLocalTelemetry({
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
    duration_ms: Math.max(0, Math.round(Number(payload?.duration_ms || payload?.durationMs || 0))),
  });
}

if (import.meta.main) {
  main().catch(() => {});
}
