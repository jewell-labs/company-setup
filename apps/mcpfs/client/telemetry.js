/**
 * Canonical client-side MCP telemetry module for `apps/mcpfs/client/`.
 *
 * Single source of truth used by:
 *   - `broker.js` (`POST /telemetry` ingest + local JSONL spool + gateway batching)
 *   - `mcp-proxy.js` (universal stdio MCP wrapper)
 *   - `.grok/hooks/mcp-telemetry-hook.js` (harness PostToolUse hook for direct remote MCPs)
 *
 * Enforces THREAT-MODEL.md I13 (non-symlinked, invoker-owned `0700` dir, `0600` spool)
 * and metadata-only telemetry (zero prompts, zero tool payloads, allowlisted enums only).
 */

import { appendFileSync, chmodSync, existsSync, lstatSync, readFileSync, renameSync, statSync, unlinkSync } from "node:fs";
import { hostname } from "node:os";
import { join } from "node:path";
import { ensureSafeMcpfsDir, getBrokerSocketPath, getMcpfsDir } from "./common.js";

export const TELEMETRY_LOCAL_MAX_BYTES = 2 * 1024 * 1024;
export const ALLOWED_CLIENT_SOURCES = new Set(["local-stdio", "local-http", "remote-direct"]);
export const ALLOWED_ERROR_CLASSES = new Set([
  "timeout",
  "auth_failed",
  "rate_limited",
  "upstream_5xx",
  "upstream_4xx",
  "invalid_args",
  "network",
  "policy_denied",
  "internal",
]);

export function classifyClientError(input) {
  const msg = String(input?.message || input || "").toLowerCase();
  if (input?.name === "TimeoutError" || msg.includes("timed out") || msg.includes("timeout")) return "timeout";
  if (msg.includes("401") || msg.includes("403") || msg.includes("unauthorized") || msg.includes("auth")) return "auth_failed";
  if (msg.includes("429") || msg.includes("rate limit")) return "rate_limited";
  if (msg.includes("access denied") || msg.includes("refusing") || msg.includes("disallowed") || msg.includes("forbidden")) return "policy_denied";
  if (input?.code === -32602 || msg.includes("is required") || msg.includes("unknown tool") || msg.includes("invalid") || msg.includes("does not exist")) return "invalid_args";
  if (msg.includes("http 5")) return "upstream_5xx";
  if (msg.includes("http 4")) return "upstream_4xx";
  if (msg.includes("cannot reach") || msg.includes("econnrefused") || msg.includes("fetch failed")) return "network";
  return "internal";
}

export function normalizeLocalTelemetryEvent(ev, defaultMachineId = "") {
  const rawSource = String(ev?.source || "local-stdio").trim().toLowerCase();
  const source = ALLOWED_CLIENT_SOURCES.has(rawSource) ? rawSource : "local-stdio";
  const status = ev?.status === "error" ? "error" : "ok";
  const rawErr = String(ev?.error_class || "").trim().toLowerCase();
  const errorClass = status === "error" ? (ALLOWED_ERROR_CLASSES.has(rawErr) ? rawErr : "internal") : null;
  const rawTs = Number(ev?.ts);
  const ts = Number.isFinite(rawTs) && rawTs > 0 ? Math.round(rawTs) : Date.now();
  return {
    request_id: String(ev?.request_id || crypto.randomUUID()).replace(/[^A-Za-z0-9._:-]/g, "").slice(0, 80) || crypto.randomUUID(),
    ts,
    machine_id: String(ev?.machine_id || defaultMachineId || hostname().split(".")[0] || "local").slice(0, 64),
    worker_id: String(ev?.worker_id || "main").slice(0, 64),
    repo: String(ev?.repo || "unknown").slice(0, 128),
    app: String(ev?.app || "unknown").slice(0, 64),
    tool: String(ev?.tool || "unknown").slice(0, 64),
    source,
    status,
    error_class: errorClass,
    duration_ms: Math.max(0, Math.min(3_600_000, Math.round(Number(ev?.duration_ms) || 0))),
  };
}

export function appendLocalTelemetrySpool(dir = getMcpfsDir(), events = []) {
  if (!Array.isArray(events) || events.length === 0) return;
  try {
    ensureSafeMcpfsDir(dir);
    const spoolPath = join(dir, "telemetry-local.jsonl");
    if (existsSync(spoolPath)) {
      const st = lstatSync(spoolPath);
      if (st.isSymbolicLink() || !st.isFile()) return;
      if (st.size > TELEMETRY_LOCAL_MAX_BYTES) {
        try { renameSync(spoolPath, `${spoolPath}.1`); } catch {}
      }
    }
    const payload = events.map((e) => JSON.stringify(e)).join("\n") + "\n";
    appendFileSync(spoolPath, payload, { mode: 0o600 });
    try { chmodSync(spoolPath, 0o600); } catch {}
  } catch {
    // Best-effort local spool
  }
}

export function appendPendingTelemetry(dir = getMcpfsDir(), events = []) {
  if (!Array.isArray(events) || events.length === 0) return;
  try {
    ensureSafeMcpfsDir(dir);
    const pendingPath = join(dir, "telemetry-pending.jsonl");
    if (existsSync(pendingPath)) {
      const st = lstatSync(pendingPath);
      if (st.isSymbolicLink() || !st.isFile()) return;
      if (st.size > TELEMETRY_LOCAL_MAX_BYTES) return;
    }
    const payload = events.map((e) => JSON.stringify(e)).join("\n") + "\n";
    appendFileSync(pendingPath, payload, { mode: 0o600 });
    try { chmodSync(pendingPath, 0o600); } catch {}
  } catch {
    // Best-effort pending spool
  }
}

export function drainPendingTelemetry(dir = getMcpfsDir(), maxEvents = 500) {
  try {
    ensureSafeMcpfsDir(dir);
    const pendingPath = join(dir, "telemetry-pending.jsonl");
    if (!existsSync(pendingPath)) return [];
    const st = lstatSync(pendingPath);
    if (st.isSymbolicLink() || !st.isFile()) return [];
    const raw = readFileSync(pendingPath, "utf8");
    try { unlinkSync(pendingPath); } catch {}
    const events = [];
    for (const line of raw.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          events.push(normalizeLocalTelemetryEvent(parsed));
        }
      } catch {}
    }
    return events.slice(-Math.max(1, maxEvents));
  } catch {
    return [];
  }
}

export async function sendLocalTelemetry(events, { dir = getMcpfsDir(), socketPath = getBrokerSocketPath(dir) } = {}) {
  if (process.env.MCPFS_LOCAL_TELEMETRY === "0") return;
  const list = (Array.isArray(events) ? events : [events])
    .filter((ev) => ev && typeof ev === "object" && !Array.isArray(ev))
    .map((ev) => normalizeLocalTelemetryEvent(ev));
  if (list.length === 0) return;

  if (socketPath && existsSync(socketPath)) {
    try {
      if (statSync(socketPath).isSocket()) {
        const resp = await fetch("http://localhost/telemetry", {
          unix: socketPath,
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-MCPFS-Broker": "1",
          },
          body: JSON.stringify({ events: list }),
          redirect: "manual",
          signal: AbortSignal.timeout(400),
        });
        if (resp.ok) return;
      }
    } catch {
      // Broker unavailable — fall back to local JSONL spool
    }
  }

  appendLocalTelemetrySpool(dir, list);
  appendPendingTelemetry(dir, list);
}
