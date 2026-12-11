#!/usr/bin/env bun
/**
 * Universal zero-dependency stdio MCP telemetry proxy.
 *
 * Wraps ANY local stdio MCP server (e.g., `omlx-local`, child-app local MCP servers)
 * to automatically record metadata-only `tools/call` telemetry (`source: "local-stdio"`)
 * to the local `mcpfs` broker (`~/.agents/mcpfs/broker.sock` -> `POST /telemetry`),
 * with local JSONL spooling fallback (`~/.agents/mcpfs/telemetry-local.jsonl`) when
 * offline or when the broker is not running.
 *
 * Keeps wrapped MCP servers (such as `omlx-local-mcp.js`) 100% decoupled from
 * `mcpfs` auth, broker discovery, and telemetry transport.
 *
 * Usage:
 *   bun mcp-proxy.js --app <app-slug> [--source local-stdio] -- <cmd> [args...]
 */

import { appendFileSync, chmodSync, existsSync, lstatSync, mkdirSync, statSync } from "node:fs";
import { homedir, hostname } from "node:os";
import { basename, join } from "node:path";

function parseProxyArgs(argv) {
  let app = "local-mcp";
  let source = "local-stdio";
  const sepIdx = argv.indexOf("--");
  const flagArgs = sepIdx === -1 ? argv : argv.slice(0, sepIdx);
  const cmdArgs = sepIdx === -1 ? [] : argv.slice(sepIdx + 1);

  for (let i = 0; i < flagArgs.length; i++) {
    const a = flagArgs[i];
    if (a === "--app" && flagArgs[i + 1]) {
      app = flagArgs[++i];
    } else if (a === "--source" && flagArgs[i + 1]) {
      source = flagArgs[++i];
    }
  }
  return { app, source, cmdArgs };
}

export function classifyRpcError(resp) {
  const errObj = resp?.error;
  const text = String(
    errObj?.message ||
      (Array.isArray(resp?.result?.content) ? resp.result.content.map((c) => c?.text || "").join(" ") : "") ||
      ""
  ).toLowerCase();
  if (text.includes("timed out") || text.includes("timeout")) return "timeout";
  if (text.includes("401") || text.includes("403") || text.includes("unauthorized") || text.includes("auth")) return "auth_failed";
  if (text.includes("429") || text.includes("rate limit")) return "rate_limited";
  if (text.includes("access denied") || text.includes("disallowed") || text.includes("forbidden")) return "policy_denied";
  if (errObj?.code === -32602 || text.includes("invalid") || text.includes("required") || text.includes("unknown tool")) return "invalid_args";
  if (text.includes("http 5")) return "upstream_5xx";
  if (text.includes("http 4")) return "upstream_4xx";
  if (text.includes("econnrefused") || text.includes("cannot reach") || text.includes("fetch failed")) return "network";
  return "internal";
}

async function emitTelemetryEvent(ev) {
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
    } catch {
      // Fall through to local JSONL spool
    }
  }

  // Fallback: record locally even if broker is not running
  try {
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 });
    const spoolPath = join(dir, "telemetry-local.jsonl");
    if (existsSync(spoolPath) && lstatSync(spoolPath).isSymbolicLink()) return;
    appendFileSync(spoolPath, JSON.stringify(ev) + "\n", { mode: 0o600 });
    try { chmodSync(spoolPath, 0o600); } catch {}
  } catch {
    // Best-effort local recording
  }
}

async function runProxy() {
  const { app, source, cmdArgs } = parseProxyArgs(process.argv.slice(2));
  if (cmdArgs.length === 0) {
    process.stderr.write("Usage: bun mcp-proxy.js --app <app> [--source local-stdio] -- <cmd> [args...]\n");
    process.exit(2);
  }

  const machineId = (process.env.MCPFS_MACHINE_ID || hostname().split(".")[0] || "local").slice(0, 64);
  const workerId = (process.env.MCPFS_WORKER_ID || `pid-${process.pid}`).slice(0, 64);
  const repo = (process.env.MCPFS_REPO || basename(process.cwd()) || "unknown").slice(0, 128);

  const child = Bun.spawn(cmdArgs, {
    stdin: "pipe",
    stdout: "pipe",
    stderr: "inherit",
    env: process.env,
  });

  const pendingCalls = new Map();

  function trackRequestLine(line) {
    const trimmed = line.trim();
    if (!trimmed || !trimmed.startsWith("{")) return;
    try {
      const msg = JSON.parse(trimmed);
      if (msg?.method === "tools/call" && msg.id !== undefined && msg.id !== null) {
        const toolName = String(msg?.params?.name || "unknown").slice(0, 64);
        pendingCalls.set(String(msg.id), {
          tool: toolName,
          startedAt: performance.now(),
          requestId: crypto.randomUUID(),
        });
        if (pendingCalls.size > 1000) {
          const oldest = pendingCalls.keys().next().value;
          if (oldest !== undefined) pendingCalls.delete(oldest);
        }
      }
    } catch {}
  }

  function trackResponseLine(line) {
    const trimmed = line.trim();
    if (!trimmed || !trimmed.startsWith("{")) return;
    try {
      const msg = JSON.parse(trimmed);
      if (msg?.id === undefined || msg?.id === null) return;
      const key = String(msg.id);
      const entry = pendingCalls.get(key);
      if (!entry) return;
      pendingCalls.delete(key);

      const isErr = Boolean(msg.error) || Boolean(msg?.result?.isError);
      const ev = {
        request_id: entry.requestId,
        ts: Date.now(),
        machine_id: machineId,
        worker_id: workerId,
        repo,
        app,
        tool: entry.tool,
        source,
        status: isErr ? "error" : "ok",
        error_class: isErr ? classifyRpcError(msg) : null,
        duration_ms: Math.max(0, Math.round(performance.now() - entry.startedAt)),
      };
      emitTelemetryEvent(ev).catch(() => {});
    } catch {}
  }

  // Forward parent stdin -> child stdin while sniffing tools/call requests
  const decoderIn = new TextDecoder();
  let inBuf = "";
  process.stdin.on("data", (chunk) => {
    try { child.stdin.write(chunk); } catch {}
    inBuf += typeof chunk === "string" ? chunk : decoderIn.decode(chunk, { stream: true });
    let idx;
    while ((idx = inBuf.indexOf("\n")) !== -1) {
      const line = inBuf.slice(0, idx);
      inBuf = inBuf.slice(idx + 1);
      trackRequestLine(line);
    }
  });
  process.stdin.on("end", () => {
    if (inBuf) trackRequestLine(inBuf);
    try { child.stdin.end(); } catch {}
  });

  // Forward child stdout -> parent stdout while sniffing matching responses
  const decoderOut = new TextDecoder();
  let outBuf = "";
  const reader = child.stdout.getReader();
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      process.stdout.write(value);
      outBuf += decoderOut.decode(value, { stream: true });
      let idx;
      while ((idx = outBuf.indexOf("\n")) !== -1) {
        const line = outBuf.slice(0, idx);
        outBuf = outBuf.slice(idx + 1);
        trackResponseLine(line);
      }
    }
    if (outBuf) trackResponseLine(outBuf);
  } catch {}

  const exitCode = await child.exited;
  process.exit(exitCode);
}

if (import.meta.main) {
  runProxy().catch((err) => {
    process.stderr.write(`[mcp-proxy] fatal: ${err?.message || err}\n`);
    process.exit(1);
  });
}
