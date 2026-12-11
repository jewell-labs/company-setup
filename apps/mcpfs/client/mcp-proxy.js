#!/usr/bin/env bun
/**
 * Universal zero-dependency stdio MCP telemetry proxy.
 *
 * Wraps ANY local stdio MCP server (e.g., `omlx-local`, child-app local MCP servers)
 * to automatically record metadata-only `tools/call` telemetry (`source: "local-stdio"`)
 * via `./telemetry.js` (`broker.sock` `POST /telemetry` + I13 local JSONL spool fallback).
 *
 * Usage:
 *   bun mcp-proxy.js --app <app-slug> [--source local-stdio] -- <cmd> [args...]
 */

import { hostname } from "node:os";
import { basename } from "node:path";
import { classifyClientError, sendLocalTelemetry } from "./telemetry.js";

function parseProxyArgs(argv) {
  let app = "local-mcp";
  let source = "local-stdio";
  const sepIdx = argv.indexOf("--");
  const flagArgs = sepIdx === -1 ? argv : argv.slice(0, sepIdx);
  const cmdArgs = sepIdx === -1 ? [] : argv.slice(sepIdx + 1);

  for (let i = 0; i < flagArgs.length; i++) {
    const a = flagArgs[i];
    if (a === "--app" && flagArgs[i + 1]) app = flagArgs[++i];
    else if (a === "--source" && flagArgs[i + 1]) source = flagArgs[++i];
  }
  return { app, source, cmdArgs };
}

function classifyRpcResponseError(resp) {
  const errObj = resp?.error;
  if (errObj) return classifyClientError(errObj);
  const text = Array.isArray(resp?.result?.content)
    ? resp.result.content.map((c) => c?.text || "").join(" ")
    : "";
  return classifyClientError(text);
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
  const inFlightTelemetry = new Set();

  function trackRequestLine(line) {
    const trimmed = line.trim();
    if (!trimmed || !trimmed.startsWith("{")) return;
    try {
      const msg = JSON.parse(trimmed);
      if (msg?.method === "tools/call" && msg.id !== undefined && msg.id !== null) {
        pendingCalls.set(String(msg.id), {
          tool: String(msg?.params?.name || "unknown").slice(0, 64),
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
      const p = sendLocalTelemetry({
        request_id: entry.requestId,
        ts: Date.now(),
        machine_id: machineId,
        worker_id: workerId,
        repo,
        app,
        tool: entry.tool,
        source,
        status: isErr ? "error" : "ok",
        error_class: isErr ? classifyRpcResponseError(msg) : null,
        duration_ms: Math.max(0, Math.round(performance.now() - entry.startedAt)),
      })
        .catch(() => {})
        .finally(() => { inFlightTelemetry.delete(p); });
      inFlightTelemetry.add(p);
    } catch {}
  }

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
  if (inFlightTelemetry.size > 0) {
    await Promise.race([Promise.allSettled(inFlightTelemetry), Bun.sleep(500)]);
  }
  process.exit(exitCode);
}

if (import.meta.main) {
  runProxy().catch((err) => {
    process.stderr.write(`[mcp-proxy] fatal: ${err?.message || err}\n`);
    process.exit(1);
  });
}
