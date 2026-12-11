#!/usr/bin/env bun
/**
 * Local `mcpfs` Unix socket auth broker (`~/.agents/mcpfs/broker.sock`, mode `0600`).
 *
 * Security & concurrency guarantees:
 *   - Exclusively owns `~/.agents/mcpfs/oauth.json` (`0600`) inside a non-symlinked `0700` dir.
 *   - Single-flight in-memory refresh promise coalescing: 100 concurrent isolated workers hitting
 *     an expired access token trigger EXACTLY 1 OAuth 2.1 refresh call (0 token-family revocations).
 *   - `GET /token` returns ONLY `{ access_token, expires_at, machine_id, gateway }` — NEVER `refresh_token`.
 *   - `POST /token/refresh` forces a single-flight refresh (used by `headers-helper.js` / `stdio-shim.js` on HTTP 401).
 */

import { appendFileSync, chmodSync, existsSync, lstatSync, mkdirSync, renameSync, rmSync, unlinkSync } from "node:fs";
import { hostname } from "node:os";
import { dirname, join } from "node:path";
import {
  emitEvent,
  ensureSafeMcpfsDir,
  getBrokerSocketPath,
  getMcpfsDir,
  isSocketPath,
  readOAuthState,
  validateGatewayUrl,
  writeOAuthStateAtomic,
} from "./common.js";

const EXPIRY_SKEW_MS = 60_000;
const TELEMETRY_MAX_QUEUE = 500;
const TELEMETRY_FLUSH_SIZE = 50;
const TELEMETRY_FLUSH_MS = 3000;
const TELEMETRY_LOCAL_MAX_BYTES = 2 * 1024 * 1024;
const ALLOWED_CLIENT_SOURCES = new Set(["local-stdio", "local-http", "remote-direct"]);
const ALLOWED_ERROR_CLASSES = new Set([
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

function normalizeLocalTelemetryEvent(ev, defaultMachineId) {
  const rawSource = String(ev?.source || "local-stdio").trim().toLowerCase();
  const source = ALLOWED_CLIENT_SOURCES.has(rawSource)
    ? rawSource
    : rawSource === "local"
      ? "local-stdio"
      : "local-stdio";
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

function appendLocalTelemetrySpool(dir, events) {
  if (!events.length) return;
  try {
    const spoolPath = join(dir, "telemetry-local.jsonl");
    if (existsSync(spoolPath)) {
      const st = lstatSync(spoolPath);
      if (st.isSymbolicLink()) return;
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

export function spawnBrokerDetached(dir = getMcpfsDir(), socketPath = getBrokerSocketPath(dir)) {
  const brokerScript = Bun.fileURLToPath(import.meta.url);
  const child = Bun.spawn([process.execPath, brokerScript, "--quiet"], {
    stdin: "ignore",
    stdout: "ignore",
    stderr: "ignore",
    detached: true,
    env: { ...process.env, MCPFS_DIR: dir, MCPFS_BROKER_SOCKET: socketPath },
  });
  if (typeof child.unref === "function") child.unref();
  return child;
}

export async function probeBrokerHealth(socketPath = getBrokerSocketPath()) {
  if (!isSocketPath(socketPath)) return null;
  try {
    const resp = await fetch("http://localhost/health", {
      unix: socketPath,
      headers: { "X-MCPFS-Broker": "1" },
      redirect: "manual",
      signal: AbortSignal.timeout(400),
    });
    if (!resp.ok) return null;
    return await resp.json();
  } catch {
    return null;
  }
}

export async function startBroker({ dir = getMcpfsDir(), socketPath = getBrokerSocketPath(), quiet = false } = {}) {
  ensureSafeMcpfsDir(dir);
  ensureSafeMcpfsDir(dirname(socketPath));

  // If a healthy broker is already listening on this socket, exit cleanly
  const existing = await probeBrokerHealth(socketPath);
  if (existing?.ok) {
    if (!quiet) emitEvent("done", { status: "already_running", pid: existing.pid, socketPath });
    return null;
  }

  // Acquire short startup lock so concurrent auto-spawns converge onto 1 broker
  const lockDir = join(dir, ".broker.start.lock");
  let gotLock = false;
  for (let i = 0; i < 30; i++) {
    try {
      mkdirSync(lockDir, { mode: 0o700 });
      gotLock = true;
      break;
    } catch {
      const healthy = await probeBrokerHealth(socketPath);
      if (healthy?.ok) {
        if (!quiet) emitEvent("done", { status: "already_running", pid: healthy.pid, socketPath });
        return null;
      }
      await Bun.sleep(50);
    }
  }
  if (!gotLock) {
    throw new Error("Timed out acquiring broker startup lock");
  }

  let server;
  try {
    const healthyAgain = await probeBrokerHealth(socketPath);
    if (healthyAgain?.ok) {
      if (!quiet) emitEvent("done", { status: "already_running", pid: healthyAgain.pid, socketPath });
      return null;
    }

    if (existsSync(socketPath)) {
      const lst = lstatSync(socketPath);
      if (lst.isSymbolicLink() || !lst.isSocket()) {
        throw new Error(`Refusing to remove non-socket path at ${socketPath}`);
      }
      unlinkSync(socketPath);
    }

    let inFlightRefresh = null;
    const telemetryQueue = [];
    const recentTelemetry = [];
    let telemetryTimer = null;
    let telemetryFlushing = false;

    async function flushTelemetry() {
      if (telemetryFlushing || telemetryQueue.length === 0 || process.env.MCPFS_LOCAL_TELEMETRY === "0") return;
      telemetryFlushing = true;
      const batch = telemetryQueue.splice(0, TELEMETRY_FLUSH_SIZE);
      try {
        const state = await getValidAccessState(false);
        const gatewayOrigin = validateGatewayUrl(state.gateway, true);
        await fetch(`${gatewayOrigin}/api/telemetry/batch`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${state.access_token}`,
            "X-Request-Id": crypto.randomUUID(),
          },
          body: JSON.stringify({ events: batch }),
          redirect: "manual",
          signal: AbortSignal.timeout(2000),
        });
      } catch {
        // Offline or unauthenticated: local JSONL spool already persisted the events
      } finally {
        telemetryFlushing = false;
      }
    }

    function enqueueTelemetry(rawEvents) {
      let defaultMachineId = hostname().split(".")[0] || "local";
      try {
        const st = readOAuthState(dir);
        if (st?.machine_id) defaultMachineId = st.machine_id;
      } catch {}
      const normalized = rawEvents
        .filter((ev) => ev && typeof ev === "object" && !Array.isArray(ev))
        .slice(0, 100)
        .map((ev) => normalizeLocalTelemetryEvent(ev, defaultMachineId));
      if (normalized.length === 0) return 0;

      appendLocalTelemetrySpool(dir, normalized);
      for (const ev of normalized) {
        recentTelemetry.push(ev);
        if (recentTelemetry.length > 200) recentTelemetry.shift();
        if (telemetryQueue.length >= TELEMETRY_MAX_QUEUE) telemetryQueue.shift();
        telemetryQueue.push(ev);
      }
      if (telemetryQueue.length >= TELEMETRY_FLUSH_SIZE) {
        queueMicrotask(() => { flushTelemetry(); });
      } else if (!telemetryTimer) {
        telemetryTimer = setTimeout(() => {
          telemetryTimer = null;
          flushTelemetry();
        }, TELEMETRY_FLUSH_MS);
        if (typeof telemetryTimer?.unref === "function") telemetryTimer.unref();
      }
      return normalized.length;
    }

    async function doSingleFlightRefresh(force = false) {
      if (inFlightRefresh) return await inFlightRefresh;

      inFlightRefresh = (async () => {
        const state = readOAuthState(dir);
        if (!state || !state.refresh_token || !state.gateway) {
          const err = new Error("Not authenticated — run `bun mcpfs-cli.js login` first");
          err.status = 401;
          throw err;
        }
        const now = Date.now();
        if (!force && state.access_token && Number(state.access_expires_at || 0) - EXPIRY_SKEW_MS > now) {
          return state;
        }

        const gatewayOrigin = validateGatewayUrl(state.gateway, true);
        const resp = await fetch(`${gatewayOrigin}/oauth/token`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Request-Id": crypto.randomUUID(),
          },
          body: JSON.stringify({
            grant_type: "refresh_token",
            refresh_token: state.refresh_token,
          }),
          redirect: "manual",
          signal: AbortSignal.timeout(10_000),
        });

        if (!resp.ok) {
          const err = new Error(`OAuth refresh failed (HTTP ${resp.status}) — re-run login`);
          err.status = 401;
          throw err;
        }

        const data = await resp.json();
        if (!data?.access_token || !data?.refresh_token) {
          const err = new Error("OAuth token endpoint returned incomplete token payload");
          err.status = 502;
          throw err;
        }

        const nextState = {
          gateway: gatewayOrigin,
          machine_id: data.machine_id || state.machine_id,
          machine_name: state.machine_name || "unknown",
          access_token: data.access_token,
          refresh_token: data.refresh_token,
          access_expires_at: Date.now() + (Number(data.expires_in) || 900) * 1000,
          updated_at: Date.now(),
        };
        writeOAuthStateAtomic(nextState, dir);
        return nextState;
      })();

      try {
        return await inFlightRefresh;
      } finally {
        inFlightRefresh = null;
      }
    }

    async function getValidAccessState(forceRefresh = false) {
      const state = readOAuthState(dir);
      if (!state) {
        const err = new Error("Not authenticated — run `bun mcpfs-cli.js login` first");
        err.status = 401;
        throw err;
      }
      const now = Date.now();
      if (!forceRefresh && state.access_token && Number(state.access_expires_at || 0) - EXPIRY_SKEW_MS > now) {
        return state;
      }
      return await doSingleFlightRefresh(forceRefresh);
    }

    server = Bun.serve({
      unix: socketPath,
      async fetch(req) {
        const host = (req.headers.get("host") || "").toLowerCase();
        if (host !== "localhost" || req.headers.get("x-mcpfs-broker") !== "1") {
          return Response.json({ error: "Forbidden broker request" }, { status: 403 });
        }
        const url = new URL(req.url);
        try {
          if (req.method === "GET" && url.pathname === "/health") {
            let state = null;
            try { state = readOAuthState(dir); } catch {}
            return Response.json({
              ok: true,
              pid: process.pid,
              authenticated: Boolean(state?.refresh_token),
              machine_id: state?.machine_id || null,
              gateway: state?.gateway || null,
              expires_in_secs: state?.access_expires_at
                ? Math.max(0, Math.round((state.access_expires_at - Date.now()) / 1000))
                : 0,
            });
          }

          if (req.method === "GET" && url.pathname === "/token") {
            const state = await getValidAccessState(false);
            // NEVER expose refresh_token
            return Response.json({
              access_token: state.access_token,
              expires_at: state.access_expires_at,
              machine_id: state.machine_id,
              machine_name: state.machine_name,
              gateway: state.gateway,
            });
          }

          if (req.method === "POST" && url.pathname === "/token/refresh") {
            const state = await getValidAccessState(true);
            return Response.json({
              access_token: state.access_token,
              expires_at: state.access_expires_at,
              machine_id: state.machine_id,
              machine_name: state.machine_name,
              gateway: state.gateway,
            });
          }

          if (req.method === "POST" && url.pathname === "/telemetry") {
            let body = null;
            try { body = await req.json(); } catch {}
            const list = Array.isArray(body?.events) ? body.events : body && typeof body === "object" ? [body] : [];
            const accepted = enqueueTelemetry(list);
            return Response.json({ ok: true, accepted });
          }

          if (req.method === "GET" && url.pathname === "/telemetry/recent") {
            const limit = Math.max(1, Math.min(200, Number(url.searchParams.get("limit")) || 50));
            return Response.json({ ok: true, events: recentTelemetry.slice(-limit).reverse() });
          }

          if (req.method === "POST" && url.pathname === "/shutdown") {
            queueMicrotask(() => {
              try { server.stop(true); } catch {}
              try { if (isSocketPath(socketPath)) unlinkSync(socketPath); } catch {}
              process.exit(0);
            });
            return Response.json({ ok: true });
          }

          return Response.json({ error: "Not Found" }, { status: 404 });
        } catch (err) {
          return Response.json({ error: err?.message || "Broker error" }, { status: err?.status || 500 });
        }
      },
    });

    chmodSync(socketPath, 0o600);
  } finally {
    try { rmSync(lockDir, { recursive: true, force: true }); } catch {}
  }

  const cleanup = () => {
    try { server.stop(true); } catch {}
    try { if (isSocketPath(socketPath)) unlinkSync(socketPath); } catch {}
    process.exit(0);
  };
  process.on("SIGINT", cleanup);
  process.on("SIGTERM", cleanup);

  if (!quiet) {
    emitEvent("start", { service: "mcpfs-broker", pid: process.pid, socketPath, mode: "0600" });
  }
  return server;
}

if (import.meta.main) {
  const quiet = process.argv.includes("--quiet");
  await startBroker({ quiet });
}
