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

import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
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
import {
  appendLocalTelemetrySpool,
  appendPendingTelemetry,
  drainPendingTelemetry,
  normalizeLocalTelemetryEvent,
} from "./telemetry.js";

const EXPIRY_SKEW_MS = 60_000;
const STALE_LOCK_MS = 10_000;
const TELEMETRY_MAX_QUEUE = 500;
const TELEMETRY_FLUSH_SIZE = 50;
const TELEMETRY_FLUSH_MS = 3000;
const TELEMETRY_RETRY_BACKOFF_MS = 10_000;
const TELEMETRY_MAX_BODY_BYTES = 128 * 1024;

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

function tryClearStaleLock(lockDir) {
  try {
    if (!existsSync(lockDir)) return false;
    const lst = lstatSync(lockDir);
    if (lst.isSymbolicLink() || !lst.isDirectory()) return false;
    const ownerPath = join(lockDir, "owner.json");
    let stale = false;
    if (existsSync(ownerPath)) {
      const ownerLst = lstatSync(ownerPath);
      if (!ownerLst.isSymbolicLink() && ownerLst.isFile()) {
        try {
          const owner = JSON.parse(readFileSync(ownerPath, "utf8"));
          const pid = Number(owner?.pid);
          if (Number.isInteger(pid) && pid > 0) {
            if (isPidAlive(pid)) return false;
            stale = true;
          } else {
            stale = Date.now() - ownerLst.mtimeMs > STALE_LOCK_MS;
          }
        } catch {
          stale = Date.now() - ownerLst.mtimeMs > STALE_LOCK_MS;
        }
      }
    } else {
      stale = Date.now() - lst.mtimeMs > STALE_LOCK_MS;
    }
    if (!stale) return false;
    rmSync(lockDir, { recursive: true, force: true });
    return true;
  } catch {
    return false;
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
      try {
        writeFileSync(
          join(lockDir, "owner.json"),
          JSON.stringify({ pid: process.pid, started_at: Date.now() }),
          { mode: 0o600 },
        );
      } catch {}
      gotLock = true;
      break;
    } catch {
      const healthy = await probeBrokerHealth(socketPath);
      if (healthy?.ok) {
        if (!quiet) emitEvent("done", { status: "already_running", pid: healthy.pid, socketPath });
        return null;
      }
      if (tryClearStaleLock(lockDir)) {
        continue;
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

    function scheduleTelemetryFlush(delayMs = TELEMETRY_FLUSH_MS) {
      if (telemetryTimer || telemetryQueue.length === 0 || process.env.MCPFS_LOCAL_TELEMETRY === "0") return;
      telemetryTimer = setTimeout(() => {
        telemetryTimer = null;
        flushTelemetry();
      }, delayMs);
      if (typeof telemetryTimer?.unref === "function") telemetryTimer.unref();
    }

    function requeueTelemetryBatch(batch) {
      if (!Array.isArray(batch) || batch.length === 0) return;
      const room = Math.max(0, TELEMETRY_MAX_QUEUE - telemetryQueue.length);
      if (room > 0) {
        telemetryQueue.unshift(...batch.slice(-room));
      }
    }

    async function postTelemetryBatch(gatewayOrigin, accessToken, batch) {
      return await fetch(`${gatewayOrigin}/api/telemetry/batch`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${accessToken}`,
          "X-Request-Id": crypto.randomUUID(),
        },
        body: JSON.stringify({ events: batch }),
        redirect: "manual",
        signal: AbortSignal.timeout(2000),
      });
    }

    async function flushTelemetry() {
      if (telemetryFlushing || telemetryQueue.length === 0 || process.env.MCPFS_LOCAL_TELEMETRY === "0") return;
      telemetryFlushing = true;
      const batch = telemetryQueue.splice(0, TELEMETRY_FLUSH_SIZE);
      let delivered = false;
      try {
        let state = await getValidAccessState(false);
        let gatewayOrigin = validateGatewayUrl(state.gateway, true);
        let resp = await postTelemetryBatch(gatewayOrigin, state.access_token, batch);
        if (resp.status === 401) {
          state = await getValidAccessState(true);
          gatewayOrigin = validateGatewayUrl(state.gateway, true);
          resp = await postTelemetryBatch(gatewayOrigin, state.access_token, batch);
        }
        if (resp.ok) {
          delivered = true;
        } else {
          requeueTelemetryBatch(batch);
        }
      } catch {
        // Offline or unauthenticated: re-queue with backoff for later replay
        requeueTelemetryBatch(batch);
      } finally {
        telemetryFlushing = false;
        if (telemetryQueue.length > 0) {
          if (delivered && telemetryQueue.length >= TELEMETRY_FLUSH_SIZE) {
            queueMicrotask(() => { flushTelemetry(); });
          } else {
            scheduleTelemetryFlush(delivered ? TELEMETRY_FLUSH_MS : TELEMETRY_RETRY_BACKOFF_MS);
          }
        }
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
      } else {
        scheduleTelemetryFlush(TELEMETRY_FLUSH_MS);
      }
      return normalized.length;
    }

    // Replay any telemetry events spooled while the broker was unavailable
    const pendingOnBoot = drainPendingTelemetry(dir, TELEMETRY_MAX_QUEUE);
    if (pendingOnBoot.length > 0) {
      for (const ev of pendingOnBoot) {
        if (telemetryQueue.length >= TELEMETRY_MAX_QUEUE) telemetryQueue.shift();
        telemetryQueue.push(ev);
      }
      scheduleTelemetryFlush(500);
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
            const rawText = await req.text();
            if (Buffer.byteLength(rawText, "utf8") > TELEMETRY_MAX_BODY_BYTES) {
              return Response.json({ error: "Payload too large" }, { status: 413 });
            }
            let body = null;
            try { body = JSON.parse(rawText); } catch {}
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
              if (telemetryQueue.length > 0) {
                appendPendingTelemetry(dir, telemetryQueue.splice(0));
              }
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
    if (telemetryQueue.length > 0) {
      appendPendingTelemetry(dir, telemetryQueue.splice(0));
    }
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
