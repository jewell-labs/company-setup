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

import { chmodSync, existsSync, lstatSync, mkdirSync, rmSync, unlinkSync } from "node:fs";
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
