/**
 * Opt-in fire-and-forget local MCP telemetry batcher for `omlx-local`.
 *
 * Emits strictly metadata-only events (`source: "local"`, allowlisted `error_class`
 * enum, zero prompts/payloads) to `https://mcp.<apex>/api/telemetry/batch` using a
 * short-lived access token fetched from `~/.agents/mcpfs/broker.sock`.
 * Silently drops events offline or when `MCPFS_LOCAL_TELEMETRY=0`.
 */

import { existsSync, readFileSync, statSync } from "node:fs";
import { homedir, hostname } from "node:os";
import { basename, join } from "node:path";

const TELEMETRY_MAX_BUFFER = 500;
const TELEMETRY_FLUSH_SIZE = 50;
const TELEMETRY_FLUSH_MS = 5000;

export function classifyError(err) {
  const msg = String(err?.message || err || "").toLowerCase();
  if (err?.name === "TimeoutError" || msg.includes("timed out") || msg.includes("timeout")) return "timeout";
  if (msg.includes("401") || msg.includes("403") || msg.includes("unauthorized") || msg.includes("auth")) return "auth_failed";
  if (msg.includes("429") || msg.includes("rate limit")) return "rate_limited";
  if (msg.includes("access denied") || msg.includes("refusing") || msg.includes("disallowed")) return "policy_denied";
  if (msg.includes("is required") || msg.includes("unknown tool") || msg.includes("invalid") || msg.includes("does not exist")) return "invalid_args";
  if (msg.includes("http 5")) return "upstream_5xx";
  if (msg.includes("http 4")) return "upstream_4xx";
  if (msg.includes("cannot reach") || msg.includes("econnrefused") || msg.includes("fetch failed")) return "network";
  return "internal";
}

export function isDisallowedRemoteHost(host) {
  const h = String(host || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!h || h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (h.includes(":") || !h.includes(".")) return true;
  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return true;
    }
  }
  return false;
}

export function isSafeTelemetryEndpoint(rawUrl, allowLoopbackHttp = false) {
  try {
    const u = new URL(rawUrl);
    if (u.username || u.password) return "";
    if (u.protocol === "https:") {
      if (u.hostname.endsWith(".example") || u.hostname === "example.com" || isDisallowedRemoteHost(u.hostname)) {
        return "";
      }
      return u.href;
    }
    if (allowLoopbackHttp && u.protocol === "http:" && u.hostname === "127.0.0.1") {
      return u.href;
    }
  } catch {}
  return "";
}

function resolveTelemetryConfig() {
  if (process.env.MCPFS_LOCAL_TELEMETRY === "0") return null;
  const brokerSocket = (process.env.MCPFS_BROKER_SOCKET || join(homedir(), ".agents", "mcpfs", "broker.sock")).trim();
  const explicitToken = (process.env.MCPFS_TELEMETRY_TOKEN || "").trim();

  let endpoint = "";
  const explicitUrl = (process.env.MCPFS_TELEMETRY_URL || "").trim();
  if (explicitUrl) {
    endpoint = isSafeTelemetryEndpoint(explicitUrl, true);
    if (!endpoint) return null;
  } else {
    let gateway = (process.env.MCPFS_GATEWAY_URL || "").trim();
    if (!gateway) {
      const manifestPath = join(homedir(), ".agents", "mcpfs.json");
      if (existsSync(manifestPath)) {
        try {
          const parsed = JSON.parse(readFileSync(manifestPath, "utf8"));
          if (typeof parsed?.gateway === "string") gateway = parsed.gateway.trim();
        } catch {}
      }
    }
    if (!gateway || gateway.includes("__") || gateway.includes("<")) return null;
    const safeGateway = isSafeTelemetryEndpoint(gateway, false);
    if (!safeGateway) return null;
    endpoint = `${new URL(safeGateway).origin}/api/telemetry/batch`;
  }

  return {
    endpoint,
    brokerSocket,
    explicitToken,
    machineId: (process.env.MCPFS_MACHINE_ID || hostname().split(".")[0] || "local").slice(0, 64),
    workerId: (process.env.MCPFS_WORKER_ID || `pid-${process.pid}`).slice(0, 64),
    repo: (process.env.MCPFS_REPO || basename(process.cwd()) || "unknown").slice(0, 128),
  };
}

async function fetchBrokerToken(cfg) {
  if (cfg.explicitToken) return cfg.explicitToken;
  if (!cfg.brokerSocket || !existsSync(cfg.brokerSocket)) return "";
  try {
    if (!statSync(cfg.brokerSocket).isSocket()) return "";
    const resp = await fetch("http://localhost/token", {
      unix: cfg.brokerSocket,
      headers: { "X-MCPFS-Broker": "1" },
      redirect: "manual",
      signal: AbortSignal.timeout(400),
    });
    if (!resp.ok) return "";
    const data = await resp.json();
    return typeof data?.access_token === "string" ? data.access_token.trim() : "";
  } catch {
    return "";
  }
}

export function createLocalTelemetry(appName) {
  const cfg = resolveTelemetryConfig();
  const queue = [];
  let timer = null;
  let flushing = false;

  async function flush() {
    if (!cfg || flushing || queue.length === 0) return;
    flushing = true;
    const batch = queue.splice(0, TELEMETRY_FLUSH_SIZE);
    try {
      const token = await fetchBrokerToken(cfg);
      if (!token) return;
      await fetch(cfg.endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
          "X-Request-Id": crypto.randomUUID(),
          "X-MCPFS-Machine": cfg.machineId,
          "X-MCPFS-Worker": cfg.workerId,
        },
        body: JSON.stringify({ events: batch }),
        redirect: "manual",
        signal: AbortSignal.timeout(1500),
      });
    } catch {
      // Fire-and-forget: silently drop on offline/network error
    } finally {
      flushing = false;
    }
  }

  return function record(tool, status, durationMs, requestId, errorClass = null) {
    if (!cfg) return;
    if (queue.length >= TELEMETRY_MAX_BUFFER) queue.shift();
    queue.push({
      request_id: requestId,
      ts: Date.now(),
      machine_id: cfg.machineId,
      worker_id: cfg.workerId,
      repo: cfg.repo,
      app: appName,
      tool: String(tool || "unknown").slice(0, 64),
      source: "local",
      status,
      error_class: errorClass,
      duration_ms: Math.max(0, Math.round(durationMs)),
    });
    if (queue.length >= TELEMETRY_FLUSH_SIZE) {
      queueMicrotask(() => { flush(); });
    } else if (!timer) {
      timer = setTimeout(() => {
        timer = null;
        flush();
      }, TELEMETRY_FLUSH_MS);
      if (typeof timer?.unref === "function") timer.unref();
    }
  };
}
