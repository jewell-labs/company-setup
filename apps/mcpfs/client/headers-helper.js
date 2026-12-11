#!/usr/bin/env bun
/**
 * Grok Build & Claude Code `headers_helper` for `[mcp_servers.mcpfs]`.
 *
 * Invoked directly by the harness host runtime (blocked from agent Bash via
 * `.grok/config.toml` `deny = ["Bash(*headers-helper*)"]`).
 *
 * Output contract (single JSON object on stdout):
 *   {
 *     "Authorization": "Bearer mcpfs_at_...",
 *     "X-MCPFS-Machine": "mch_...",
 *     "X-MCPFS-Worker": "...",
 *     "X-MCPFS-Repo": "...",
 *     "X-Request-Id": "..."
 *   }
 */

import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { probeBrokerHealth } from "./broker.js";
import {
  detectRepoSlug,
  getBrokerSocketPath,
  getMcpfsDir,
  getOAuthFilePath,
} from "./common.js";

async function ensureBrokerRunning(dir, socketPath) {
  const healthy = await probeBrokerHealth(socketPath);
  if (healthy?.ok) return true;
  if (!existsSync(getOAuthFilePath(dir))) return false;

  const brokerScript = join(dirname(Bun.fileURLToPath(import.meta.url)), "broker.js");
  const child = Bun.spawn([process.execPath, brokerScript, "--quiet"], {
    stdin: "ignore",
    stdout: "ignore",
    stderr: "ignore",
    detached: true,
    env: {
      ...process.env,
      MCPFS_DIR: dir,
      MCPFS_BROKER_SOCKET: socketPath,
    },
  });
  if (typeof child.unref === "function") child.unref();

  for (let i = 0; i < 30; i++) {
    await Bun.sleep(50);
    const h = await probeBrokerHealth(socketPath);
    if (h?.ok) return true;
  }
  return false;
}

export async function fetchBrokerHeaders({ forceRefresh = false } = {}) {
  const dir = getMcpfsDir();
  const socketPath = getBrokerSocketPath(dir);
  const running = await ensureBrokerRunning(dir, socketPath);
  if (!running) {
    throw new Error("mcpfs not logged in or broker unavailable (run: bun ~/.agents/mcpfs/mcpfs-cli.js login)");
  }

  const endpoint = forceRefresh ? "http://localhost/token/refresh" : "http://localhost/token";
  const resp = await fetch(endpoint, {
    method: forceRefresh ? "POST" : "GET",
    headers: { "X-MCPFS-Broker": "1" },
    unix: socketPath,
    redirect: "manual",
    signal: AbortSignal.timeout(10_000),
  });
  if (!resp.ok) {
    const errBody = await resp.text().catch(() => "");
    throw new Error(`mcpfs broker returned HTTP ${resp.status}: ${errBody.slice(0, 200)}`);
  }
  const data = await resp.json();
  return {
    gateway: data.gateway,
    headers: {
      Authorization: `Bearer ${data.access_token}`,
      "X-MCPFS-Machine": String(data.machine_id || "unknown"),
      "X-MCPFS-Worker": (process.env.MCPFS_WORKER_ID || `ppid-${process.ppid}`).slice(0, 64),
      "X-MCPFS-Repo": detectRepoSlug(process.cwd()),
      "X-Request-Id": crypto.randomUUID(),
    },
  };
}

if (import.meta.main) {
  try {
    const forceRefresh = process.argv.includes("--refresh");
    const { headers } = await fetchBrokerHeaders({ forceRefresh });
    process.stdout.write(JSON.stringify(headers) + "\n");
  } catch (err) {
    process.stderr.write(`[mcpfs headers-helper] ${err?.message || err}\n`);
    process.exit(1);
  }
}
