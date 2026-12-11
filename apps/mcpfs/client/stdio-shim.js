#!/usr/bin/env bun
/**
 * Minimal Bun `stdio` -> Streamable HTTP MCP shim for harnesses lacking native
 * `headers_helper` support (Cursor, Codex, Pi).
 *
 * Fetches short-lived access tokens from `~/.agents/mcpfs/broker.sock`, forwards
 * JSON-RPC 2.0 lines to `POST <gateway>/mcp`, and retries once with a forced
 * single-flight refresh on HTTP 401.
 */

import { resolveGatewayOrigin } from "./common.js";
import { fetchBrokerHeaders } from "./headers-helper.js";

async function forwardJsonRpc(line) {
  let { gateway, headers } = await fetchBrokerHeaders({ forceRefresh: false });
  const origin = gateway || resolveGatewayOrigin();
  const targetUrl = `${origin}/mcp`;

  let resp = await fetch(targetUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: line,
    redirect: "manual",
    signal: AbortSignal.timeout(120_000),
  });

  if (resp.status === 401) {
    ({ gateway, headers } = await fetchBrokerHeaders({ forceRefresh: true }));
    resp = await fetch(`${gateway || origin}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: line,
      redirect: "manual",
      signal: AbortSignal.timeout(120_000),
    });
  }

  if (resp.status === 202) return "";
  if (!resp.ok) {
    const parsed = (() => { try { return JSON.parse(line); } catch { return {}; } })();
    return JSON.stringify({
      jsonrpc: "2.0",
      id: parsed?.id ?? null,
      error: { code: -32000, message: `mcpfs gateway HTTP ${resp.status}` },
    });
  }
  return (await resp.text()).trim();
}

async function main() {
  const decoder = new TextDecoder();
  let buf = "";
  for await (const chunk of Bun.stdin.stream()) {
    buf += decoder.decode(chunk, { stream: true });
    let idx;
    while ((idx = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      try {
        const out = await forwardJsonRpc(line);
        if (out) process.stdout.write(out + "\n");
      } catch (err) {
        const parsed = (() => { try { return JSON.parse(line); } catch { return {}; } })();
        process.stdout.write(
          JSON.stringify({
            jsonrpc: "2.0",
            id: parsed?.id ?? null,
            error: { code: -32000, message: String(err?.message || err) },
          }) + "\n"
        );
      }
    }
  }
}

if (import.meta.main) {
  await main();
}
