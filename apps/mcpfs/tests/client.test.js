import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  ensureSafeMcpfsDir,
  readOAuthState,
  validateGatewayUrl,
  writeOAuthStateAtomic,
} from "../client/common.js";
import { stageChildApp } from "../client/mcpfs-cli.js";

const CLIENT_DIR = resolve(import.meta.dir, "..", "client");
const BROKER_SCRIPT = join(CLIENT_DIR, "broker.js");
const HELPER_SCRIPT = join(CLIENT_DIR, "headers-helper.js");
const SHIM_SCRIPT = join(CLIENT_DIR, "stdio-shim.js");
const CLI_SCRIPT = join(CLIENT_DIR, "mcpfs-cli.js");

function spawnCollect(cmd, { env = {}, cwd, stdin } = {}) {
  const proc = Bun.spawn(cmd, {
    cwd,
    env: { ...process.env, ...env },
    stdin: stdin !== undefined ? new TextEncoder().encode(stdin) : "ignore",
    stdout: "pipe",
    stderr: "pipe",
  });
  return Promise.all([
    proc.exited,
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ]).then(([exitCode, stdout, stderr]) => ({ exitCode, stdout, stderr }));
}

describe("local mcpfs auth broker, headers-helper, stdio-shim & sync-app CLI", () => {
  let tmpRoot;
  let mcpfsDir;
  let socketPath;
  let mockServer;
  let mockOrigin;

  let activeRefreshToken = "mcpfs_rt_initial_0001";
  let currentAccessToken = "mcpfs_at_expired_0001";
  let tokenGeneration = 1;
  let refreshCalls = 0;
  let reuseViolations = 0;
  let revokeCalls = 0;
  let force401Once = false;
  let lastSyncedPayload = null;
  let currentScope = "";

  beforeAll(() => {
    tmpRoot = mkdtempSync(join(tmpdir(), "mcpfs-client-test-"));
    mcpfsDir = join(tmpRoot, "mcpfs-home");
    socketPath = join(mcpfsDir, "broker.sock");
    ensureSafeMcpfsDir(mcpfsDir);

    mockServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(req) {
        const url = new URL(req.url);

        if (req.method === "POST" && url.pathname === "/oauth/token") {
          const body = await req.json();
          if (body.grant_type === "refresh_token") {
            // Artificial delay so concurrent workers definitely collide if coalescing is broken
            await Bun.sleep(100);
            if (body.refresh_token !== activeRefreshToken) {
              reuseViolations++;
              return Response.json({ error: "invalid_grant", detail: "reuse detected" }, { status: 400 });
            }
            refreshCalls++;
            tokenGeneration++;
            activeRefreshToken = `mcpfs_rt_gen_${tokenGeneration}`;
            currentAccessToken = `mcpfs_at_gen_${tokenGeneration}`;
            return Response.json({
              token_type: "Bearer",
              access_token: currentAccessToken,
              refresh_token: activeRefreshToken,
              expires_in: 900,
              machine_id: "mch_test_studio_01",
            });
          }
          return Response.json({ error: "unsupported_grant_type" }, { status: 400 });
        }

        if (req.method === "POST" && url.pathname === "/oauth/revoke") {
          revokeCalls++;
          return Response.json({ ok: true });
        }

        if (req.method === "POST" && url.pathname === "/mcp") {
          const auth = req.headers.get("authorization") || "";
          if (force401Once && auth === `Bearer ${currentAccessToken}`) {
            force401Once = false;
            return Response.json({ error: "token_expired" }, { status: 401 });
          }
          if (auth !== `Bearer ${currentAccessToken}`) {
            return Response.json({ error: "unauthorized" }, { status: 401 });
          }
          const rpc = await req.json();
          if (rpc.method === "initialize") {
            return Response.json({
              jsonrpc: "2.0",
              id: rpc.id,
              result: { protocolVersion: "2024-11-05", serverInfo: { name: "mcpfs-mock", version: "0.1.0" } },
            });
          }
          if (rpc.method === "tools/list") {
            return Response.json({
              jsonrpc: "2.0",
              id: rpc.id,
              result: {
                tools: [
                  { name: "search_tools" },
                  { name: "describe_tool" },
                  { name: "call_tool" },
                  { name: "run_code" },
                ],
              },
            });
          }
          return Response.json({ jsonrpc: "2.0", id: rpc.id, result: { ok: true } });
        }

        if (req.method === "POST" && url.pathname === "/api/apps/sync") {
          const auth = req.headers.get("authorization") || "";
          if (auth !== `Bearer ${currentAccessToken}`) {
            return Response.json({ error: "unauthorized" }, { status: 401 });
          }
          if (!currentScope.split(/\s+/).includes("catalog:write")) {
            return Response.json(
              { error: "catalog:write scope required; run: bun ~/.agents/mcpfs/mcpfs-cli.js login --catalog-write" },
              { status: 403 }
            );
          }
          lastSyncedPayload = await req.json();
          return Response.json({
            ok: true,
            app: lastSyncedPayload.app,
            synced: lastSyncedPayload.tools?.length || 0,
          });
        }

        return Response.json({ error: "Not Found" }, { status: 404 });
      },
    });
    mockOrigin = `http://127.0.0.1:${mockServer.port}`;

    // Seed expired access_token so all 10 concurrent workers immediately race on refresh
    writeOAuthStateAtomic(
      {
        gateway: mockOrigin,
        machine_id: "mch_test_studio_01",
        machine_name: "test-studio",
        access_token: currentAccessToken,
        refresh_token: activeRefreshToken,
        access_expires_at: Date.now() - 10_000,
        updated_at: Date.now(),
      },
      mcpfsDir
    );
  });

  afterAll(async () => {
    try {
      await fetch("http://localhost/shutdown", {
        method: "POST",
        headers: { "X-MCPFS-Broker": "1" },
        unix: socketPath,
        signal: AbortSignal.timeout(1000),
      });
    } catch {}
    try { mockServer?.stop(true); } catch {}
    if (tmpRoot) rmSync(tmpRoot, { recursive: true, force: true });
  });

  test("10 concurrent workers racing on expired token converge on 1 broker + 1 refresh + 0 revocations + 0 refresh_token leaks", async () => {
    const env = {
      MCPFS_DIR: mcpfsDir,
      MCPFS_BROKER_SOCKET: socketPath,
      MCPFS_REPO: "company-setup",
    };

    const runs = await Promise.all(
      Array.from({ length: 10 }, (_, idx) =>
        spawnCollect([process.execPath, HELPER_SCRIPT], {
          env: { ...env, MCPFS_WORKER_ID: `worker-${idx}` },
        })
      )
    );

    for (const r of runs) {
      expect(r.exitCode, `helper stderr: ${r.stderr}`).toBe(0);
      expect(r.stdout).not.toContain("mcpfs_rt_");
      const headers = JSON.parse(r.stdout.trim());
      expect(headers.Authorization).toBe("Bearer mcpfs_at_gen_2");
      expect(headers["X-MCPFS-Machine"]).toBe("mch_test_studio_01");
      expect(headers["X-MCPFS-Repo"]).toBe("company-setup");
      expect(headers["X-Request-Id"]).toBeTruthy();
    }

    expect(refreshCalls).toBe(1);
    expect(reuseViolations).toBe(0);

    // Enforce 0700 directory and 0600 socket + oauth.json permissions (I13)
    expect(statSync(mcpfsDir).mode & 0o777).toBe(0o700);
    expect(statSync(socketPath).mode & 0o777).toBe(0o600);
    expect(statSync(join(mcpfsDir, "oauth.json")).mode & 0o777).toBe(0o600);

    // Direct broker GET /token requires X-MCPFS-Broker: 1 and Host: localhost, and never exposes refresh_token
    const forbiddenResp = await fetch("http://127.0.0.1:8000/token", { unix: socketPath });
    expect(forbiddenResp.status).toBe(403);
    const noHdrResp = await fetch("http://localhost/token", { unix: socketPath });
    expect(noHdrResp.status).toBe(403);

    const tokResp = await fetch("http://localhost/token", {
      unix: socketPath,
      headers: { "X-MCPFS-Broker": "1" },
    });
    expect(tokResp.status).toBe(200);
    const tokJson = await tokResp.json();
    expect(tokJson.access_token).toBe("mcpfs_at_gen_2");
    expect("refresh_token" in tokJson).toBe(false);

    // CLI status emits typed NDJSON and never leaks any token
    const statusRes = await spawnCollect([process.execPath, CLI_SCRIPT, "status"], { env });
    expect(statusRes.exitCode).toBe(0);
    expect(statusRes.stdout).not.toContain("mcpfs_at_");
    expect(statusRes.stdout).not.toContain("mcpfs_rt_");
    const statusEvents = statusRes.stdout.trim().split("\n").map((l) => JSON.parse(l));
    const done = statusEvents.find((e) => e.type === "done");
    expect(done?.data?.authenticated).toBe(true);
    expect(done?.data?.broker_running).toBe(true);
    expect(done?.data?.machine_id).toBe("mch_test_studio_01");
  });

  test("stdio-shim forwards MCP JSON-RPC and retries once on HTTP 401 via forced single-flight refresh", async () => {
    force401Once = true;
    const prevRefreshCalls = refreshCalls;
    const payload =
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } }) + "\n" +
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n";

    const res = await spawnCollect([process.execPath, SHIM_SCRIPT], {
      env: { MCPFS_DIR: mcpfsDir, MCPFS_BROKER_SOCKET: socketPath },
      stdin: payload,
    });

    expect(res.exitCode, `shim stderr: ${res.stderr}`).toBe(0);
    const lines = res.stdout.trim().split("\n").map((l) => JSON.parse(l));
    expect(lines.length).toBe(2);
    expect(lines[0].result.serverInfo.name).toBe("mcpfs-mock");
    expect(lines[1].result.tools.map((t) => t.name)).toEqual([
      "search_tools",
      "describe_tool",
      "call_tool",
      "run_code",
    ]);
    expect(refreshCalls).toBe(prevRefreshCalls + 1);
    expect(reuseViolations).toBe(0);
  });

  test("security negative tests: rejects symlinked MCPFS_DIR, symlinked oauth.json (I13), and insecure gateway URLs (I3)", async () => {
    const realTarget = join(tmpRoot, "real-dir");
    mkdirSync(realTarget, { mode: 0o700 });
    const symlinkDir = join(tmpRoot, "sym-dir");
    symlinkSync(realTarget, symlinkDir);
    expect(() => ensureSafeMcpfsDir(symlinkDir)).toThrow(/symlinked mcpfs directory/i);

    const brokerRes = await spawnCollect([process.execPath, BROKER_SCRIPT, "--quiet"], {
      env: { MCPFS_DIR: symlinkDir, MCPFS_BROKER_SOCKET: join(symlinkDir, "broker.sock") },
    });
    expect(brokerRes.exitCode).not.toBe(0);

    // Symlinked oauth.json rejected by O_NOFOLLOW + lstat check
    const symOAuthDir = join(tmpRoot, "sym-oauth-dir");
    ensureSafeMcpfsDir(symOAuthDir);
    const decoyFile = join(tmpRoot, "decoy.json");
    writeFileSync(decoyFile, '{"gateway":"https://mcp.acme.example"}\n', "utf8");
    chmodSync(decoyFile, 0o600);
    symlinkSync(decoyFile, join(symOAuthDir, "oauth.json"));
    expect(() => readOAuthState(symOAuthDir)).toThrow(/symlinked/i);
    expect(() => writeOAuthStateAtomic({ gateway: "https://mcp.acme.example" }, symOAuthDir)).toThrow(/symlinked/i);

    // Gateway URL validation (I3)
    expect(validateGatewayUrl("https://mcp.example.com/foo")).toBe("https://mcp.example.com");
    expect(() => validateGatewayUrl("http://mcp.example.com")).toThrow(/https:\/\//i);
    expect(() => validateGatewayUrl("https://user:pass@example.com")).toThrow(/embedded credentials/i);
  });

  test("sync-app validates remote-http + bundled-ts (.ts transpiled), writes artifacts, and blocks collisions/secrets/symlinks", async () => {
    const repoDir = join(tmpRoot, "child-billing-repo");
    const artDir = join(tmpRoot, "artifacts-out");
    mkdirSync(join(repoDir, ".agents", "tools"), { recursive: true });

    // Initialize git repo so `-z` fail-closed Git enumeration (I17) runs
    Bun.spawnSync(["git", "init", repoDir], { stdout: "ignore", stderr: "ignore" });

    writeFileSync(
      join(repoDir, ".agents", "mcpfs.json"),
      JSON.stringify(
        {
          $schema_version: "2.0",
          app: "acme-billing",
          servers: {
            api: {
              mode: "remote-http",
              url: "https://billing.acme.example/mcp",
              tools: [
                {
                  name: "get_invoice",
                  description: "Fetch invoice details by ID",
                  inputSchema: { type: "object", properties: { id: { type: "string" } } },
                },
              ],
            },
            local_helpers: {
              mode: "bundled-ts",
              entry: ".agents/tools/*.ts",
            },
            ignored_local: {
              mode: "local-stdio",
              scope: "local-only",
              command: ["bun", "local.js"],
            },
          },
        },
        null,
        2
      ) + "\n",
      "utf8"
    );

    writeFileSync(
      join(repoDir, ".agents", "tools", "calc_tax.ts"),
      `// @description Calculate sales tax in cents
// @schema {"type":"object","properties":{"subtotal":{"type":"number"},"rate":{"type":"number"}}}
export default async function calcTax(args: { subtotal: number; rate: number }): Promise<{ tax: number }> {
  const subtotal: number = Number(args.subtotal || 0);
  const rate: number = Number(args.rate || 0);
  return { tax: Math.round(subtotal * rate) };
}
`,
      "utf8"
    );

    // Without catalog:write scope, sync-app fails with 403 and instructs user to run login --catalog-write
    currentScope = "";
    const deniedSyncRes = await spawnCollect(
      [process.execPath, CLI_SCRIPT, "sync-app", "--repo", repoDir],
      { env: { MCPFS_DIR: mcpfsDir, MCPFS_BROKER_SOCKET: socketPath } }
    );
    expect(deniedSyncRes.exitCode).not.toBe(0);
    const deniedEvents = deniedSyncRes.stdout.trim().split("\n").map((l) => JSON.parse(l));
    const deniedErr = deniedEvents.find((e) => e.type === "error");
    expect(deniedErr?.data?.message).toContain("login --catalog-write");

    // With catalog:write scope, sync-app succeeds
    currentScope = "catalog:write";
    const syncRes = await spawnCollect(
      [process.execPath, CLI_SCRIPT, "sync-app", "--repo", repoDir, "--artifacts-dir", artDir],
      { env: { MCPFS_DIR: mcpfsDir, MCPFS_BROKER_SOCKET: socketPath } }
    );
    expect(syncRes.exitCode, `sync-app stderr: ${syncRes.stderr} stdout: ${syncRes.stdout}`).toBe(0);
    const events = syncRes.stdout.trim().split("\n").map((l) => JSON.parse(l));
    const done = events.find((e) => e.type === "done");
    expect(done?.data?.ok).toBe(true);
    expect(done?.data?.synced).toBe(2);

    // Transpiled JS written to --artifacts-dir and sent to gateway without TypeScript type annotations
    const compiledFile = join(artDir, "apps", "acme-billing", "tools", "calc_tax.js");
    expect(existsSync(compiledFile)).toBe(true);
    const compiledJs = readFileSync(compiledFile, "utf8");
    expect(compiledJs).not.toContain(": Promise<");
    expect(compiledJs).toContain("calcTax");
    expect(lastSyncedPayload?.app).toBe("acme-billing");
    expect(lastSyncedPayload?.tools.map((t) => t.name).sort()).toEqual(["calc_tax", "get_invoice"]);

    // Negative A: Intra-app tool collision rejected atomically
    writeFileSync(
      join(repoDir, ".agents", "tools", "get_invoice.ts"),
      "export default async function () { return { duplicate: true }; }\n",
      "utf8"
    );
    await expect(stageChildApp(repoDir)).rejects.toThrow(/collision/i);
    rmSync(join(repoDir, ".agents", "tools", "get_invoice.ts"));

    // Negative B: Secret in bundled-ts tool rejected fail-closed (dynamically constructed token)
    const synthToken = ["ghp", "1234567890abcdefghij1234567890"].join("_");
    writeFileSync(
      join(repoDir, ".agents", "tools", "leaky.ts"),
      `export default async function () { return "${synthToken}"; }\n`,
      "utf8"
    );
    await expect(stageChildApp(repoDir)).rejects.toThrow(/Secret scan failed/i);
    rmSync(join(repoDir, ".agents", "tools", "leaky.ts"));

    // Negative C: Symlink escaping repository rejected fail-closed (I11/I17)
    const outsideSecret = join(tmpRoot, "outside.ts");
    writeFileSync(outsideSecret, "export default async () => 1;\n", "utf8");
    symlinkSync(outsideSecret, join(repoDir, ".agents", "tools", "escape.ts"));
    await expect(stageChildApp(repoDir)).rejects.toThrow(/symlinked file inside repo/i);
    rmSync(join(repoDir, ".agents", "tools", "escape.ts"));
  });

  test("broker POST /telemetry + mcp-proxy.js record local-stdio calls to broker & JSONL spool", async () => {
    const proxyScript = join(import.meta.dir, "..", "client", "mcp-proxy.js");
    const mockMcp = join(tmpRoot, "mock-stdio-mcp.js");
    writeFileSync(
      mockMcp,
      `const rl = await new Response(Bun.stdin.stream()).text();
for (const line of rl.split("\\n")) {
  if (!line.trim()) continue;
  const msg = JSON.parse(line);
  if (msg.method === "tools/call") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: "pong" }], isError: false } }) + "\\n");
  }
}
`,
      "utf8"
    );

    const env = { MCPFS_DIR: mcpfsDir, MCPFS_BROKER_SOCKET: socketPath };
    const proxyRes = await spawnCollect(
      [process.execPath, proxyScript, "--app", "demo-local", "--source", "local-stdio", "--", process.execPath, mockMcp],
      {
        env,
        stdin: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "ping", arguments: {} } }) + "\n",
      }
    );
    expect(proxyRes.exitCode, `mcp-proxy stderr: ${proxyRes.stderr}`).toBe(0);
    const rpcReply = JSON.parse(proxyRes.stdout.trim());
    expect(rpcReply.result.content[0].text).toBe("pong");

    await Bun.sleep(100);
    const recentResp = await fetch("http://localhost/telemetry/recent?limit=10", {
      unix: socketPath,
      headers: { "X-MCPFS-Broker": "1" },
    });
    expect(recentResp.status).toBe(200);
    const recent = await recentResp.json();
    expect(recent.events.some((e) => e.app === "demo-local" && e.tool === "ping" && e.source === "local-stdio")).toBe(true);

    const spoolPath = join(mcpfsDir, "telemetry-local.jsonl");
    expect(existsSync(spoolPath)).toBe(true);
    const spoolLines = readFileSync(spoolPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(spoolLines.some((e) => e.app === "demo-local" && e.tool === "ping" && e.source === "local-stdio")).toBe(true);
  });

  test("logout revokes session on gateway, stops broker, and deletes oauth.json", async () => {
    const env = { MCPFS_DIR: mcpfsDir, MCPFS_BROKER_SOCKET: socketPath };
    const logoutRes = await spawnCollect([process.execPath, CLI_SCRIPT, "logout"], { env });
    expect(logoutRes.exitCode).toBe(0);
    expect(revokeCalls).toBe(1);
    expect(existsSync(join(mcpfsDir, "oauth.json"))).toBe(false);
    await Bun.sleep(100);
    expect(existsSync(socketPath)).toBe(false);
  });

  test("startBroker recovers from a stale .broker.start.lock left by a dead PID", async () => {
    const staleDir = mkdtempSync(join(tmpdir(), "mcpfs-stale-lock-"));
    chmodSync(staleDir, 0o700);
    const staleSock = join(staleDir, "broker.sock");
    const lockDir = join(staleDir, ".broker.start.lock");
    mkdirSync(lockDir, { mode: 0o700 });
    writeFileSync(
      join(lockDir, "owner.json"),
      JSON.stringify({ pid: 999999, started_at: Date.now() - 60_000 }),
      { mode: 0o600 },
    );

    const { startBroker } = await import("../client/broker.js");
    let srv = null;
    try {
      srv = await startBroker({ dir: staleDir, socketPath: staleSock, quiet: true });
      expect(srv).toBeTruthy();
      expect(existsSync(staleSock)).toBe(true);
    } finally {
      try { srv?.stop(true); } catch {}
      rmSync(staleDir, { recursive: true, force: true });
    }
  });
});
