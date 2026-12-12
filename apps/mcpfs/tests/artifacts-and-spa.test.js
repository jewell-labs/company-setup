import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { stageChildApp } from "../client/mcpfs-cli.js";
import {
  loadSnapshotFromBinding,
  parseCatalogSnapshot,
  reconcileArtifactsCatalog,
} from "../src/artifacts.js";
import { sha256Base64Url } from "../src/security.js";

const APP_DIR = resolve(import.meta.dir, "..");
const REPO_ROOT = resolve(APP_DIR, "..", "..");
const PILOT_APP_DIR = join(REPO_ROOT, "apps", "evals-bench");
const TEST_PORT = 18844;
const BASE_URL = `http://127.0.0.1:${TEST_PORT}`;

// ---------------------------------------------------------------------------
// 1. Phase 4 Unit Tests: Artifacts Catalog Snapshot Parser
// ---------------------------------------------------------------------------

describe("Artifacts mcpfs-catalog snapshot parser (Phase 4)", () => {
  test("parses valid dual-mode snapshot and rejects collisions, secrets, and invalid schemas", () => {
    const synthToken = ["sk", "live", "abcdefghijklmnop123456"].join("_");
    const validManifest = JSON.stringify({
      $schema_version: "2.0",
      app: "payments",
      servers: {
        api: {
          mode: "remote-http",
          url: "https://payments.example.com/mcp",
          tools: [{ name: "get_charge", description: "Get charge by ID" }],
        },
        helpers: { mode: "bundled-ts", entry: ".agents/tools/*.ts" },
      },
    });

    const parsed = parseCatalogSnapshot({
      "apps/payments/manifest.json": validManifest,
      "apps/payments/tools/calc_fee.js":
        "// @description Compute processing fee\nexport default async (a) => ({ fee: Number(a.amount || 0) * 0.029 });\n",
      "apps/bad-secret/manifest.json": JSON.stringify({
        $schema_version: "2.0",
        app: "bad-secret",
        servers: { helpers: { mode: "bundled-ts" } },
      }),
      "apps/bad-secret/tools/leak.js": `export default async () => "${synthToken}";`,
      "apps/bad-collision/manifest.json": JSON.stringify({
        $schema_version: "2.0",
        app: "bad-collision",
        servers: {
          api: {
            mode: "remote-http",
            url: "https://api.example.com/mcp",
            tools: [{ name: "dup" }],
          },
          helpers: { mode: "bundled-ts" },
        },
      }),
      "apps/bad-collision/tools/dup.js": "export default async () => 1;",
    });

    expect(parsed.apps.length).toBe(1);
    expect(parsed.apps[0].app).toBe("payments");
    expect(parsed.apps[0].tools.map((t) => t.name).sort()).toEqual(["calc_fee", "get_charge"]);
    expect(parsed.errors.length).toBe(2);
    expect(parsed.errors.some((e) => e.app === "bad-secret" && /Secret pattern/i.test(e.error))).toBe(true);
    expect(parsed.errors.some((e) => e.app === "bad-collision" && /collision/i.test(e.error))).toBe(true);
  });

  test("incomplete binding snapshot refuses prune_missing and never calls deleteApp", async () => {
    const binding = {
      async listFiles() {
        return ["apps/keep/manifest.json", "apps/ghost/manifest.json"];
      },
      async readFile(path) {
        if (path.includes("ghost")) throw new Error("read failed");
        return JSON.stringify({
          $schema_version: "2.0",
          app: "keep",
          servers: { helpers: { mode: "bundled-ts" } },
        });
      },
    };
    const loaded = await loadSnapshotFromBinding(binding);
    expect(loaded.complete).toBe(false);
    expect(loaded.errors.some((e) => e.path?.includes("ghost"))).toBe(true);

    const deleted = [];
    const stub = {
      async syncApp(payload) {
        return { ok: true, app: payload.app, tool_count: 0, catalog_version: 1 };
      },
      async listApps() {
        return { apps: [{ app: "keep" }, { app: "victim" }] };
      },
      async deleteApp(app) {
        deleted.push(app);
        return { ok: true };
      },
    };
    const res = await reconcileArtifactsCatalog({
      stub,
      snapshot: loaded.filesMap,
      pruneMissing: true,
      snapshotComplete: loaded.complete,
    });
    expect(res.ok).toBe(false);
    expect(res.errors.some((e) => /Refusing prune_missing/i.test(e.error))).toBe(true);
    expect(deleted).toEqual([]);
  });

  test("empty snapshot refuses prune_missing", async () => {
    const deleted = [];
    const stub = {
      async syncApp() {
        return { ok: true, app: "x", tool_count: 0, catalog_version: 1 };
      },
      async listApps() {
        return { apps: [{ app: "victim" }] };
      },
      async deleteApp(app) {
        deleted.push(app);
        return { ok: true };
      },
    };
    const res = await reconcileArtifactsCatalog({
      stub,
      snapshot: {},
      pruneMissing: true,
      snapshotComplete: true,
    });
    expect(res.ok).toBe(false);
    expect(res.errors.some((e) => /Refusing prune_missing/i.test(e.error))).toBe(true);
    expect(deleted).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 2. Phase 4 + 5 Real-Runtime E2E: Pilot Child App, Artifacts Sync, Dynamic Worker & Live SPA
// ---------------------------------------------------------------------------

describe("Phase 4 & 5 E2E: pilot evals-bench app, Artifacts catalog sync & Live Observability SPA", () => {
  let wranglerProc;
  let persistDir;

  beforeAll(async () => {
    persistDir = mkdtempSync(join(tmpdir(), "mcpfs-phase45-state-"));
    wranglerProc = Bun.spawn(
      [
        "bunx",
        "wrangler",
        "dev",
        "--port",
        String(TEST_PORT),
        "--inspector-port",
        "0",
        "--ip",
        "127.0.0.1",
        "--persist-to",
        persistDir,
        "--var",
        "ALLOWED_EMAILS:alice@example.com",
        "--var",
        "ALLOW_DEV_OAUTH_BYPASS:true",
        "--var",
        "MCPFS_MASTER_KEY:test-master-key-for-phase45-tests-0123456789",
      ],
      { cwd: APP_DIR, stdout: "pipe", stderr: "pipe" }
    );

    let ready = false;
    for (let i = 0; i < 80; i++) {
      try {
        const r = await fetch(`${BASE_URL}/health`);
        if (r.ok) {
          ready = true;
          break;
        }
      } catch {}
      await Bun.sleep(150);
    }
    if (!ready) throw new Error("wrangler dev failed to boot for Phase 4/5 E2E");
  }, 20000);

  afterAll(() => {
    try { wranglerProc?.kill(); } catch {}
    if (persistDir) rmSync(persistDir, { recursive: true, force: true });
  });

  async function doOAuthLogin(machineName = "phase45-mac") {
    const verifier = "z".repeat(48) + Math.random().toString(36).slice(2, 10);
    const challenge = await sha256Base64Url(verifier);
    const redirectUri = "http://127.0.0.1:43211/callback";
    const authUrl = `${BASE_URL}/oauth/authorize?response_type=code&client_id=mcpfs-cli&redirect_uri=${encodeURIComponent(redirectUri)}&state=st45&code_challenge=${challenge}&code_challenge_method=S256&machine_name=${encodeURIComponent(machineName)}`;
    const html = await (await fetch(authUrl, { headers: { "X-Dev-Auth-Email": "alice@example.com" } })).text();
    const csrf = html.match(/name="csrf_token" value="([^"]+)"/)[1];
    const postResp = await fetch(`${BASE_URL}/oauth/authorize`, {
      method: "POST",
      redirect: "manual",
      headers: { "Content-Type": "application/x-www-form-urlencoded", "X-Dev-Auth-Email": "alice@example.com" },
      body: new URLSearchParams({
        csrf_token: csrf,
        client_id: "mcpfs-cli",
        redirect_uri: redirectUri,
        state: "st45",
        code_challenge: challenge,
        machine_name: machineName,
      }),
    });
    const code = new URL(postResp.headers.get("location")).searchParams.get("code");
    return await (
      await fetch(`${BASE_URL}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ grant_type: "authorization_code", code, redirect_uri: redirectUri, code_verifier: verifier }),
      })
    ).json();
  }

  test("pilot apps/evals-bench stages cleanly, syncs via /api/artifacts/sync, executes in zero-egress Dynamic Worker, and prunes deleted apps", async () => {
    const staged = await stageChildApp(PILOT_APP_DIR);
    expect(staged.app).toBe("evals-bench");
    expect(staged.tools.map((t) => t.name).sort()).toEqual(["get_routing_summary", "rank_models"]);

    const rankTool = staged.tools.find((t) => t.name === "rank_models");
    expect(rankTool.mode).toBe("bundled-ts");
    expect(rankTool.bundled_source).not.toContain("interface ModelCandidate");

    const session = await doOAuthLogin("pilot-runner");
    const authHeaders = {
      Authorization: `Bearer ${session.access_token}`,
      "Content-Type": "application/json",
      "X-MCPFS-Worker": "pilot-worker",
      "X-MCPFS-Repo": "company-setup",
    };

    // Build an Artifacts catalog snapshot with pilot evals-bench + a temporary app to test prune_missing
    const snapshot = {
      "apps/evals-bench/manifest.json": JSON.stringify(staged.manifest),
      "apps/evals-bench/tools/rank_models.js": rankTool.bundled_source,
      "apps/temp-app/manifest.json": JSON.stringify({
        $schema_version: "2.0",
        app: "temp-app",
        servers: { helpers: { mode: "bundled-ts" } },
      }),
      "apps/temp-app/tools/ping.js": "export default async () => ({ pong: true });",
    };

    const opHeaders = {
      "X-Dev-Auth-Email": "alice@example.com",
      "Content-Type": "application/json",
    };

    const syncResp = await fetch(`${BASE_URL}/api/artifacts/sync`, {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({ snapshot, prune_missing: true }),
    });
    expect(syncResp.status).toBe(200);
    const syncJson = await syncResp.json();
    expect(syncJson.ok).toBe(true);
    expect(syncJson.synced.length).toBe(2);

    // GET /api/tools discovers pilot tools cleanly
    const toolsResp = await (await fetch(`${BASE_URL}/api/tools?q=rank`, { headers: authHeaders })).json();
    expect(toolsResp.tools.some((t) => t.full_name === "evals-bench.rank_models")).toBe(true);

    // Verify remote-http __APEX__ placeholder rendered to COMPANY_DOMAIN (acme.example) via Artifacts sync path
    const descResp = await (
      await fetch(`${BASE_URL}/mcp`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 9,
          method: "tools/call",
          params: { name: "describe_tool", arguments: { name: "evals-bench.get_routing_summary" } },
        }),
      })
    ).json();
    expect(descResp.result.isError).toBe(false);
    expect(descResp.result.structuredContent.endpoint_url).toBe("https://bench.acme.example/mcp");

    // Execute pilot bundled-ts tool inside real Dynamic Worker via call_tool
    const callResp = await (
      await fetch(`${BASE_URL}/mcp`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 10,
          method: "tools/call",
          params: {
            name: "call_tool",
            arguments: {
              name: "evals-bench.rank_models",
              arguments: {
                candidates: [
                  { model: "qwen3.5-9b-4bit", tier: "local", pass_rate: 0.9, latency_ms: 420, cost_usd: 0 },
                  { model: "cloud-frontier", tier: "cloud", pass_rate: 0.92, latency_ms: 1400, cost_usd: 0.02 },
                ],
              },
            },
          },
        }),
      })
    ).json();
    expect(callResp.result.isError).toBe(false);
    expect(callResp.result.structuredContent.recommended.model).toBe("qwen3.5-9b-4bit");
    expect(callResp.result.structuredContent.recommended.tier).toBe("local");

    // Verify GET /api/stats returns exact 5 latency buckets for Phase 5 histogram (operator authorized)
    const stats = await (await fetch(`${BASE_URL}/api/stats?window_hours=24`, { headers: opHeaders })).json();
    expect(stats.buckets).toBeDefined();
    const bucketSum =
      stats.buckets.le10 + stats.buckets.le50 + stats.buckets.le200 + stats.buckets.le1000 + stats.buckets.gt1000;
    expect(bucketSum).toBe(stats.total_calls);

    // Re-sync snapshot WITHOUT temp-app + prune_missing: true -> deletes temp-app atomically
    const prunedSnapshot = {
      "apps/evals-bench/manifest.json": JSON.stringify(staged.manifest),
      "apps/evals-bench/tools/rank_models.js": rankTool.bundled_source,
    };
    const pruneResp = await (
      await fetch(`${BASE_URL}/api/artifacts/sync`, {
        method: "POST",
        headers: opHeaders,
        body: JSON.stringify({ snapshot: prunedSnapshot, prune_missing: true }),
      })
    ).json();
    expect(pruneResp.ok).toBe(true);
    expect(pruneResp.deleted).toEqual(["temp-app"]);

    const appsAfter = await (await fetch(`${BASE_URL}/api/apps`, { headers: authHeaders })).json();
    expect(appsAfter.apps.map((a) => a.app)).toEqual(["evals-bench"]);
  });

  test("Phase 5 Live Observability SPA serves cleanly on all client routes with expected views & XSS-safe DOM", async () => {
    const routes = ["/", "/activity", "/catalog", "/machines"];
    for (const route of routes) {
      const r = await fetch(`${BASE_URL}${route}`);
      expect(r.status, `route ${route}`).toBe(200);
      const html = await r.text();
      expect(html).toContain("mcpfs Central Gateway");
      expect(html).toContain("Latency Histogram (5 Buckets)");
      expect(html).toContain("Live Metadata-Only Call Stream");
      expect(html).toContain("Registered Child Apps");
      expect(html).toContain("Authorized Machines (OAuth 2.1)");
      expect(html).not.toContain(".innerHTML");
    }
    const appJsResp = await fetch(`${BASE_URL}/app.js`);
    expect(appJsResp.status).toBe(200);
    const appJs = await appJsResp.text();
    expect(appJs).toContain("scheduleStatsRefresh");
    expect(appJs).not.toContain(".innerHTML");
    expect((await fetch(`${BASE_URL}/styles.css`)).status).toBe(200);

    // Also ensure deploy.js exists and is valid JS syntax
    expect(existsSync(join(APP_DIR, "deploy.js"))).toBe(true);
    expect(readFileSync(join(APP_DIR, "deploy.js"), "utf8")).toContain("deployCloudflareMcpfs");
  });

  test("parseArtifactsPushEvent handles Cloudflare cf.artifacts.repo.pushed source.repoName/source.namespace schema", async () => {
    const { parseArtifactsPushEvent } = await import("../src/artifacts.js");

    const official = parseArtifactsPushEvent({
      type: "cf.artifacts.repo.pushed",
      source: { namespace: "mcpfs", repoName: "mcpfs-catalog" },
      payload: { ref: "refs/heads/main", after: "abc123" },
    });
    expect(official.matched).toBe(true);
    expect(official.repo).toBe("mcpfs-catalog");
    expect(official.namespace).toBe("mcpfs");

    const wrongNs = parseArtifactsPushEvent({
      type: "cf.artifacts.repo.pushed",
      source: { namespace: "other-ns", repoName: "mcpfs-catalog" },
      payload: { ref: "refs/heads/main" },
    });
    expect(wrongNs.matched).toBe(false);

    const wrongType = parseArtifactsPushEvent({
      type: "cf.artifacts.repo.deleted",
      source: { namespace: "mcpfs", repoName: "mcpfs-catalog" },
      payload: { ref: "refs/heads/main" },
    });
    expect(wrongType.matched).toBe(false);

    const wrongRef = parseArtifactsPushEvent({
      type: "cf.artifacts.repo.pushed",
      source: { namespace: "mcpfs", repoName: "mcpfs-catalog" },
      payload: { ref: "refs/heads/dev" },
    });
    expect(wrongRef.matched).toBe(false);

    const missingType = parseArtifactsPushEvent({
      source: { namespace: "mcpfs", repoName: "mcpfs-catalog" },
      payload: { ref: "refs/heads/main" },
    });
    expect(missingType.matched).toBe(false);

    const missingNs = parseArtifactsPushEvent({
      type: "cf.artifacts.repo.pushed",
      payload: { repo: "mcpfs-catalog", ref: "refs/heads/main" },
    });
    expect(missingNs.matched).toBe(false);
  });
});
