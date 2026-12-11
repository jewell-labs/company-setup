/**
 * Cloudflare Worker + SQLite Durable Object (EvalsHub):
 * Company Evals & Runtime Model Routing Platform
 *
 * - Zero local DB: 100% Cloudflare Workers + SQLite Durable Object + Workers Static Assets
 * - True push SSE streaming: new runs immediately broadcast fresh `vercel-labs/json-render`
 *   specs to all connected dashboards
 * - Live Eval Playground: executes real evals against OpenAI-compatible endpoints, streams
 *   typed NDJSON events, and persists results directly into EvalsHub SQLite
 *
 * Endpoints:
 *   GET  /health               — SemVer health check (02-cloudflare-cd.md)
 *   GET  /api/catalog          — vercel-labs/json-render component catalog schema
 *   GET  /api/ui/dashboard     — Live vercel-labs/json-render UI spec
 *   GET  /api/runs             — Query historical eval runs
 *   POST /api/runs             — Ingest single run or array/NDJSON batch (broadcasts live)
 *   GET  /api/recommend        — Runtime model routing recommendation (?task_category=...)
 *   GET  /api/stream           — Push Server-Sent Events (SSE) live stream
 *   POST /api/playground/run   — Live eval runner streaming NDJSON + persisting to EvalsHub
 *   POST /api/decide           — SystemOne multimodal decision proxy
 *   *                          — Workers Static Assets SPA fallback
 */

import { DurableObject } from "cloudflare:workers";
import { EVALS_CATALOG, buildDashboardSpec } from "./catalog.js";
import { handleMcpRequest, handlePlaygroundRun, handleSystemOneDecide } from "./handlers.js";
import {
  aggregateModelStats,
  normalizeCategory,
  normalizeModel,
  parseNonNegFinite,
  parseOptionalFinite,
  recommendForCategory,
} from "./routing.js";
import {
  MAX_INGEST_BATCH,
  MAX_INGEST_BYTES,
  MAX_SSE_SUBSCRIBERS,
  checkIngestAuth,
  checkReadAuth,
  corsHeadersFor,
  getRequestId,
  json,
  readBoundedBodyText,
  safeJsonParse,
} from "./security.js";

function inferCategory(evalId) {
  const s = String(evalId).toLowerCase();
  if (s.includes("script") || s.includes("ndjson") || s.includes("runtime")) return "vague-script";
  if (s.includes("rule") || s.includes("canonical") || s.includes("mermaid")) return "rule-edit";
  if (s.includes("secret") || s.includes("hygiene")) return "secret-hygiene";
  if (s.includes("semver") || s.includes("commit")) return "semver-commit";
  if (s.includes("cloudflare") || s.includes("spa")) return "spa-scaffold";
  if (s.includes("sem")) return "sem-vcs";
  if (s.includes("security")) return "security-audit";
  return "scoped-edit";
}

function sanitizeRun(input) {
  const norm = normalizeModel(input.model, input.provider);
  const nowMs = Date.now();
  const ts = input.ts || new Date(nowMs).toISOString();
  const rawEpoch = Number(input.ts_epoch_ms);
  const parsedEpoch = Number.isFinite(rawEpoch) && rawEpoch > 0 ? rawEpoch : Date.parse(ts);
  const tsEpochMs = Number.isFinite(parsedEpoch) && parsedEpoch > 0 ? Math.min(nowMs, Math.round(parsedEpoch)) : nowMs;
  const checks = Array.isArray(input.checks) ? input.checks : [];
  const checksTotal = parseNonNegFinite(input.checks_total, { round: true }) ?? checks.length;
  const checksPassed =
    parseNonNegFinite(input.checks_passed, { round: true }) ?? checks.filter((c) => c && c.pass).length;

  return {
    run_id: String(input.run_id || crypto.randomUUID()),
    ts,
    ts_epoch_ms: tsEpochMs,
    eval_id: String(input.eval_id || input.eval || "unknown"),
    suite: String(input.suite || ""),
    source: String(input.source || "eval"),
    repo: String(input.repo || "company-setup"),
    git_sha: String(input.git_sha || ""),
    harness: String(input.harness || "unknown"),
    model: norm.model,
    provider: norm.provider,
    task_category: normalizeCategory(input.task_category || inferCategory(input.eval_id || input.eval || "")),
    passed: input.passed ? 1 : 0,
    checks_passed: Math.min(checksPassed, checksTotal),
    checks_total: checksTotal,
    duration_ms: parseNonNegFinite(input.duration_ms, { round: true }),
    ttft_ms: parseNonNegFinite(input.ttft_ms),
    tps: parseNonNegFinite(input.tps),
    prefill_tps: parseNonNegFinite(input.prefill_tps),
    prompt_tokens: parseNonNegFinite(input.prompt_tokens, { round: true }),
    completion_tokens: parseNonNegFinite(input.completion_tokens, { round: true }),
    cached_tokens: parseNonNegFinite(input.cached_tokens, { round: true }),
    context_bytes: parseNonNegFinite(input.context_bytes, { round: true }),
    checks_json: JSON.stringify(checks),
    metadata_json: JSON.stringify(input.metadata || {}),
  };
}

/**
 * SQLite-backed Durable Object storing all longitudinal eval runs and broadcasting
 * live `vercel-labs/json-render` spec updates over SSE to connected dashboards.
 */
export class EvalsHub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.subscribers = new Set();
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS eval_runs (
        run_id TEXT PRIMARY KEY,
        ts TEXT NOT NULL,
        ts_epoch_ms INTEGER NOT NULL,
        eval_id TEXT NOT NULL,
        suite TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL DEFAULT 'eval',
        repo TEXT NOT NULL DEFAULT '',
        git_sha TEXT NOT NULL DEFAULT '',
        harness TEXT NOT NULL,
        model TEXT NOT NULL,
        provider TEXT NOT NULL,
        task_category TEXT NOT NULL,
        passed INTEGER NOT NULL CHECK (passed IN (0, 1)),
        checks_passed INTEGER NOT NULL DEFAULT 0,
        checks_total INTEGER NOT NULL DEFAULT 0,
        duration_ms INTEGER,
        ttft_ms REAL,
        tps REAL,
        prefill_tps REAL,
        prompt_tokens INTEGER,
        completion_tokens INTEGER,
        cached_tokens INTEGER,
        context_bytes INTEGER,
        checks_json TEXT NOT NULL DEFAULT '[]',
        metadata_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE INDEX IF NOT EXISTS idx_eval_runs_routing ON eval_runs (task_category, model, provider, ts_epoch_ms DESC);
      CREATE INDEX IF NOT EXISTS idx_eval_runs_ts ON eval_runs (ts_epoch_ms DESC);
    `);
  }

  insertRuns(rawRuns) {
    const sanitized = rawRuns.map(sanitizeRun);
    for (const r of sanitized) {
      this.sql.exec(
        `INSERT OR IGNORE INTO eval_runs (
          run_id, ts, ts_epoch_ms, eval_id, suite, source, repo, git_sha,
          harness, model, provider, task_category, passed, checks_passed, checks_total,
          duration_ms, ttft_ms, tps, prefill_tps, prompt_tokens, completion_tokens,
          cached_tokens, context_bytes, checks_json, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        r.run_id, r.ts, r.ts_epoch_ms, r.eval_id, r.suite, r.source, r.repo, r.git_sha,
        r.harness, r.model, r.provider, r.task_category, r.passed, r.checks_passed, r.checks_total,
        r.duration_ms, r.ttft_ms, r.tps, r.prefill_tps, r.prompt_tokens, r.completion_tokens,
        r.cached_tokens, r.context_bytes, r.checks_json, r.metadata_json
      );
    }
    this.broadcastSpec();
    return sanitized;
  }

  getDashboardSpec() {
    const recentRows = this.sql.exec("SELECT * FROM eval_runs ORDER BY ts_epoch_ms DESC LIMIT 50").toArray();
    const allRows = this.sql.exec(
      "SELECT task_category, model, provider, passed, checks_passed, checks_total, duration_ms, ttft_ms, tps, ts_epoch_ms FROM eval_runs WHERE source != 'playground' ORDER BY ts_epoch_ms DESC LIMIT 2000"
    ).toArray();
    const countRow = this.sql.exec("SELECT COUNT(*) as total FROM eval_runs").one();

    const recentRuns = recentRows.map((r) => ({
      ...r,
      passed: Boolean(r.passed),
      checks: safeJsonParse(r.checks_json, []),
    }));
    const aggregatedStats = aggregateModelStats(allRows);
    const categories = [...new Set(aggregatedStats.map((s) => s.task_category))].sort();
    const routingDecisions = categories.map((cat) => recommendForCategory(cat, aggregatedStats));

    return buildDashboardSpec({
      domain: this.env.COMPANY_DOMAIN || "acme.example",
      recentRuns,
      aggregatedStats,
      routingDecisions,
      totalRuns: Number(countRow?.total || 0),
    });
  }

  broadcastSpec() {
    if (this.subscribers.size === 0) return;
    const spec = this.getDashboardSpec();
    const frame = new TextEncoder().encode(`event: spec_update\ndata: ${JSON.stringify(spec)}\n\n`);
    for (const sub of this.subscribers) {
      try {
        sub.enqueue(frame);
      } catch {
        this.subscribers.delete(sub);
      }
    }
  }

  async fetch(request) {
    const url = new URL(request.url);
    const { pathname } = url;
    const cors = corsHeadersFor(request, this.env);

    if (pathname === "/health") {
      const countRow = this.sql.exec("SELECT COUNT(*) as total FROM eval_runs").one();
      return json({
        ok: true,
        name: this.env.WORKER_NAME || "company-evals-bench",
        version: this.env.APP_VERSION || "0.1.0",
        commit: this.env.APP_COMMIT || "dev",
        storage: "durable-object-sqlite",
        total_runs: Number(countRow?.total || 0),
      }, 200, cors);
    }

    if (pathname === "/api/ui/dashboard" && request.method === "GET") {
      return json(this.getDashboardSpec(), 200, cors);
    }

    if (pathname === "/api/runs" && request.method === "GET") {
      const limit = parseOptionalFinite(url.searchParams.get("limit"), 50, { min: 1, max: 200, trunc: true });
      const rawCat = url.searchParams.get("task_category");
      const cat = rawCat ? normalizeCategory(rawCat) : null;
      const model = url.searchParams.get("model");

      let sql = "SELECT * FROM eval_runs WHERE 1=1";
      const params = [];
      if (cat) { sql += " AND task_category = ?"; params.push(cat); }
      if (model) { sql += " AND model = ?"; params.push(normalizeModel(model).model); }
      sql += " ORDER BY ts_epoch_ms DESC LIMIT ?";
      params.push(limit);

      const rows = this.sql.exec(sql, ...params).toArray().map((r) => ({
        ...r,
        passed: Boolean(r.passed),
        checks: safeJsonParse(r.checks_json, []),
      }));
      return json({ runs: rows, count: rows.length }, 200, cors);
    }

    if (pathname === "/api/runs" && request.method === "POST") {
      const bounded = await readBoundedBodyText(request, MAX_INGEST_BYTES);
      if (!bounded.ok) {
        return json({ error: bounded.error }, bounded.status || 413, cors);
      }
      const text = bounded.text;

      const ct = request.headers.get("content-type") || "";
      let rawRuns = [];
      if (ct.includes("ndjson") || ct.includes("text/plain")) {
        for (const line of text.split("\n")) {
          const t = line.trim();
          if (!t) continue;
          const obj = safeJsonParse(t, null);
          if (obj && (obj.type === "eval_result" || obj.type === "benchmark_result" || obj.eval_id || obj.eval)) {
            rawRuns.push(obj);
            if (rawRuns.length > MAX_INGEST_BATCH) {
              return json({ error: `Batch exceeds maximum of ${MAX_INGEST_BATCH} runs` }, 400, cors);
            }
          }
        }
      } else {
        const body = safeJsonParse(text, null);
        if (!body || typeof body !== "object") {
          return json({ error: "Invalid JSON payload" }, 400, cors);
        }
        rawRuns = Array.isArray(body) ? body : Array.isArray(body.runs) ? body.runs : [body];
      }
      if (rawRuns.length > MAX_INGEST_BATCH) {
        return json({ error: `Batch exceeds maximum of ${MAX_INGEST_BATCH} runs` }, 400, cors);
      }
      if (rawRuns.length === 0) return json({ inserted: 0, run_ids: [] }, 200, cors);
      const saved = this.insertRuns(rawRuns);
      return json({ inserted: saved.length, run_ids: saved.map((r) => r.run_id) }, 201, cors);
    }

    if (pathname === "/api/recommend" && request.method === "GET") {
      const taskCategory = normalizeCategory(url.searchParams.get("task_category") || "scoped-edit");
      const minSamples = parseOptionalFinite(url.searchParams.get("min_samples"), 3, { min: 1, max: 1000, trunc: true });
      const minPassRate = parseOptionalFinite(url.searchParams.get("min_pass_rate"), 0.85, { min: 0, max: 1 });
      const minWilsonLb = parseOptionalFinite(url.searchParams.get("min_wilson_lb"), 0.6, { min: 0, max: 1 });
      const maxLatencyMs = parseOptionalFinite(url.searchParams.get("max_latency_ms"), 120_000, { min: 100, max: 3_600_000 });
      const rows = this.sql.exec(
        "SELECT task_category, model, provider, passed, checks_passed, checks_total, duration_ms, ttft_ms, tps, ts_epoch_ms FROM eval_runs WHERE task_category = ? AND source != 'playground' ORDER BY ts_epoch_ms DESC LIMIT 500",
        taskCategory
      ).toArray();
      const stats = aggregateModelStats(rows);
      return json(
        recommendForCategory(taskCategory, stats, { minSamples, minPassRate, minWilsonLb, maxLatencyMs }),
        200,
        cors
      );
    }

    if (pathname === "/internal/routing-summary" && request.method === "GET") {
      const rawCategory = (url.searchParams.get("category") || "").trim();
      const category = rawCategory ? normalizeCategory(rawCategory) : "";
      const countRow = this.sql.exec("SELECT COUNT(*) as total FROM eval_runs WHERE source != 'playground'").one();
      const totalRuns = Number(countRow?.total || 0);
      if (category) {
        const rows = this.sql.exec(
          "SELECT task_category, model, provider, passed, checks_passed, checks_total, duration_ms, ttft_ms, tps, ts_epoch_ms FROM eval_runs WHERE task_category = ? AND source != 'playground' ORDER BY ts_epoch_ms DESC LIMIT 500",
          category
        ).toArray();
        const stats = aggregateModelStats(rows);
        return json({
          total_runs: totalRuns,
          category,
          recommendations: [recommendForCategory(category, stats)],
        }, 200, cors);
      }
      const allRows = this.sql.exec(
        "SELECT task_category, model, provider, passed, checks_passed, checks_total, duration_ms, ttft_ms, tps, ts_epoch_ms FROM eval_runs WHERE source != 'playground' ORDER BY ts_epoch_ms DESC LIMIT 2000"
      ).toArray();
      const aggregatedStats = aggregateModelStats(allRows);
      const categories = [...new Set(aggregatedStats.map((s) => s.task_category))].sort();
      return json({
        total_runs: totalRuns,
        category: null,
        recommendations: categories.map((cat) => recommendForCategory(cat, aggregatedStats)),
      }, 200, cors);
    }

    if (pathname === "/api/stream" && request.method === "GET") {
      if (this.subscribers.size >= MAX_SSE_SUBSCRIBERS) {
        return json({ error: "Too many active SSE subscribers" }, 429, cors);
      }
      const encoder = new TextEncoder();
      let controllerRef = null;
      const stream = new ReadableStream({
        start: (controller) => {
          controllerRef = controller;
          this.subscribers.add(controller);
          const initial = this.getDashboardSpec();
          controller.enqueue(encoder.encode(`event: spec_update\ndata: ${JSON.stringify(initial)}\n\n`));
        },
        cancel: () => {
          if (controllerRef) this.subscribers.delete(controllerRef);
        },
      });
      return new Response(stream, {
        headers: {
          "content-type": "text/event-stream; charset=utf-8",
          "cache-control": "no-cache",
          connection: "keep-alive",
          ...cors,
        },
      });
    }

    return new Response("Not Found", { status: 404 });
  }
}

function withRequestId(response, requestId) {
  const next = new Response(response.body, response);
  next.headers.set("X-Request-Id", requestId);
  return next;
}

export default {
  async fetch(request, env) {
    const requestId = getRequestId(request);
    const cors = corsHeadersFor(request, env);
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { ...cors, "X-Request-Id": requestId } });
    }

    const url = new URL(request.url);
    const { pathname } = url;

    if (pathname === "/api/catalog" && request.method === "GET") {
      return json(EVALS_CATALOG, 200, cors, { "X-Request-Id": requestId });
    }

    const hubId = env.EVALS_HUB.idFromName("global");
    const hubStub = env.EVALS_HUB.get(hubId);

    if (pathname === "/health") {
      return withRequestId(await hubStub.fetch(request), requestId);
    }

    if (pathname === "/mcp" && request.method === "POST") {
      if (!checkReadAuth(request, env)) {
        return json({ error: "Unauthorized" }, 401, cors, { "X-Request-Id": requestId });
      }
      return await handleMcpRequest(request, env, hubStub, cors, requestId);
    }

    if (
      pathname === "/api/ui/dashboard" ||
      pathname === "/api/recommend" ||
      pathname === "/api/stream" ||
      pathname === "/api/runs"
    ) {
      if (pathname === "/api/runs" && request.method === "POST") {
        if (!checkIngestAuth(request, env)) return json({ error: "Unauthorized" }, 401, cors, { "X-Request-Id": requestId });
      } else if (!checkReadAuth(request, env)) {
        return json({ error: "Unauthorized" }, 401, cors, { "X-Request-Id": requestId });
      }
      return withRequestId(await hubStub.fetch(request), requestId);
    }

    if (pathname === "/api/playground/run" && request.method === "POST") {
      if (!checkIngestAuth(request, env)) return json({ error: "Unauthorized" }, 401, cors, { "X-Request-Id": requestId });
      return withRequestId(await handlePlaygroundRun(request, env, hubStub, cors), requestId);
    }

    if (pathname === "/api/decide" && request.method === "POST") {
      if (!checkIngestAuth(request, env)) return json({ error: "Unauthorized" }, 401, cors, { "X-Request-Id": requestId });
      return withRequestId(await handleSystemOneDecide(request, env, cors), requestId);
    }

    if (env.ASSETS) {
      return withRequestId(await env.ASSETS.fetch(request), requestId);
    }
    return new Response("Not Found", { status: 404, headers: { "X-Request-Id": requestId } });
  },
};
