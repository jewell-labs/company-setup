/**
 * Metadata-only call log, inline hourly latency histogram rollups, and stats queries
 * for `McpfsAccount` Durable Object.
 */

import { generatePrefixedId, normalizeCallSource, normalizeErrorClass, sanitizeUntrustedText } from "../security.js";

export function recordCallsBatch(storage, events = [], broadcast) {
  if (!Array.isArray(events) || events.length === 0) return { ok: true, inserted: 0 };
  const capped = events.filter((ev) => ev && typeof ev === "object" && !Array.isArray(ev)).slice(0, 100);
  if (capped.length === 0) return { ok: true, inserted: 0 };

  const sql = storage.sql;
  const written = [];
  const now = Date.now();
  const minTs = now - 24 * 3_600_000;
  const maxTs = now + 5 * 60_000;

  storage.transactionSync(() => {
    for (const ev of capped) {
      const id = generatePrefixedId("act", 22);
      const rawTs = Number(ev.ts);
      const ts = Number.isFinite(rawTs) && rawTs >= minTs && rawTs <= maxTs ? Math.round(rawTs) : now;
      const requestId = sanitizeUntrustedText(ev.request_id || "SYSTEM", 80);
      const machineId = sanitizeUntrustedText(ev.machine_id || "unknown", 64);
      const workerId = sanitizeUntrustedText(ev.worker_id || "main", 64);
      const repo = sanitizeUntrustedText(ev.repo || "unknown", 128);
      const app = sanitizeUntrustedText(ev.app || "mcpfs", 64);
      const tool = sanitizeUntrustedText(ev.tool || "unknown", 64);
      const source = normalizeCallSource(ev.source, "remote-gateway");
      const status = ev.status === "error" ? "error" : "ok";
      const errorClass = status === "error" ? normalizeErrorClass(ev.error_class) : null;
      const durationMs = Math.max(0, Math.min(3_600_000, Math.round(Number(ev.duration_ms) || 0)));

      sql.exec(
        `INSERT INTO call_log
         (id, request_id, ts, machine_id, worker_id, repo, app, tool, source, status, error_class, duration_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        id,
        requestId,
        ts,
        machineId,
        workerId,
        repo,
        app,
        tool,
        source,
        status,
        errorClass,
        durationMs
      );

      const hourBucket = Math.floor(ts / 3_600_000) * 3_600_000;
      const isErr = status === "error" ? 1 : 0;
      sql.exec(
        `INSERT INTO call_stats_hourly
         (hour_bucket, machine_id, app, tool, source, calls, errors, duration_sum, b_le10, b_le50, b_le200, b_le1000, b_gt1000)
         VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (hour_bucket, machine_id, app, tool, source) DO UPDATE SET
           calls = calls + 1,
           errors = errors + excluded.errors,
           duration_sum = duration_sum + excluded.duration_sum,
           b_le10 = b_le10 + excluded.b_le10,
           b_le50 = b_le50 + excluded.b_le50,
           b_le200 = b_le200 + excluded.b_le200,
           b_le1000 = b_le1000 + excluded.b_le1000,
           b_gt1000 = b_gt1000 + excluded.b_gt1000`,
        hourBucket,
        machineId,
        app,
        tool,
        source,
        isErr,
        durationMs,
        durationMs <= 10 ? 1 : 0,
        durationMs > 10 && durationMs <= 50 ? 1 : 0,
        durationMs > 50 && durationMs <= 200 ? 1 : 0,
        durationMs > 200 && durationMs <= 1000 ? 1 : 0,
        durationMs > 1000 ? 1 : 0
      );

      written.push({
        id,
        request_id: requestId,
        ts,
        machine_id: machineId,
        worker_id: workerId,
        repo,
        app,
        tool,
        source,
        status,
        error_class: errorClass,
        duration_ms: durationMs,
      });
    }
  });

  for (const row of written) {
    const tags = ["all", `app:${row.app}`, `machine:${row.machine_id}`, `source:${row.source}`];
    if (row.status === "error") tags.push("status:error");
    broadcast({ type: "call.recorded", call: row }, tags);
  }
  return { ok: true, inserted: written.length };
}

export function getActivity(sql, { machine = "", app = "", source = "", status = "", limit = 100 } = {}) {
  const clauses = [];
  const params = [];
  if (machine) { clauses.push("machine_id = ?"); params.push(sanitizeUntrustedText(machine, 64)); }
  if (app) { clauses.push("app = ?"); params.push(sanitizeUntrustedText(app, 64)); }
  if (source) {
    const normSource = normalizeCallSource(source, "");
    if (normSource) { clauses.push("source = ?"); params.push(normSource); }
  }
  if (status === "ok" || status === "error") { clauses.push("status = ?"); params.push(status); }
  const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
  const cap = Math.max(1, Math.min(200, Number(limit) || 100));
  const rows = sql.exec(`SELECT * FROM call_log ${where} ORDER BY ts DESC LIMIT ?`, ...params, cap).toArray();
  return { calls: rows };
}

function estimatePercentile(totals, p) {
  const total = Number(totals.total_calls) || 0;
  if (total === 0) return 0;
  const target = total * p;
  const buckets = [
    [totals.b_le10, 10],
    [totals.b_le50, 50],
    [totals.b_le200, 200],
    [totals.b_le1000, 1000],
    [totals.b_gt1000, 2000],
  ];
  let acc = 0;
  for (const [count, upper] of buckets) {
    acc += Number(count) || 0;
    if (acc >= target) return upper;
  }
  return 2000;
}

export function getStats(sql, { windowHours = 24 } = {}) {
  const hours = Math.max(1, Math.min(24 * 365, Number(windowHours) || 24));
  const now = Date.now();
  const currentBucket = Math.floor(now / 3_600_000) * 3_600_000;
  const sinceBucket = Math.floor((now - hours * 3_600_000) / 3_600_000) * 3_600_000;

  const totals = sql
    .exec(
      `SELECT
         COALESCE(SUM(calls), 0) AS total_calls,
         COALESCE(SUM(errors), 0) AS total_errors,
         COALESCE(SUM(CASE WHEN source LIKE 'local%' THEN calls ELSE 0 END), 0) AS local_calls,
         COALESCE(SUM(CASE WHEN source LIKE 'remote%' THEN calls ELSE 0 END), 0) AS remote_calls,
         COALESCE(SUM(duration_sum), 0) AS duration_sum,
         COALESCE(SUM(b_le10), 0) AS b_le10,
         COALESCE(SUM(b_le50), 0) AS b_le50,
         COALESCE(SUM(b_le200), 0) AS b_le200,
         COALESCE(SUM(b_le1000), 0) AS b_le1000,
         COALESCE(SUM(b_gt1000), 0) AS b_gt1000
       FROM call_stats_hourly WHERE hour_bucket >= ? AND hour_bucket <= ?`,
      sinceBucket,
      currentBucket
    )
    .one();

  const byApp = sql
    .exec(
      `SELECT app, source, SUM(calls) AS calls, SUM(errors) AS errors, SUM(duration_sum) AS duration_sum
       FROM call_stats_hourly WHERE hour_bucket >= ? AND hour_bucket <= ?
       GROUP BY app, source ORDER BY calls DESC LIMIT 50`,
      sinceBucket,
      currentBucket
    )
    .toArray();

  const byMachine = sql
    .exec(
      `SELECT machine_id, SUM(calls) AS calls, SUM(errors) AS errors
       FROM call_stats_hourly WHERE hour_bucket >= ? AND hour_bucket <= ?
       GROUP BY machine_id ORDER BY calls DESC LIMIT 50`,
      sinceBucket,
      currentBucket
    )
    .toArray();

  const topTools = sql
    .exec(
      `SELECT app, tool, source, SUM(calls) AS calls, SUM(errors) AS errors, SUM(duration_sum) AS duration_sum
       FROM call_stats_hourly WHERE hour_bucket >= ? AND hour_bucket <= ?
       GROUP BY app, tool, source ORDER BY calls DESC LIMIT 25`,
      sinceBucket,
      currentBucket
    )
    .toArray();

  const totalCalls = Number(totals.total_calls) || 0;
  const totalErrors = Number(totals.total_errors) || 0;
  const localCalls = Number(totals.local_calls) || 0;

  return {
    window_hours: hours,
    total_calls: totalCalls,
    total_errors: totalErrors,
    error_rate: totalCalls > 0 ? Number((totalErrors / totalCalls).toFixed(4)) : 0,
    local_calls: localCalls,
    remote_calls: Number(totals.remote_calls) || 0,
    local_first_pct: totalCalls > 0 ? Number(((localCalls / totalCalls) * 100).toFixed(1)) : 0,
    avg_duration_ms: totalCalls > 0 ? Math.round((Number(totals.duration_sum) || 0) / totalCalls) : 0,
    p50_bucket_ms: estimatePercentile(totals, 0.5),
    p95_bucket_ms: estimatePercentile(totals, 0.95),
    buckets: {
      le10: Number(totals.b_le10) || 0,
      le50: Number(totals.b_le50) || 0,
      le200: Number(totals.b_le200) || 0,
      le1000: Number(totals.b_le1000) || 0,
      gt1000: Number(totals.b_gt1000) || 0,
    },
    by_app: byApp,
    by_machine: byMachine,
    top_tools: topTools,
  };
}
