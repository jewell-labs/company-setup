/**
 * Runtime Model Routing Engine (pure JS, Cloudflare Worker compatible).
 *
 * Uses 30-day exponential recency decay + 90% one-sided Wilson score lower bound
 * to decide whether a local model qualifies for `task_category` or should escalate
 * to cloud frontier.
 */

export const MODEL_ALIASES = {
  "omlx-qwen3.5-9b": "Qwen3.5-9B-4bit",
  "omlx-granite-micro": "granite-4.0-h-micro-4bit",
  "omlx-llama-3.2-3b": "Llama-3.2-3B-Instruct-4bit",
  "omlx-qwen3-0.6b": "Qwen3-0.6B-4bit",
};

export const REVERSE_MODEL_ALIASES = Object.fromEntries(
  Object.entries(MODEL_ALIASES).map(([k, v]) => [v, k])
);

export const CLOUD_ONLY_CATEGORIES = new Set(["security-audit", "architecture"]);

/**
 * Canonicalize task category slugs (lowercase, hyphenated) so policy sets
 * such as `CLOUD_ONLY_CATEGORIES` cannot be bypassed via casing or underscores.
 */
export function normalizeCategory(category) {
  const cleaned = String(category || "")
    .trim()
    .toLowerCase()
    .replace(/[_\s]+/g, "-")
    .replace(/[^a-z0-9-]/g, "")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
  return cleaned || "scoped-edit";
}

/**
 * Parse an optional finite numeric parameter (e.g. URL query param).
 * Critically treats `null`, `undefined`, and `""` as missing (returning `fallback`)
 * instead of coercing `Number(null)` -> `0`.
 */
export function parseOptionalFinite(raw, fallback, { min = -Infinity, max = Infinity, trunc = false } = {}) {
  if (raw === null || raw === undefined || String(raw).trim() === "") return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  const clamped = Math.min(max, Math.max(min, n));
  return trunc ? Math.trunc(clamped) : clamped;
}

/**
 * Parse an optional non-negative finite telemetry metric.
 * Missing (`null`/`undefined`/`""`), non-finite, or negative inputs return `null`
 * so SQLite stores `NULL` rather than fake `0`s.
 */
export function parseNonNegFinite(raw, { round = false } = {}) {
  if (raw === null || raw === undefined || raw === "") return null;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return null;
  return round ? Math.round(n) : n;
}

export function normalizeModel(model, provider = "") {
  const raw = String(model || "default").trim();
  if (MODEL_ALIASES[raw]) {
    return { model: MODEL_ALIASES[raw], grok_alias: raw, provider: provider || "omlx" };
  }
  if (REVERSE_MODEL_ALIASES[raw]) {
    return { model: raw, grok_alias: REVERSE_MODEL_ALIASES[raw], provider: provider || "omlx" };
  }
  const inferredProvider =
    provider ||
    (raw === "default" || raw.startsWith("grok") ? "xai" : "unknown");
  return { model: raw, grok_alias: raw, provider: inferredProvider };
}

/**
 * One-sided 90% Wilson score lower bound (z = 1.28155).
 */
export function wilsonLowerBound(successes, n, z = 1.28155) {
  if (!Number.isFinite(successes) || !Number.isFinite(n) || n <= 0 || !Number.isFinite(z) || z < 0) {
    return 0;
  }
  const p = Math.max(0, Math.min(1, successes / n));
  const z2 = z * z;
  const denom = 1 + z2 / n;
  const center = p + z2 / (2 * n);
  const spread = z * Math.sqrt((p * (1 - p) + z2 / (4 * n)) / n);
  return Math.max(0, (center - spread) / denom);
}

export function percentile(values, p, decimals = 0) {
  const nums = values
    .filter((v) => typeof v === "number" && Number.isFinite(v) && v >= 0)
    .sort((a, b) => a - b);
  if (nums.length === 0) return null;
  const idx = Math.min(nums.length - 1, Math.max(0, Math.ceil((p / 100) * nums.length) - 1));
  const val = nums[idx];
  return decimals > 0 ? Number(val.toFixed(decimals)) : Math.round(val);
}

/**
 * Aggregate raw D1/SQLite rows into per-(task_category, model, provider) stats
 * with 30-day exponential recency decay.
 */
export function aggregateModelStats(rows, nowMs = Date.now()) {
  const HALF_LIFE_MS = 30 * 24 * 60 * 60 * 1000;
  const safeNow = Number.isFinite(nowMs) ? nowMs : Date.now();
  const groups = new Map();

  for (const row of rows || []) {
    if (!row || typeof row !== "object") continue;
    const cat = normalizeCategory(row.task_category);
    const model = String(row.model || "unknown");
    const provider = String(row.provider || "unknown");
    const key = `${cat}::${model}::${provider}`;
    let g = groups.get(key);
    if (!g) {
      g = {
        task_category: cat,
        model,
        provider,
        grok_alias: REVERSE_MODEL_ALIASES[model] || model,
        runs: 0,
        passed_raw: 0,
        w_n: 0,
        w_s: 0,
        checks_ratio_sum: 0,
        checks_ratio_count: 0,
        durations: [],
        ttfts: [],
        tps_vals: [],
        last_ts_ms: 0,
      };
      groups.set(key, g);
    }

    const rawTs = Number(row.ts_epoch_ms);
    const tsMs = Number.isFinite(rawTs) && rawTs > 0 ? Math.min(safeNow, rawTs) : safeNow;
    const ageMs = Math.max(0, safeNow - tsMs);
    const w = Math.pow(0.5, ageMs / HALF_LIFE_MS);

    g.runs += 1;
    g.passed_raw += row.passed ? 1 : 0;
    g.w_n += w;
    g.w_s += row.passed ? w : 0;
    if (Number.isFinite(row.checks_total) && row.checks_total > 0 && Number.isFinite(row.checks_passed)) {
      g.checks_ratio_sum += Math.max(0, Math.min(1, row.checks_passed / row.checks_total));
      g.checks_ratio_count += 1;
    }
    if (typeof row.duration_ms === "number" && Number.isFinite(row.duration_ms) && row.duration_ms >= 0) {
      g.durations.push(row.duration_ms);
    }
    if (typeof row.ttft_ms === "number" && Number.isFinite(row.ttft_ms) && row.ttft_ms >= 0) {
      g.ttfts.push(row.ttft_ms);
    }
    if (typeof row.tps === "number" && Number.isFinite(row.tps) && row.tps >= 0) {
      g.tps_vals.push(row.tps);
    }
    if (tsMs > g.last_ts_ms) g.last_ts_ms = tsMs;
  }

  const out = [];
  for (const g of groups.values()) {
    const passRate = g.w_n > 0 ? g.w_s / g.w_n : 0;
    const wilsonLb = wilsonLowerBound(g.w_s, g.w_n);
    out.push({
      task_category: g.task_category,
      model: g.model,
      grok_alias: g.grok_alias,
      provider: g.provider,
      runs: g.runs,
      effective_n: Number(g.w_n.toFixed(2)),
      passed_raw: g.passed_raw,
      pass_rate: Number(passRate.toFixed(4)),
      wilson_lower_bound: Number(wilsonLb.toFixed(4)),
      avg_check_ratio: g.checks_ratio_count > 0 ? Number((g.checks_ratio_sum / g.checks_ratio_count).toFixed(4)) : null,
      p50_duration_ms: percentile(g.durations, 50),
      p95_duration_ms: percentile(g.durations, 95),
      p50_ttft_ms: percentile(g.ttfts, 50),
      p50_tps: percentile(g.tps_vals, 50, 1),
      last_ts_ms: g.last_ts_ms,
    });
  }
  return out;
}

/**
 * Decide best model for a single `task_category`.
 */
export function recommendForCategory(taskCategory, statsRows, opts = {}) {
  const cat = normalizeCategory(taskCategory);
  const minSamples = parseOptionalFinite(opts.minSamples, 3, { min: 1, max: 1000, trunc: true });
  const minPassRate = parseOptionalFinite(opts.minPassRate, 0.85, { min: 0, max: 1 });
  const minWilsonLb = parseOptionalFinite(opts.minWilsonLb, 0.6, { min: 0, max: 1 });
  const maxLatencyMs = parseOptionalFinite(opts.maxLatencyMs, 120_000, { min: 100, max: 3_600_000 });

  const catStats = (statsRows || [])
    .filter((s) => normalizeCategory(s.task_category) === cat)
    .sort((a, b) => b.wilson_lower_bound - a.wilson_lower_bound || (a.p50_duration_ms ?? 9e9) - (b.p50_duration_ms ?? 9e9));

  if (CLOUD_ONLY_CATEGORIES.has(cat)) {
    return {
      task_category: cat,
      decision: "cloud",
      recommended_model: "default",
      grok_model_id: "default",
      provider: "xai",
      confidence: 1.0,
      reason: "cloud_only_category",
      candidates: catStats,
    };
  }

  const localCandidates = catStats.filter((s) => s.provider === "omlx");
  const qualifying = localCandidates.filter(
    (s) =>
      s.effective_n >= minSamples &&
      s.pass_rate >= minPassRate &&
      s.wilson_lower_bound >= minWilsonLb &&
      (s.p95_duration_ms == null || s.p95_duration_ms <= maxLatencyMs)
  );

  if (qualifying.length > 0) {
    qualifying.sort((a, b) => {
      const scoreA = a.wilson_lower_bound - 0.002 * ((a.p50_duration_ms ?? 30_000) / 1000);
      const scoreB = b.wilson_lower_bound - 0.002 * ((b.p50_duration_ms ?? 30_000) / 1000);
      return scoreB - scoreA;
    });
    const best = qualifying[0];
    return {
      task_category: cat,
      decision: "local",
      recommended_model: best.model,
      grok_model_id: best.grok_alias,
      provider: best.provider,
      confidence: best.wilson_lower_bound,
      reason: `qualified_local (pass=${Math.round(best.pass_rate * 100)}%, eff_n=${best.effective_n}, lb=${Math.round(best.wilson_lower_bound * 100)}%)`,
      stats: best,
      candidates: catStats,
    };
  }

  const bestLocal = localCandidates[0] || null;
  let reason = "no_local_samples";
  if (bestLocal) {
    const failures = [];
    if (bestLocal.effective_n < minSamples) {
      failures.push(`insufficient_effective_n (${bestLocal.effective_n}/${minSamples})`);
    }
    if (bestLocal.pass_rate < minPassRate) {
      failures.push(`low_pass_rate (${Math.round(bestLocal.pass_rate * 100)}% < ${Math.round(minPassRate * 100)}%)`);
    }
    if (bestLocal.wilson_lower_bound < minWilsonLb) {
      failures.push(`low_wilson_lb (${Math.round(bestLocal.wilson_lower_bound * 100)}% < ${Math.round(minWilsonLb * 100)}%)`);
    }
    if (bestLocal.p95_duration_ms != null && bestLocal.p95_duration_ms > maxLatencyMs) {
      failures.push(`high_p95_latency (${bestLocal.p95_duration_ms}ms > ${maxLatencyMs}ms)`);
    }
    reason = failures.length > 0 ? failures.join("; ") : "below_threshold";
  }

  return {
    task_category: cat,
    decision: "cloud",
    recommended_model: "default",
    grok_model_id: "default",
    provider: "xai",
    confidence: bestLocal ? Number(Math.max(0.5, 1 - bestLocal.wilson_lower_bound).toFixed(2)) : 0.5,
    reason,
    best_local: bestLocal,
    candidates: catStats,
  };
}
