import { describe, expect, test } from "bun:test";
import rankModels from "../.agents/tools/rank_models.ts";
import {
  aggregateModelStats,
  normalizeCategory,
  parseNonNegFinite,
  parseOptionalFinite,
  percentile,
  recommendForCategory,
  wilsonLowerBound,
} from "../src/routing.js";
import { isValidSystemOneAnswers, mergeSystemOneConsensus } from "../../../templates/grok/mcp/systemone.js";

describe("evals-bench scoring, routing & query-param invariants", () => {
  test("parseOptionalFinite never coerces null or empty string to 0", () => {
    expect(parseOptionalFinite(null, 50, { min: 1, max: 200, trunc: true })).toBe(50);
    expect(parseOptionalFinite(undefined, 3, { min: 1, max: 1000, trunc: true })).toBe(3);
    expect(parseOptionalFinite("", 0.85, { min: 0, max: 1 })).toBe(0.85);
    expect(parseOptionalFinite("not-a-number", 0.85, { min: 0, max: 1 })).toBe(0.85);
    expect(parseOptionalFinite("0", 0.85, { min: 0, max: 1 })).toBe(0);
    expect(parseOptionalFinite("500", 50, { min: 1, max: 200, trunc: true })).toBe(200);
  });

  test("parseNonNegFinite keeps missing/null/negative metrics as null (never fake 0)", () => {
    expect(parseNonNegFinite(null)).toBeNull();
    expect(parseNonNegFinite(undefined)).toBeNull();
    expect(parseNonNegFinite("")).toBeNull();
    expect(parseNonNegFinite(-10)).toBeNull();
    expect(parseNonNegFinite(Number.NaN)).toBeNull();
    expect(parseNonNegFinite(0)).toBe(0);
    expect(parseNonNegFinite(42.7, { round: true })).toBe(43);
    expect(parseNonNegFinite(42.7)).toBe(42.7);
  });

  test("normalizeCategory prevents CLOUD_ONLY_CATEGORIES bypasses", () => {
    expect(normalizeCategory("Security_Audit")).toBe("security-audit");
    expect(normalizeCategory("  ARCHITECTURE ")).toBe("architecture");
    const rec = recommendForCategory("Security_Audit", [
      {
        task_category: "security-audit",
        model: "Qwen3.5-9B-4bit",
        provider: "omlx",
        runs: 20,
        effective_n: 20,
        pass_rate: 1.0,
        wilson_lower_bound: 0.92,
        p50_duration_ms: 500,
        p95_duration_ms: 800,
      },
    ]);
    expect(rec.decision).toBe("cloud");
    expect(rec.reason).toBe("cloud_only_category");
  });

  test("aggregateModelStats computes true p50_tps median and resists NaN/future timestamps", () => {
    const now = 1_750_000_000_000;
    const rows = [
      { task_category: "scoped-edit", model: "Qwen3.5-9B-4bit", provider: "omlx", passed: 1, duration_ms: 400, tps: 10, ts_epoch_ms: now - 1000 },
      { task_category: "scoped-edit", model: "Qwen3.5-9B-4bit", provider: "omlx", passed: 1, duration_ms: 500, tps: 12, ts_epoch_ms: "bad-ts" },
      { task_category: "scoped-edit", model: "Qwen3.5-9B-4bit", provider: "omlx", passed: 1, duration_ms: 600, tps: 1000, ts_epoch_ms: now + 999_999_999 },
    ];
    const [stat] = aggregateModelStats(rows, now);
    expect(stat.pass_rate).toBe(1);
    expect(Number.isFinite(stat.wilson_lower_bound)).toBe(true);
    // Median of [10, 12, 1000] is 12 (arithmetic mean would have been 340.7)
    expect(stat.p50_tps).toBe(12);
    expect(stat.last_ts_ms).toBeLessThanOrEqual(now);
  });

  test("recommendForCategory reports exact failed predicates (latency, wilson LB, effective_n)", () => {
    const slowLocal = [
      {
        task_category: "scoped-edit",
        model: "Qwen3.5-9B-4bit",
        grok_alias: "omlx-qwen3.5-9b",
        provider: "omlx",
        runs: 10,
        effective_n: 10,
        pass_rate: 1.0,
        wilson_lower_bound: 0.86,
        p50_duration_ms: 40_000,
        p95_duration_ms: 180_000,
      },
    ];
    const rec = recommendForCategory("scoped-edit", slowLocal, { maxLatencyMs: 120_000 });
    expect(rec.decision).toBe("cloud");
    expect(rec.reason).toContain("high_p95_latency");
    expect(rec.reason).not.toContain("low_pass_rate");
    expect(rec.confidence).toBeGreaterThanOrEqual(0.5);
  });

  test("wilsonLowerBound & percentile fail closed on invalid inputs", () => {
    expect(wilsonLowerBound(Number.NaN, 10)).toBe(0);
    expect(wilsonLowerBound(5, 0)).toBe(0);
    expect(percentile([-5, Number.NaN, Number.POSITIVE_INFINITY], 50)).toBeNull();
  });
});

describe("rank_models.ts bundled-ts tool invariants", () => {
  test("fails closed with recommended=null when no candidate meets min_pass_rate", async () => {
    const res = await rankModels({
      min_pass_rate: 0.85,
      candidates: [
        { model: "weak-local", tier: "local", pass_rate: 0.4, latency_ms: 100, cost_usd: 0 },
        { model: "weak-cloud", tier: "cloud", pass_rate: 0.6, latency_ms: 500, cost_usd: 0.01 },
      ],
    });
    expect(res.recommended).toBeNull();
    expect(res.qualified_count).toBe(0);
    expect(res.reason).toBe("no_qualified_candidates");
    expect(res.ranked.length).toBe(2);
  });

  test("handles latency_ms=0, null elements, NaN pass_rate, and preserves accuracy-first ordering", async () => {
    const res = await rankModels({
      min_pass_rate: 0.8,
      candidates: [
        null,
        { model: "nan-model", tier: "local", pass_rate: Number.NaN },
        { model: "zero-latency-local", tier: "local", pass_rate: 0.8, latency_ms: 0, cost_usd: 0 },
        { model: "frontier-cloud", tier: "cloud", pass_rate: 0.99, latency_ms: 1200, cost_usd: 0.02 },
      ],
    });
    expect(res.ranked.length).toBe(2);
    const local = res.ranked.find((r) => r.model === "zero-latency-local");
    expect(local?.latency_ms).toBe(0);
    // 99% frontier cloud must beat 80% local even at $0.02 cost
    expect(res.recommended?.model).toBe("frontier-cloud");
  });

  test("drops malformed candidates with null/empty/boolean pass_rate", async () => {
    const res = await rankModels({
      min_pass_rate: 0,
      candidates: [
        { model: "null-pr", tier: "local", pass_rate: null },
        { model: "empty-pr", tier: "local", pass_rate: "" },
        { model: "bool-pr", tier: "local", pass_rate: false },
      ],
    });
    expect(res.ranked.length).toBe(0);
    expect(res.recommended).toBeNull();
  });

  test("prefers qualified local model when accuracy is near parity with cloud", async () => {
    const res = await rankModels({
      min_pass_rate: 0.85,
      candidates: [
        { model: "omlx-qwen3.5-9b", tier: "local", pass_rate: 0.91, latency_ms: 400, cost_usd: 0 },
        { model: "cloud-mid", tier: "cloud", pass_rate: 0.92, latency_ms: 1100, cost_usd: 0.01 },
      ],
    });
    expect(res.recommended?.model).toBe("omlx-qwen3.5-9b");
  });
});

describe("SystemOne consensus invariants (systemone.js)", () => {
  test("unions keys across models, rejects NaN/missing defaults, and counts votes accurately", () => {
    expect(isValidSystemOneAnswers(null)).toBe(false);
    expect(isValidSystemOneAnswers([])).toBe(false);
    expect(isValidSystemOneAnswers({})).toBe(false);

    const consensus = mergeSystemOneConsensus([
      {
        ok: true,
        answers: {
          q1: { type: "noul", noul: 0.9 },
          q_bad: { type: "noul", noul: Number.NaN },
        },
      },
      {
        ok: true,
        answers: {
          q1: { type: "noul", noul: 0.7 },
          q2: { type: "choice", probabilities: { allow: 0.2, deny: 0.8 } },
        },
      },
      {
        ok: true,
        answers: undefined, // malformed upstream response must be ignored
      },
    ]);

    expect(consensus.q1).toEqual({ type: "noul", noul: 0.8, decision: true, votes: 2 });
    expect(consensus.q2).toEqual({
      type: "choice",
      choice: "deny",
      confidence: 0.8,
      probabilities: { deny: 0.8, allow: 0.2 },
      votes: 1,
    });
    expect(consensus.q_bad).toBeUndefined();

    // Regression: null, empty string, and boolean noul/score must NOT coerce to 0
    const nullCoercion = mergeSystemOneConsensus([
      { ok: true, answers: { q: { type: "noul", noul: 0.9 }, s: { type: "score", score: null } } },
      { ok: true, answers: { q: { type: "noul", noul: null }, s: { type: "score", score: "" } } },
      { ok: true, answers: { q: { type: "noul", noul: "" }, s: { type: "score", score: false } } },
    ]);
    expect(nullCoercion.q).toEqual({ type: "noul", noul: 0.9, decision: true, votes: 1 });
    expect(nullCoercion.s).toBeUndefined();
  });
});
