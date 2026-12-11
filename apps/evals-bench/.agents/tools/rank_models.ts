// @description Rank candidate local and cloud models by pass rate, latency, and cost for local-first routing
// @schema {"type":"object","properties":{"candidates":{"type":"array","items":{"type":"object","properties":{"model":{"type":"string"},"tier":{"type":"string"},"pass_rate":{"type":"number"},"latency_ms":{"type":"number"},"cost_usd":{"type":"number"}},"required":["model","pass_rate"]}},"min_pass_rate":{"type":"number"},"local_bonus":{"type":"number"}},"required":["candidates"]}

interface ModelCandidate {
  model: string;
  tier?: "local" | "cloud" | string;
  pass_rate: number;
  latency_ms?: number;
  cost_usd?: number;
}

interface RankInput {
  candidates?: ModelCandidate[];
  min_pass_rate?: number;
  local_bonus?: number;
}

const MAX_CANDIDATES = 200;

function hasStrictFiniteNumber(raw: unknown): boolean {
  if (raw === null || raw === undefined || typeof raw === "boolean") return false;
  if (typeof raw === "string" && raw.trim() === "") return false;
  return Number.isFinite(Number(raw));
}

function parseFiniteOrDefault(raw: unknown, fallback: number, min: number, max: number): number {
  if (!hasStrictFiniteNumber(raw)) return fallback;
  return Math.min(max, Math.max(min, Number(raw)));
}

export default async function rankModels(args: RankInput = {}) {
  const rawCandidates = Array.isArray(args.candidates) ? args.candidates.slice(0, MAX_CANDIDATES) : [];
  const minPassRate = parseFiniteOrDefault(args.min_pass_rate, 0.8, 0, 1);
  const localBonus = parseFiniteOrDefault(args.local_bonus, 0.06, 0, 0.2);

  const scored = rawCandidates
    .filter((c): c is ModelCandidate => Boolean(c && typeof c === "object" && hasStrictFiniteNumber(c.pass_rate)))
    .map((c) => {
      const passRate = Math.max(0, Math.min(1, Number(c.pass_rate)));
      const latencyMs = parseFiniteOrDefault(c.latency_ms, 1000, 0, 600_000);
      const costUsd = parseFiniteOrDefault(c.cost_usd, 0, 0, 100);
      const isLocal = String(c.tier || "").toLowerCase() === "local";
      const qualified = passRate >= minPassRate;

      // Accuracy-dominant utility with logarithmic latency & cost penalties + bounded local bonus
      const latencyPenalty = Math.min(0.15, Math.log10(latencyMs / 250 + 1) * 0.05);
      const costPenalty = Math.min(0.12, Math.log10(costUsd * 100 + 1) * 0.06);
      const score = Number((passRate + (isLocal ? localBonus : 0) - latencyPenalty - costPenalty).toFixed(4));

      return {
        model: String(c.model || "unknown"),
        tier: isLocal ? "local" : "cloud",
        pass_rate: passRate,
        latency_ms: latencyMs,
        cost_usd: costUsd,
        qualified,
        score,
      };
    })
    .sort((a, b) => Number(b.qualified) - Number(a.qualified) || b.score - a.score || a.model.localeCompare(b.model));

  const recommended = scored.find((s) => s.qualified) ?? null;

  return {
    recommended,
    qualified_count: scored.filter((s) => s.qualified).length,
    reason: recommended ? "ok" : "no_qualified_candidates",
    ranked: scored,
  };
}
