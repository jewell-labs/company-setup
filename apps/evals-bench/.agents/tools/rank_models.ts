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

export default async function rankModels(args: RankInput = {}) {
  const candidates = Array.isArray(args.candidates) ? args.candidates : [];
  const minPassRate = Number.isFinite(Number(args.min_pass_rate)) ? Number(args.min_pass_rate) : 0.8;
  const localBonus = Number.isFinite(Number(args.local_bonus)) ? Number(args.local_bonus) : 0.12;

  const scored = candidates
    .map((c) => {
      const passRate = Math.max(0, Math.min(1, Number(c.pass_rate) || 0));
      const latencyMs = Math.max(1, Number(c.latency_ms) || 1000);
      const costUsd = Math.max(0, Number(c.cost_usd) || 0);
      const isLocal = String(c.tier || "").toLowerCase() === "local";
      const qualified = passRate >= minPassRate;

      // Higher pass_rate, lower latency, lower cost, plus local-first preference bonus
      const latencyPenalty = Math.min(0.25, Math.log10(latencyMs / 100 + 1) * 0.08);
      const costPenalty = Math.min(0.3, costUsd * 10);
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

  return {
    recommended: scored.find((s) => s.qualified) || scored[0] || null,
    ranked: scored,
  };
}
