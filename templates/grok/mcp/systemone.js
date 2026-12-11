/**
 * Canonical SystemOne Multimodal Decision helpers.
 * Pure JS, zero dependencies — shared by `.grok/mcp/omlx-local-mcp.js` (Bun)
 * and `apps/evals-bench/src/index.js` (Cloudflare Worker).
 */

export const SYSTEM_ONE_MODELS = {
  multimodal: ["clef-flash-4bit", "Qwen3.5-9B-4bit"],
  text: ["OpenJev-Flash-9B-MLX-4bit", "clef-flash-4bit", "Qwen3.5-9B-4bit"],
};

export function isValidSystemOneAnswers(answers) {
  return Boolean(answers && typeof answers === "object" && !Array.isArray(answers) && Object.keys(answers).length > 0);
}

export function buildMultimodalState(text, documents = []) {
  const parts = [];
  if (text && String(text).trim()) parts.push(String(text).trim());
  for (const doc of documents || []) {
    if (!doc) continue;
    if (typeof doc === "string") {
      if (doc.trim()) parts.push(doc);
      continue;
    }
    const title = doc.title || doc.name || "Document";
    const body = doc.content || doc.text || "";
    if (body) parts.push(`--- ${title} ---\n${body}`);
  }
  return parts.join("\n\n") || "(empty input)";
}

/**
 * Merge calibrated SystemOne answers across one or more models.
 * Fail-closed: ignores non-finite values, never defaults missing `noul` to `0.5`
 * or missing `score` to `0`, and unions question keys across all valid models.
 */
export function mergeSystemOneConsensus(results) {
  const valid = (results || []).filter((r) => r && r.ok && isValidSystemOneAnswers(r.answers));
  if (valid.length === 0) return {};

  const questionKeys = new Set();
  for (const r of valid) {
    for (const k of Object.keys(r.answers)) questionKeys.add(k);
  }

  const consensus = {};
  for (const q of questionKeys) {
    const entries = valid
      .map((r) => r.answers[q])
      .filter((a) => a && typeof a === "object" && !Array.isArray(a));
    if (entries.length === 0) continue;

    const kind = entries[0].type;
    const matching = entries.filter((a) => a.type === kind);

    if (kind === "noul") {
      const vals = matching
        .map((a) => Number(a.noul))
        .filter((v) => Number.isFinite(v) && v >= 0 && v <= 1);
      if (vals.length === 0) continue;
      const avg = vals.reduce((s, v) => s + v, 0) / vals.length;
      consensus[q] = {
        type: "noul",
        noul: Number(avg.toFixed(4)),
        decision: avg >= 0.5,
        votes: vals.length,
      };
    } else if (kind === "choice") {
      const withProbs = matching.filter(
        (a) => a.probabilities && typeof a.probabilities === "object" && !Array.isArray(a.probabilities)
      );
      if (withProbs.length === 0) continue;
      const probs = {};
      for (const a of withProbs) {
        for (const [k, rawV] of Object.entries(a.probabilities)) {
          const v = Number(rawV);
          if (Number.isFinite(v) && v >= 0) {
            probs[k] = (probs[k] || 0) + v / withProbs.length;
          }
        }
      }
      const sorted = Object.entries(probs).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
      if (sorted.length === 0) continue;
      const [bestChoice, bestConf] = sorted[0];
      consensus[q] = {
        type: "choice",
        choice: bestChoice,
        confidence: Number(bestConf.toFixed(4)),
        probabilities: Object.fromEntries(sorted.map(([k, v]) => [k, Number(v.toFixed(4))])),
        votes: withProbs.length,
      };
    } else if (kind === "score") {
      const vals = matching
        .map((a) => Number(a.score))
        .filter((v) => Number.isFinite(v));
      if (vals.length === 0) continue;
      const avg = vals.reduce((s, v) => s + v, 0) / vals.length;
      consensus[q] = {
        type: "score",
        score: Number(avg.toFixed(4)),
        legend: matching[0].legend,
        votes: vals.length,
      };
    }
  }
  return consensus;
}
