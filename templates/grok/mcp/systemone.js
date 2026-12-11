/**
 * Canonical SystemOne Multimodal Decision helpers.
 * Pure JS, zero dependencies — shared by `.grok/mcp/omlx-local-mcp.js` (Bun)
 * and `apps/evals-bench/src/index.js` (Cloudflare Worker).
 */

export const SYSTEM_ONE_MODELS = {
  multimodal: ["clef-flash-4bit", "Qwen3.5-9B-4bit"],
  text: ["OpenJev-Flash-9B-MLX-4bit", "clef-flash-4bit", "Qwen3.5-9B-4bit"],
};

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

export function mergeSystemOneConsensus(results) {
  const valid = results.filter((r) => r.ok && r.answers);
  if (valid.length === 0) return {};
  if (valid.length === 1) return valid[0].answers;

  const consensus = {};
  for (const q of Object.keys(valid[0].answers)) {
    const first = valid[0].answers[q];
    if (!first) continue;
    if (first.type === "noul") {
      const avg = valid.reduce((s, r) => s + Number(r.answers[q]?.noul ?? 0.5), 0) / valid.length;
      consensus[q] = { type: "noul", noul: Number(avg.toFixed(4)), decision: avg >= 0.5 };
    } else if (first.type === "choice") {
      const probs = {};
      for (const r of valid) {
        const p = r.answers[q]?.probabilities || {};
        for (const [k, v] of Object.entries(p)) probs[k] = (probs[k] || 0) + Number(v) / valid.length;
      }
      const best = Object.entries(probs).sort((a, b) => b[1] - a[1])[0] || ["", 0];
      consensus[q] = {
        type: "choice",
        choice: best[0],
        confidence: Number(best[1].toFixed(4)),
        probabilities: Object.fromEntries(Object.entries(probs).map(([k, v]) => [k, Number(v.toFixed(4))])),
      };
    } else if (first.type === "score") {
      const avg = valid.reduce((s, r) => s + Number(r.answers[q]?.score ?? 0), 0) / valid.length;
      consensus[q] = { type: "score", score: Number(avg.toFixed(4)), legend: first.legend };
    }
  }
  return consensus;
}
