/**
 * Cloudflare Evals Stream & Routing Client (zero local DB).
 *
 * Streams eval results directly to `https://<evals.subdomain>.<company.apex>/api/runs`
 * and queries runtime model routing decisions from `/api/recommend`.
 */

import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const LIB_DIR = dirname(Bun.fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(LIB_DIR, "..", "..");

function readTomlValue(filePath, section) {
  if (!existsSync(filePath)) return "";
  const text = readFileSync(filePath, "utf8");
  const escaped = section.replace(/\./g, "\\.");
  const m = text.match(new RegExp(`\\[${escaped}\\][\\s\\S]*?value\\s*=\\s*"([^"]*)"`));
  return m?.[1] || "";
}

export function resolveEvalsUrl() {
  if (process.env.COMPANY_EVALS_URL) return process.env.COMPANY_EVALS_URL.replace(/\/+$/, "");
  const localCfg = join(REPO_ROOT, "config.local.toml");
  const baseCfg = join(REPO_ROOT, "config.toml");
  const apex = readTomlValue(localCfg, "company.apex") || readTomlValue(baseCfg, "company.apex");
  const sub = readTomlValue(localCfg, "evals.subdomain") || readTomlValue(baseCfg, "evals.subdomain") || "bench";
  if (!apex || apex === "acme.example") return "";
  return `https://${sub}.${apex}`;
}

export async function streamEvalRun(run, opts = {}) {
  const baseUrl = (opts.url || resolveEvalsUrl()).replace(/\/+$/, "");
  if (!baseUrl) return { ok: false, skipped: true, reason: "no_evals_url" };

  const headers = { "content-type": "application/json" };
  const token = opts.token || process.env.EVALS_INGEST_TOKEN || "";
  if (token) headers.authorization = `Bearer ${token}`;

  try {
    const resp = await fetch(`${baseUrl}/api/runs`, {
      method: "POST",
      headers,
      body: JSON.stringify(run),
      signal: AbortSignal.timeout(8000),
    });
    if (!resp.ok) return { ok: false, status: resp.status };
    const data = await resp.json();
    return { ok: true, ...data };
  } catch (err) {
    return { ok: false, error: String(err) };
  }
}

export async function queryRecommendedModel(taskCategory, opts = {}) {
  const baseUrl = (opts.url || resolveEvalsUrl()).replace(/\/+$/, "");
  if (!baseUrl) return { ok: false, decision: "cloud", reason: "no_evals_url" };

  try {
    const resp = await fetch(
      `${baseUrl}/api/recommend?task_category=${encodeURIComponent(taskCategory)}`,
      { signal: AbortSignal.timeout(5000) }
    );
    if (!resp.ok) return { ok: false, decision: "cloud", reason: `http_${resp.status}` };
    return { ok: true, ...(await resp.json()) };
  } catch (err) {
    return { ok: false, decision: "cloud", reason: String(err) };
  }
}
