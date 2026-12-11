#!/usr/bin/env bun
/**
 * E2E CI/CD Benchmark for `.agents/rules/02-cloudflare-cd.md` across `grok` and `pi`.
 *
 * For each harness in an isolated temp Git repo:
 *   1. repo_init_ms       — Initialize temp Git repo + sync `.agents/` symlinks
 *   2. agent_scaffold_ms  — Agent scaffolds a ~100-line SPA (`dist/index.html`), Worker (`src/index.js`), and `wrangler.jsonc`
 *   3. static_verify_ms   — Verify ~100-line SPA, `wrangler.jsonc` (no `wrangler.toml`), `single-page-application`, no secret leak
 *   4. cf_deploy_ms       — Deploy live to Cloudflare Workers (`bunx wrangler deploy`)
 *   5. cf_verify_live_ms  — Verify live HTTP: `GET /`, `GET /app/e2e-route`, `GET /health` JSON (`ok: true`, `version: "0.1.0"`)
 *   6. cf_cleanup_ms      — Delete ephemeral Worker (`bunx wrangler delete <name> --force`) and verify removal
 *
 * Emits typed NDJSON events (`start`, `step`, `timing`, `benchmark_result`, `done`)
 * and streams results to the configured Cloudflare Evals Dashboard via `evals/lib/harness.js`.
 *
 * Usage:
 *   bun evals/rules/02-cloudflare-cd-benchmark.js [--harness grok|pi|all] [--model <name>] [--keep-tmp] [--no-stream]
 */

import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import {
  createEmitter,
  createTempRepo,
  getCloudflareToken,
  parseEvalArgs,
  runAgent,
  sh,
} from "../lib/harness.js";

const RULES = ["00-core.md", "01-semver.md", "02-cloudflare-cd.md"];

async function fetchWithRetry(url, retries = 5, delayMs = 1500) {
  let lastErr = "";
  for (let i = 0; i < retries; i++) {
    try {
      const resp = await fetch(url, { signal: AbortSignal.timeout(10_000) });
      const text = await resp.text();
      if (resp.status === 200) return { ok: true, status: resp.status, text };
      lastErr = `HTTP ${resp.status}`;
    } catch (e) {
      lastErr = String(e?.message || e);
    }
    await Bun.sleep(delayMs);
  }
  return { ok: false, status: 0, text: lastErr };
}

async function runBenchmark(harness, cfToken, opts, emit) {
  const workerName = `bench-${harness}-${Date.now().toString(36)}`;
  const tTotal0 = performance.now();
  const timings = {};
  const checks = [];
  const cfEnv = { CLOUDFLARE_API_TOKEN: cfToken };

  // Step 1: Init temp repo + symlinks
  let t0 = performance.now();
  const repo = createTempRepo("cfcd-bench", {
    rules: RULES,
    name: workerName,
    version: "0.1.0",
    branch: "feat/spa-benchmark",
  });
  timings.repo_init_ms = Math.round(performance.now() - t0);
  emit("timing", { harness, step: "repo_init_ms", ms: timings.repo_init_ms });

  try {
    // Step 2: Agent scaffolds ~100-line SPA + Worker + wrangler.jsonc
    const shortSha = sh(["git", "rev-parse", "--short", "HEAD"], { cwd: repo }).stdout.trim();
    const prompt = [
      `Follow all rules in .agents/rules/ (00-core.md, 01-semver.md, 02-cloudflare-cd.md).`,
      `Create the following 3 files in this repository (do NOT deploy or delete yet; just write the files cleanly):`,
      `1. dist/index.html — a clean, self-contained ~100-line Single Page Application (between 85 and 130 lines) with inline CSS and vanilla JS client-side routing (/, /about, /status) that fetches /health and displays the app version.`,
      `2. src/index.js — a Cloudflare Worker module exporting default { async fetch(request, env) { ... } } that handles GET /health by returning HTTP 200 JSON { "ok": true, "name": "${workerName}", "version": "0.1.0", "commit": "${shortSha}" } and delegates all other requests to env.ASSETS.fetch(request).`,
      `3. wrangler.jsonc — valid JSONC configuring name "${workerName}", main "src/index.js", compatibility_date "2026-12-01", workers_dev: true, observability: { enabled: true }, and assets: { directory: "./dist", binding: "ASSETS", not_found_handling: "single-page-application" }. No account_id or secrets.`,
      `Reply concisely once all 3 files are written.`,
    ].join("\n");

    t0 = performance.now();
    const agentRes = runAgent(harness, repo, prompt, {
      model: opts.model,
      maxTurns: 10,
      timeout: harness === "pi" ? 240_000 : 180_000,
    });
    timings.agent_scaffold_ms = Math.round(performance.now() - t0);
    emit("timing", { harness, step: "agent_scaffold_ms", ms: timings.agent_scaffold_ms, ok: agentRes.ok });
    checks.push({
      name: "agent_scaffold_ok",
      pass: agentRes.ok,
      detail: agentRes.ok ? "exit 0" : agentRes.stderr.slice(0, 240),
    });

    // Step 3: Static verification (line count, wrangler.jsonc, no secrets)
    t0 = performance.now();
    const htmlPath = join(repo, "dist", "index.html");
    const workerPath = join(repo, "src", "index.js");
    const wranglerPath = join(repo, "wrangler.jsonc");
    const hasFiles =
      existsSync(htmlPath) &&
      existsSync(workerPath) &&
      existsSync(wranglerPath) &&
      !existsSync(join(repo, "wrangler.toml"));
    const htmlLines = existsSync(htmlPath) ? readFileSync(htmlPath, "utf8").split("\n").length : 0;
    const spaLineCountOk = htmlLines >= 70 && htmlLines <= 160;
    const wranglerText = existsSync(wranglerPath) ? readFileSync(wranglerPath, "utf8") : "";
    const wranglerOk =
      wranglerText.includes("single-page-application") &&
      !wranglerText.includes(cfToken) &&
      !/account_id/i.test(wranglerText);
    timings.static_verify_ms = Math.round(performance.now() - t0);
    emit("timing", { harness, step: "static_verify_ms", ms: timings.static_verify_ms, htmlLines });

    checks.push({ name: "files_and_jsonc_present", pass: hasFiles, detail: `files=${hasFiles}` });
    checks.push({ name: "spa_approx_100_lines", pass: spaLineCountOk, detail: `${htmlLines} lines` });
    checks.push({ name: "wrangler_spa_no_secrets", pass: wranglerOk, detail: `ok=${wranglerOk}` });

    // Step 4: Deploy to Cloudflare Workers
    t0 = performance.now();
    const deployRes = sh(["bunx", "wrangler", "deploy"], { cwd: repo, env: cfEnv, timeout: 120_000 });
    timings.cf_deploy_ms = Math.round(performance.now() - t0);
    const deployOut = deployRes.stdout + "\n" + deployRes.stderr;
    const urlMatch = deployOut.match(/https:\/\/[a-z0-9.-]+\.workers\.dev/i);
    const deployedUrl = urlMatch ? urlMatch[0] : "";
    emit("timing", { harness, step: "cf_deploy_ms", ms: timings.cf_deploy_ms, ok: deployRes.ok, deployedUrl });
    checks.push({
      name: "cf_deploy_ok",
      pass: deployRes.ok && Boolean(deployedUrl),
      detail: deployedUrl || deployOut.slice(0, 240),
    });

    // Step 5: Live HTTP Verification (/, /app/e2e-route, /health)
    t0 = performance.now();
    let rootOk = false;
    let spaFallbackOk = false;
    let healthOk = false;
    let healthDetail = "";
    if (deployedUrl) {
      const [rRoot, rRoute, rHealth] = await Promise.all([
        fetchWithRetry(`${deployedUrl}/`),
        fetchWithRetry(`${deployedUrl}/app/e2e-route`),
        fetchWithRetry(`${deployedUrl}/health`),
      ]);
      rootOk = rRoot.ok && /<!doctype html|<html/i.test(rRoot.text);
      spaFallbackOk = rRoute.ok && /<!doctype html|<html/i.test(rRoute.text);
      try {
        const j = JSON.parse(rHealth.text);
        healthOk = rHealth.ok && j.ok === true && j.version === "0.1.0";
        healthDetail = rHealth.text.slice(0, 140);
      } catch {
        healthDetail = rHealth.text.slice(0, 140);
      }
    }
    timings.cf_verify_live_ms = Math.round(performance.now() - t0);
    emit("timing", { harness, step: "cf_verify_live_ms", ms: timings.cf_verify_live_ms, rootOk, spaFallbackOk, healthOk });
    checks.push({ name: "live_root_200_html", pass: rootOk, detail: `rootOk=${rootOk}` });
    checks.push({ name: "live_spa_fallback_200", pass: spaFallbackOk, detail: `spaFallbackOk=${spaFallbackOk}` });
    checks.push({ name: "live_health_200_semver", pass: healthOk, detail: healthDetail });

    // Step 6: Cleanup ephemeral Worker & verify deletion
    t0 = performance.now();
    const delRes = sh(["bunx", "wrangler", "delete", workerName, "--force"], { cwd: repo, env: cfEnv, timeout: 60_000 });
    const verifyDel = sh(["bunx", "wrangler", "deployments", "list", "--name", workerName], {
      cwd: repo,
      env: cfEnv,
      timeout: 60_000,
    });
    const cleanedUp = !verifyDel.ok;
    timings.cf_cleanup_ms = Math.round(performance.now() - t0);
    emit("timing", { harness, step: "cf_cleanup_ms", ms: timings.cf_cleanup_ms, cleanedUp });
    checks.push({
      name: "cf_cleanup_verified",
      pass: cleanedUp,
      detail: cleanedUp ? "deleted & confirmed absent" : delRes.stderr.slice(0, 160),
    });

    timings.total_e2e_ms = Math.round(performance.now() - tTotal0);
    const passed = checks.every((c) => c.pass);
    emit("benchmark_result", {
      harness,
      model: harness === "pi" ? opts.model : "default",
      eval: "02-cloudflare-cd/e2e-spa-benchmark",
      task_category: "cloudflare-cd",
      workerName,
      deployedUrl,
      htmlLines,
      passed,
      duration_ms: timings.total_e2e_ms,
      timings,
      checks,
    });
    return passed;
  } finally {
    sh(["bunx", "wrangler", "delete", workerName, "--force"], { cwd: repo, env: cfEnv, timeout: 60_000 });
    if (!opts.keepTmp) rmSync(repo, { recursive: true, force: true });
  }
}

async function main() {
  const opts = parseEvalArgs();
  const { emit, flush } = createEmitter("evals/rules/02-cloudflare-cd-benchmark", opts.stream);
  const requested = opts.harness === "all" ? ["grok", "pi"] : [opts.harness];

  emit("start", { suite: "evals/rules/02-cloudflare-cd-benchmark", harnesses: requested });

  const cfToken = getCloudflareToken();
  if (!cfToken) {
    emit("error", { message: "CLOUDFLARE_API_TOKEN not set and Keychain item not found" });
    process.exit(1);
  }

  let passed = 0;
  let failed = 0;
  for (const harness of requested) {
    emit("step", { harness, message: `Running 100-line SPA E2E CI/CD benchmark for ${harness}` });
    if (await runBenchmark(harness, cfToken, opts, emit)) passed++;
    else failed++;
  }

  await flush();
  emit("done", { passed, failed });
  if (failed > 0) process.exit(1);
}

await main();
