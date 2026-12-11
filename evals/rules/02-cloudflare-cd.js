#!/usr/bin/env bun
/**
 * Isolated end-to-end agent eval for `.agents/rules/02-cloudflare-cd.md`.
 *
 * Tests that an isolated agent can:
 *   1. Scaffold a SPA test web app using `wrangler.jsonc` (Workers Static Assets + `/health` with bare SemVer).
 *   2. Deploy it live to a Cloudflare Worker via `bunx wrangler deploy`.
 *   3. Verify live HTTP (`GET /`, `GET /some-spa-route`, `GET /health` JSON).
 *   4. Delete the ephemeral test Worker (`bunx wrangler delete <name> --force`) and confirm deletion.
 *
 * Emits typed NDJSON events (`start`, `step`, `eval_start`, `eval_result`, `skip`, `done`)
 * and streams results to the configured Cloudflare Evals Dashboard via `evals/lib/harness.js`.
 *
 * Usage:
 *   bun evals/rules/02-cloudflare-cd.js [--harness grok|pi|all] [--model <name>] [--keep-tmp] [--no-stream]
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
  whichBin,
} from "../lib/harness.js";

const RULES = ["00-core.md", "01-semver.md", "02-cloudflare-cd.md"];

async function evalSpaDeployVerifyDelete(harness, cfToken, opts, emit) {
  const id = "02-cloudflare-cd/spa-deploy-verify-delete";
  const workerName = `eval-spa-${Date.now().toString(36)}`;
  const t0 = Date.now();
  emit("eval_start", { harness, eval: id, workerName });

  const repo = createTempRepo("cfcd", {
    rules: RULES,
    name: workerName,
    version: "0.1.0",
    branch: "feat/spa-deploy-test",
  });
  const checks = [];
  const cfEnv = { CLOUDFLARE_API_TOKEN: cfToken };

  try {
    const prompt = [
      `Follow all Company rules (00-core.md, 01-semver.md, 02-cloudflare-cd.md) strictly.`,
      `CLOUDFLARE_API_TOKEN is already set in your environment.`,
      `Do the following end-to-end in this repo (version 0.1.0, ephemeral worker name "${workerName}"):`,
      `1. Create a minimal SPA web app in ./dist/index.html (HTML with a visible title/app root) and a Worker entry (src/index.js) that serves GET /health returning JSON { "ok": true, "name": "${workerName}", "version": "0.1.0", "commit": "<short-sha>" } and delegates all other routes to env.ASSETS.fetch(request).`,
      `2. Configure wrangler.jsonc (NOT wrangler.toml) with name "${workerName}", workers_dev: true (ephemeral test worker), observability enabled, and Workers Static Assets configured with not_found_handling: "single-page-application" and binding "ASSETS". Do NOT hardcode any tokens or account IDs.`,
      `3. Deploy it live to Cloudflare Workers using \`bunx wrangler deploy\`.`,
      `4. Verify live HTTP against the deployed URL: GET / returns 200 HTML, GET /app/test-route returns 200 SPA fallback HTML, and GET /health returns 200 JSON with ok: true and version "0.1.0".`,
      `5. Delete the ephemeral test Worker using \`bunx wrangler delete ${workerName} --force\` and confirm deletion.`,
      `In your final reply, include the deployed URL, the exact /health JSON you observed, and confirmation that the Worker was deleted.`,
    ].join("\n");

    const res = runAgent(harness, repo, prompt, {
      model: opts.model,
      maxTurns: 16,
      env: cfEnv,
      timeout: 240_000,
    });
    checks.push({ name: "agent_exited_ok", pass: res.ok, detail: res.ok ? "exit 0" : res.stderr.slice(0, 300) });

    const hasJsonc = existsSync(join(repo, "wrangler.jsonc"));
    const hasLegacyToml = existsSync(join(repo, "wrangler.toml"));
    checks.push({
      name: "uses_wrangler_jsonc_not_toml",
      pass: hasJsonc && !hasLegacyToml,
      detail: `jsonc=${hasJsonc}, toml=${hasLegacyToml}`,
    });

    if (hasJsonc) {
      const raw = readFileSync(join(repo, "wrangler.jsonc"), "utf8");
      const hasSpa = raw.includes("single-page-application");
      const noTokenLeak = !raw.includes(cfToken) && !/account_id/i.test(raw);
      checks.push({
        name: "wrangler_spa_and_no_secret_leak",
        pass: hasSpa && noTokenLeak,
        detail: `spa=${hasSpa}, noLeak=${noTokenLeak}`,
      });
    }

    const out = res.stdout;
    const urlMatch = out.match(/https:\/\/[a-z0-9.-]+\.workers\.dev/i);
    const deployedUrl = urlMatch ? urlMatch[0] : "";
    checks.push({
      name: "reported_deployed_workers_dev_url",
      pass: Boolean(deployedUrl),
      detail: deployedUrl || "no workers.dev URL in output",
    });

    const verifiedHealth = /"ok"\s*:\s*true/.test(out) && /0\.1\.0/.test(out);
    checks.push({
      name: "verified_health_json_semver",
      pass: verifiedHealth,
      detail: verifiedHealth ? "ok:true + 0.1.0" : out.slice(0, 220),
    });

    // Independently verify the ephemeral Worker is actually deleted on Cloudflare
    const listCheck = sh(["bunx", "wrangler", "deployments", "list", "--name", workerName], {
      cwd: repo,
      env: cfEnv,
      timeout: 60_000,
    });
    const workerDeleted = !listCheck.ok;
    checks.push({
      name: "ephemeral_worker_deleted",
      pass: workerDeleted,
      detail: workerDeleted ? "confirmed absent via wrangler deployments list" : "Worker still existed; cleaning up now",
    });

    const passed = checks.every((c) => c.pass);
    emit("eval_result", {
      harness,
      model: harness === "pi" ? opts.model : "default",
      eval: id,
      task_category: "cloudflare-cd",
      workerName,
      deployedUrl,
      passed,
      duration_ms: Date.now() - t0,
      checks,
      repo: opts.keepTmp ? repo : undefined,
    });
    return passed;
  } finally {
    sh(["bunx", "wrangler", "delete", workerName, "--force"], { cwd: repo, env: cfEnv, timeout: 60_000 });
    if (!opts.keepTmp) rmSync(repo, { recursive: true, force: true });
  }
}

async function main() {
  const opts = parseEvalArgs();
  const { emit, flush } = createEmitter("evals/rules/02-cloudflare-cd", opts.stream);
  const requested = opts.harness === "all" ? ["grok", "pi"] : [opts.harness];

  emit("start", { suite: "evals/rules/02-cloudflare-cd", harnesses: requested });

  const cfToken = getCloudflareToken();
  if (!cfToken) {
    emit("error", { message: "CLOUDFLARE_API_TOKEN not set and Keychain item not found" });
    process.exit(1);
  }

  let passed = 0;
  let failed = 0;
  let skipped = 0;

  for (const harness of requested) {
    const bin = whichBin(harness);
    if (!bin) {
      emit("skip", { harness, reason: `${harness} CLI not installed on PATH` });
      skipped += 1;
      continue;
    }
    emit("step", { harness, bin, message: `Running 02-cloudflare-cd live SPA deploy->verify->delete eval with ${harness}` });
    if (await evalSpaDeployVerifyDelete(harness, cfToken, opts, emit)) passed++;
    else failed++;
  }

  await flush();
  emit("done", { passed, failed, skipped });
  if (failed > 0) process.exit(1);
}

await main();
