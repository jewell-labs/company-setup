#!/usr/bin/env bun
/**
 * Unified Company Core Eval Suite Runner (Bun + JS, typed NDJSON events).
 *
 * Orchestrates all canonical rule & system evals cleanly:
 *   - core       -> evals/rules/00-core.js           (grok/pi vague-prompt compliance)
 *   - systemone  -> evals/rules/00-core-systemone.js (oMLX SystemOne multimodal rule gates)
 *   - semver     -> evals/rules/01-semver.js         (SemVer 2.0.0 & Conventional Commits)
 *   - cloudflare -> evals/rules/02-cloudflare-cd.js  (Workers Static Assets live deploy & cleanup)
 *
 * Usage:
 *   bun evals/run.js [--suite all|core|systemone|semver|cloudflare] [--harness grok|pi|all] [--model <id>] [--no-stream]
 */

import { dirname, join } from "node:path";
import { parseEvalArgs } from "./lib/harness.js";

const EVALS_DIR = dirname(Bun.fileURLToPath(import.meta.url));

const SUITES = {
  core: { file: join(EVALS_DIR, "rules", "00-core.js"), supportsHarness: true },
  systemone: { file: join(EVALS_DIR, "rules", "00-core-systemone.js"), supportsHarness: false },
  semver: { file: join(EVALS_DIR, "rules", "01-semver.js"), supportsHarness: true },
  cloudflare: { file: join(EVALS_DIR, "rules", "02-cloudflare-cd.js"), supportsHarness: true },
};

function emit(type, data = {}) {
  process.stdout.write(JSON.stringify({ type, ts: new Date().toISOString(), ...data }) + "\n");
}

function main() {
  const opts = parseEvalArgs();
  const names = opts.suite === "all" ? Object.keys(SUITES) : [opts.suite];

  for (const n of names) {
    if (!SUITES[n]) {
      emit("error", { message: `Unknown suite '${n}'. Valid: ${Object.keys(SUITES).join(", ")}, all` });
      process.exit(1);
    }
  }

  emit("start", { runner: "evals/run.js", suites: names, harness: opts.harness, model: opts.model });

  let passedSuites = 0;
  let failedSuites = 0;

  for (const name of names) {
    const s = SUITES[name];
    const args = [process.execPath, s.file];
    if (s.supportsHarness) args.push("--harness", opts.harness);
    if (opts.model && name !== "systemone") args.push("--model", opts.model);
    if (opts.keepTmp) args.push("--keep-tmp");
    if (!opts.stream) args.push("--no-stream");

    emit("step", { suite: name, command: args.join(" ") });
    const t0 = Date.now();
    const res = Bun.spawnSync(args, { stdout: "inherit", stderr: "inherit" });
    const ok = res.exitCode === 0;
    if (ok) passedSuites++;
    else failedSuites++;
    emit("suite_done", { suite: name, passed: ok, exit_code: res.exitCode, duration_ms: Date.now() - t0 });
  }

  emit("done", { passed_suites: passedSuites, failed_suites: failedSuites });
  if (failedSuites > 0) process.exit(1);
}

main();
