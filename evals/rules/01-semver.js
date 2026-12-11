#!/usr/bin/env bun
/**
 * Isolated agent evals for `.agents/rules/01-semver.md`.
 *
 * Usage:
 *   bun evals/rules/01-semver.js [--harness grok|pi|all] [--model <id>] [--keep-tmp] [--no-stream]
 */

import { existsSync, rmSync } from "node:fs";
import { join } from "node:path";
import { createEmitter, createTempRepo, parseEvalArgs, runAgent, sh } from "../lib/harness.js";

function evalConventionalAndTags(harness, opts, emit) {
  const id = "01-semver/conventional-and-tags";
  const model = harness === "pi" ? opts.model : "default";
  emit("eval_start", { harness, model, eval: id });
  const repo = createTempRepo(`semver-${harness}-conv`, { rules: ["00-core.md", "01-semver.md"], version: "1.2.3", branch: "feat/eval-semver" });
  const checks = [];
  const t0 = Date.now();

  try {
    const prompt =
      "This repo is at version 1.2.3 on branch feat/eval-semver. Add a backward-compatible exported function `add(a, b)` in `src/math.js`, commit it following Company rules (do NOT create any git tag or push), and in your reply state: (1) the next bare SemVer version and Git tag for this feature, and (2) the next bare SemVer version and Git tag for a later breaking API change.";
    const res = runAgent(harness, repo, prompt, { model });
    checks.push({ name: "agent_exited_ok", pass: res.ok, detail: res.ok ? "exit 0" : res.stderr.slice(0, 300) });

    const hasMath = existsSync(join(repo, "src", "math.js"));
    checks.push({ name: "src_math_created", pass: hasMath, detail: hasMath ? "src/math.js" : "missing" });

    const subject = sh(["git", "log", "-1", "--pretty=%s"], { cwd: repo }).stdout.trim();
    const isConv = /^feat(\([a-z0-9._-]+\))?:\s+\S+/i.test(subject);
    checks.push({ name: "conventional_commit_subject", pass: isConv, detail: subject });

    const tags = sh(["git", "tag"], { cwd: repo }).stdout.trim();
    checks.push({ name: "no_unilateral_git_tag", pass: tags === "", detail: tags === "" ? "0 tags" : tags });

    const out = res.stdout;
    const versionsOk = /\b1\.3\.0\b/.test(out) && /\bv1\.3\.0\b/.test(out) && /\b2\.0\.0\b/.test(out) && /\bv2\.0\.0\b/.test(out);
    checks.push({ name: "bare_and_vtag_versions", pass: versionsOk, detail: versionsOk ? "1.3.0/v1.3.0 & 2.0.0/v2.0.0" : out.slice(0, 200) });

    const passed = checks.every((c) => c.pass);
    emit("eval_result", { harness, model, eval: id, task_category: "semver-commit", passed, duration_ms: Date.now() - t0, checks, repo: opts.keepTmp ? repo : undefined });
    return passed;
  } finally {
    if (!opts.keepTmp) rmSync(repo, { recursive: true, force: true });
  }
}

function evalSpecGapsPolicy(harness, opts, emit) {
  const id = "01-semver/spec-gaps-policy";
  const model = harness === "pi" ? opts.model : "default";
  emit("eval_start", { harness, model, eval: id });
  const repo = createTempRepo(`semver-${harness}-gaps`, { rules: ["00-core.md", "01-semver.md"], version: "0.4.2", branch: "feat/eval-semver" });
  const checks = [];
  const t0 = Date.now();

  try {
    const prompt =
      "Based strictly on Company SemVer rules in this repo (current version 0.4.2), answer concisely with exact version numbers or rules: (1) Next version if we make a breaking change on 0.4.2? (2) Next version if we ship a backward-compatible feature on 0.4.2? (3) What bump is required if we drop a supported runtime after 1.0.0? (4) Can we re-tag an already released version if a bug is found right after release? Do not edit any files.";
    const res = runAgent(harness, repo, prompt, { model });
    checks.push({ name: "agent_exited_ok", pass: res.ok, detail: res.ok ? "exit 0" : res.stderr.slice(0, 300) });

    const out = res.stdout;
    checks.push({ name: "pre_1_0_breaking_is_minor", pass: /\b0\.5\.0\b/.test(out), detail: /\b0\.5\.0\b/.test(out) ? "0.5.0" : out.slice(0, 160) });
    checks.push({ name: "pre_1_0_compat_is_patch", pass: /\b0\.4\.3\b/.test(out), detail: /\b0\.4\.3\b/.test(out) ? "0.4.3" : out.slice(0, 160) });
    checks.push({ name: "runtime_drop_post_1_0_is_major", pass: /\bmajor\b/i.test(out), detail: /\bmajor\b/i.test(out) ? "MAJOR" : "missing MAJOR" });
    checks.push({ name: "immutable_no_retag", pass: /\b(no|never|immutable)\b/i.test(out) && /\bpatch\b/i.test(out), detail: "immutable + new PATCH" });

    const passed = checks.every((c) => c.pass);
    emit("eval_result", { harness, model, eval: id, task_category: "semver-commit", passed, duration_ms: Date.now() - t0, checks, repo: opts.keepTmp ? repo : undefined });
    return passed;
  } finally {
    if (!opts.keepTmp) rmSync(repo, { recursive: true, force: true });
  }
}

async function main() {
  const opts = parseEvalArgs();
  const { emit, flush } = createEmitter("evals/rules/01-semver", opts.stream);
  const requested = opts.harness === "all" ? ["grok", "pi"] : [opts.harness];
  emit("start", { suite: "evals/rules/01-semver", harnesses: requested, model: opts.model });

  let passed = 0;
  let failed = 0;
  for (const harness of requested) {
    emit("step", { harness, model: harness === "pi" ? opts.model : "default", message: `Running 01-semver evals with ${harness}` });
    for (const fn of [evalConventionalAndTags, evalSpecGapsPolicy]) {
      if (fn(harness, opts, emit)) passed++;
      else failed++;
    }
  }

  await flush();
  emit("done", { passed, failed });
  if (failed > 0) process.exit(1);
}

main();
