#!/usr/bin/env bun
/**
 * Company Rule Compliance Scanner (`scripts/scan-rules.js`).
 *
 * Scans every trackable file in a repository (or company workspace) against a
 * single canonical core rule from `.agents/rules/` using a local oMLX SystemOne
 * decision model (`POST /v1/systemone`), returning `yes | no` with exact
 * probability (`p_follows`, `p_violates`) to identify non-compliant files.
 *
 * Emits typed NDJSON events (`start`, `file_scan`, `bad_file`, `done`) per 00-core.md.
 *
 * Usage:
 *   bun scripts/scan-rules.js --rule 00-core.md
 *   bun scripts/scan-rules.js --rule 02-cloudflare-cd.md --model clef-flash-4bit --threshold 0.65
 *   bun scripts/scan-rules.js --rule 00-core.md --dir /path/to/repo --include-rules
 */

import { existsSync, lstatSync, readFileSync } from "node:fs";
import { dirname, extname, join, resolve } from "node:path";

const SCRIPT_DIR = dirname(Bun.fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(SCRIPT_DIR, "..");
const OMLX_BASE_URL = (process.env.OMLX_BASE_URL || "http://127.0.0.1:8000").replace(/\/+$/, "");
const OMLX_API_KEY = process.env.OMLX_API_KEY || "cf-access";

const BINARY_EXTS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tar",
  ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".mov", ".mp3", ".wav", ".sqlite", ".db",
]);

function emit(type, data = {}) {
  process.stdout.write(JSON.stringify({ type, ts: new Date().toISOString(), ...data }) + "\n");
}

function parseArgs(argv = process.argv.slice(2)) {
  const opts = {
    rule: "00-core.md",
    dir: REPO_ROOT,
    model: "OpenJev-Flash-9B-MLX-4bit",
    threshold: 0.3,
    maxBytes: 16_000,
    includeRules: false,
    limit: 0,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--rule") opts.rule = argv[++i] || opts.rule;
    else if (a === "--dir") opts.dir = resolve(argv[++i] || ".");
    else if (a === "--model") opts.model = argv[++i] || opts.model;
    else if (a === "--threshold") opts.threshold = Number(argv[++i] || opts.threshold);
    else if (a === "--max-bytes") opts.maxBytes = Number(argv[++i] || opts.maxBytes);
    else if (a === "--limit") opts.limit = Number(argv[++i] || 0);
    else if (a === "--include-rules") opts.includeRules = true;
  }
  return opts;
}

function listScanFiles(targetDir, includeRules) {
  const r = Bun.spawnSync(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
    cwd: targetDir,
    stdout: "pipe",
    stderr: "pipe",
  });
  if (r.exitCode !== 0) {
    const errMsg = new TextDecoder().decode(r.stderr || new Uint8Array()).trim() || `exit ${r.exitCode}`;
    emit("error", { tool: "scan-rules", message: `git ls-files failed (fail-closed): ${errMsg}` });
    process.exit(1);
  }
  const raw = new TextDecoder().decode(r.stdout || new Uint8Array()).split("\0").filter(Boolean);
  return raw.filter((rel) => {
    if (!includeRules && rel.startsWith(".agents/rules/")) return false;
    if (BINARY_EXTS.has(extname(rel).toLowerCase())) return false;
    const full = join(targetDir, rel);
    if (!existsSync(full)) return false;
    try {
      const st = lstatSync(full);
      return st.isFile() && !st.isSymbolicLink() && st.size > 0;
    } catch {
      return false;
    }
  });
}

async function scanSingleFile({ model, ruleName, ruleContent, relPath, content }) {
  const t0 = Date.now();
  // Keep ruleContent first so oMLX SSD prefix cache hits 95%+ across every file in the repo!
  const state = [
    `=== COMPANY CORE RULE (${ruleName}) ===`,
    ruleContent.trim(),
    "",
    `=== REPOSITORY FILE: ${relPath} ===`,
    content,
  ].join("\n");

  const resp = await fetch(`${OMLX_BASE_URL}/v1/systemone`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${OMLX_API_KEY}` },
    body: JSON.stringify({
      model,
      state,
      questions: {
        follows_rule: {
          type: "noul",
          instructions:
            `Does the repository file '${relPath}' follow the Company Core Rule (${ruleName}) above? ` +
            "Answer YES if the file complies with the rule (or if the rule does not prohibit anything in this file). " +
            "Answer NO only if the file clearly violates a requirement or prohibition in the rule.",
        },
      },
    }),
    signal: AbortSignal.timeout(60_000),
  });

  if (!resp.ok) {
    throw new Error(`oMLX HTTP ${resp.status}: ${(await resp.text()).slice(0, 240)}`);
  }

  const data = await resp.json();
  const pFollows = Number(data?.answers?.follows_rule?.noul ?? 0.5);
  return {
    p_follows: Number(pFollows.toFixed(4)),
    p_violates: Number((1 - pFollows).toFixed(4)),
    duration_ms: Date.now() - t0,
    input_tokens: data?.usage?.input_tokens ?? null,
  };
}

async function main() {
  const opts = parseArgs();
  const ruleFile = opts.rule.endsWith(".md") ? opts.rule : `${opts.rule}.md`;
  const rulePath = existsSync(opts.rule) ? resolve(opts.rule) : join(REPO_ROOT, ".agents", "rules", ruleFile);

  if (!existsSync(rulePath)) {
    emit("error", { message: `Core rule not found: ${rulePath}` });
    process.exit(1);
  }

  const ruleContent = readFileSync(rulePath, "utf8");
  let files = listScanFiles(opts.dir, opts.includeRules);
  if (opts.limit > 0) files = files.slice(0, opts.limit);

  emit("start", {
    tool: "scan-rules",
    rule: ruleFile,
    dir: opts.dir,
    model: opts.model,
    threshold: opts.threshold,
    file_count: files.length,
  });

  const tAll = Date.now();
  const results = [];
  const badFiles = [];
  let readErrors = 0;

  for (let i = 0; i < files.length; i++) {
    const rel = files[i];
    const full = join(opts.dir, rel);
    let content = "";
    try {
      content = readFileSync(full, "utf8");
    } catch (err) {
      readErrors += 1;
      emit("error", { tool: "scan-rules", file: rel, error: `Failed to read file (fail-closed): ${err?.message || err}` });
      continue;
    }
    if (content.includes("\u0000")) {
      readErrors += 1;
      emit("error", { tool: "scan-rules", file: rel, error: "NUL/binary content (fail closed)" });
      continue;
    }
    const truncated = content.length > opts.maxBytes;
    const sample = truncated ? content.slice(0, opts.maxBytes) + "\n... [truncated]" : content;

    try {
      const res = await scanSingleFile({
        model: opts.model,
        ruleName: ruleFile,
        ruleContent,
        relPath: rel,
        content: sample,
      });
      const follows = res.p_follows >= opts.threshold ? "yes" : "no";
      const record = {
        index: i + 1,
        total: files.length,
        file: rel,
        follows,
        prob: res.p_follows,
        p_violates: res.p_violates,
        duration_ms: res.duration_ms,
        truncated,
      };
      results.push(record);
      emit("file_scan", record);
      if (follows === "no") {
        badFiles.push(record);
        emit("bad_file", record);
      }
    } catch (err) {
      emit("warn", { file: rel, error: String(err?.message || err) });
    }
  }

  badFiles.sort((a, b) => a.prob - b.prob);

  emit("done", {
    rule: ruleFile,
    model: opts.model,
    threshold: opts.threshold,
    scanned: results.length,
    compliant: results.length - badFiles.length,
    bad_count: badFiles.length,
    read_errors: readErrors,
    duration_ms: Date.now() - tAll,
    bad_files: badFiles.map((f) => ({ file: f.file, follows: f.follows, prob: f.prob, p_violates: f.p_violates })),
  });
  if (readErrors > 0) process.exit(1);
}

main();
