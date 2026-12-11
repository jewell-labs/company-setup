#!/usr/bin/env bun
/**
 * Open Factory Spec (v0.1) Runtime & Validator (`scripts/ofs.js`).
 *
 * Zero-dependency Bun CLI for validating, inspecting, and running scorers
 * against the root `factory.yaml`, `workers/`, `stages/`, `scorers/`, and
 * `benchmarks/` tree.
 *
 * Emits canonical typed NDJSON:
 *   {"type":"start"|"step"|"progress"|"warn"|"error"|"done","ts":"...","data":{...}}
 *
 * Usage:
 *   bun scripts/ofs.js validate [--root <dir>]
 *   bun scripts/ofs.js inspect [--root <dir>]
 *   bun scripts/ofs.js run-scorer <slug> [--target <path>] [--root <dir>] [--no-omlx] [--limit <n>]
 */

import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { dirname, extname, join, relative, resolve } from "node:path";

const SCRIPT_DIR = dirname(Bun.fileURLToPath(import.meta.url));
export const DEFAULT_ROOT = resolve(SCRIPT_DIR, "..");

const ALLOWED_WORKER_ROLES = new Set(["foreman", "implement", "review", "custom"]);
const FORBIDDEN_SECRET_KEYS = new Set([
  "value",
  "secret",
  "token",
  "apikey",
  "api_key",
  "password",
  "privatekey",
  "private_key",
]);

const INLINE_SECRET_PATTERNS = [
  { id: "private-key", regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  {
    id: "api-token",
    regex:
      /\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{16,}|sk_test_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-ant-[A-Za-z0-9-]{16,})\b/,
  },
];

const IGNORED_DIRS = new Set([".git", "node_modules", ".wrangler", "dist"]);

export function emitEvent(type, data = {}) {
  process.stdout.write(JSON.stringify({ type, ts: new Date().toISOString(), data }) + "\n");
}

export function parseYaml(text, sourceLabel = "yaml") {
  try {
    return Bun.YAML.parse(text);
  } catch (err) {
    throw new Error(`Failed to parse YAML (${sourceLabel}): ${err?.message || err}`);
  }
}

export function parseFrontmatter(markdown, sourceLabel = "markdown") {
  const match = markdown.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
  if (!match) {
    throw new Error(`Missing YAML frontmatter in ${sourceLabel}`);
  }
  const frontmatter = parseYaml(match[1], sourceLabel);
  if (!frontmatter || typeof frontmatter !== "object" || Array.isArray(frontmatter)) {
    throw new Error(`Frontmatter must be a YAML mapping in ${sourceLabel}`);
  }
  return {
    frontmatter,
    body: markdown.slice(match[0].length).trim(),
  };
}

function isValidScore(val) {
  return typeof val === "number" && Number.isFinite(val) && val >= 0 && val <= 1;
}

function listSubdirs(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((name) => {
      const full = join(dir, name);
      try {
        return lstatSync(full).isDirectory();
      } catch {
        return false;
      }
    })
    .sort();
}

function walkFiles(rootDir, relStart = "") {
  const startAbs = relStart ? join(rootDir, relStart) : rootDir;
  if (!existsSync(startAbs)) return [];
  const st = lstatSync(startAbs);
  if (st.isFile()) return [relStart || "."];
  if (!st.isDirectory()) return [];

  const out = [];
  const stack = [startAbs];
  while (stack.length > 0) {
    const cur = stack.pop();
    for (const entry of readdirSync(cur)) {
      if (IGNORED_DIRS.has(entry)) continue;
      const full = join(cur, entry);
      let est;
      try {
        est = lstatSync(full);
      } catch {
        continue;
      }
      if (est.isSymbolicLink()) continue;
      if (est.isDirectory()) stack.push(full);
      else if (est.isFile()) out.push(relative(rootDir, full).replaceAll("\\", "/"));
    }
  }
  return out.sort();
}

function listTargetFiles(targetDir) {
  if (existsSync(join(targetDir, ".git"))) {
    const r = Bun.spawnSync(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
      cwd: targetDir,
      stdout: "pipe",
      stderr: "pipe",
    });
    if (r.exitCode === 0) {
      return new TextDecoder()
        .decode(r.stdout || new Uint8Array())
        .split("\0")
        .filter(Boolean)
        .filter((rel) => {
          const full = join(targetDir, rel);
          try {
            const st = lstatSync(full);
            return st.isFile() && !st.isSymbolicLink();
          } catch {
            return false;
          }
        })
        .sort();
    }
  }
  return walkFiles(targetDir);
}

function scanObjectForSecretKeys(obj, pathPrefix, findings) {
  if (!obj || typeof obj !== "object") return;
  if (Array.isArray(obj)) {
    obj.forEach((item, idx) => scanObjectForSecretKeys(item, `${pathPrefix}[${idx}]`, findings));
    return;
  }
  for (const [key, val] of Object.entries(obj)) {
    const lower = key.toLowerCase();
    const fieldPath = pathPrefix ? `${pathPrefix}.${key}` : key;
    if (FORBIDDEN_SECRET_KEYS.has(lower) && val !== null && val !== undefined && String(val).trim() !== "") {
      findings.push(`Inline secret field '${fieldPath}' is forbidden (declare secret names only)`);
    }
    if (val && typeof val === "object") {
      scanObjectForSecretKeys(val, fieldPath, findings);
    }
  }
}

export function scanPathsForInlineSecrets(rootDir, relPaths) {
  const findings = [];
  for (const rel of relPaths) {
    const files = walkFiles(rootDir, rel);
    for (const file of files) {
      const abs = join(rootDir, file);
      let text = "";
      try {
        text = readFileSync(abs, "utf8");
      } catch {
        continue;
      }
      if (text.includes("\0")) continue;
      for (const pat of INLINE_SECRET_PATTERNS) {
        if (pat.regex.test(text)) {
          findings.push(`${file}: matched forbidden inline secret pattern (${pat.id})`);
        }
      }
      if (file === "factory.yaml") {
        try {
          const parsed = parseYaml(text, file);
          if (Array.isArray(parsed?.secrets)) {
            scanObjectForSecretKeys(parsed.secrets, "factory.yaml:secrets", findings);
          }
          if (parsed?.mcpServers && typeof parsed.mcpServers === "object") {
            scanObjectForSecretKeys(parsed.mcpServers, "factory.yaml:mcpServers", findings);
          }
        } catch {
          // Parse errors are reported by the main validator.
        }
      }
    }
  }
  return findings;
}

export function validateFactory(rootDir = DEFAULT_ROOT) {
  const errors = [];
  const warnings = [];
  const workers = [];
  const stages = [];
  const scorers = [];
  const benchmarks = [];

  const factoryPath = join(rootDir, "factory.yaml");
  let factory = null;

  if (!existsSync(factoryPath)) {
    errors.push("Missing root factory.yaml");
  } else {
    try {
      factory = parseYaml(readFileSync(factoryPath, "utf8"), "factory.yaml");
      if (!factory || typeof factory !== "object" || Array.isArray(factory)) {
        errors.push("factory.yaml must be a YAML object");
        factory = null;
      }
    } catch (err) {
      errors.push(err.message);
    }
  }

  if (factory) {
    if (String(factory.schemaVersion) !== "0.1") {
      errors.push(`factory.yaml schemaVersion must be "0.1" (got ${JSON.stringify(factory.schemaVersion)})`);
    }
    for (const reqKey of [
      "codeForges",
      "repositories",
      "secrets",
      "mcpServers",
      "networkPolicy",
      "workerDefaults",
      "scorerDefaults",
      "blueprint",
    ]) {
      if (!(reqKey in factory) || factory[reqKey] === undefined || factory[reqKey] === null) {
        errors.push(`factory.yaml missing required section: ${reqKey}`);
      }
    }
    if (factory.scorerDefaults && !isValidScore(factory.scorerDefaults.passingScore)) {
      errors.push(
        `factory.yaml scorerDefaults.passingScore must be a number in [0, 1] (got ${JSON.stringify(factory.scorerDefaults.passingScore)})`,
      );
    }
    if (Array.isArray(factory.secrets)) {
      factory.secrets.forEach((entry, idx) => {
        if (typeof entry === "string") {
          if (!entry.trim()) errors.push(`factory.yaml secrets[${idx}] must be a non-empty name`);
        } else if (entry && typeof entry === "object") {
          if (typeof entry.name !== "string" || !entry.name.trim()) {
            errors.push(`factory.yaml secrets[${idx}] must declare a non-empty 'name'`);
          }
          scanObjectForSecretKeys(entry, `factory.yaml:secrets[${idx}]`, errors);
        } else {
          errors.push(`factory.yaml secrets[${idx}] must be a string or { name } object`);
        }
      });
    } else if (factory.secrets !== undefined) {
      errors.push("factory.yaml secrets must be an array");
    }
  }

  const mcpServerNames = new Set(
    factory?.mcpServers && typeof factory.mcpServers === "object" ? Object.keys(factory.mcpServers) : [],
  );

  // Workers
  const workersDir = join(rootDir, "workers");
  for (const slug of listSubdirs(workersDir)) {
    const workerFile = join(workersDir, slug, "worker.md");
    const relFile = `workers/${slug}/worker.md`;
    if (!existsSync(workerFile)) {
      errors.push(`Missing ${relFile}`);
      continue;
    }
    try {
      const { frontmatter } = parseFrontmatter(readFileSync(workerFile, "utf8"), relFile);
      if (String(frontmatter.schemaVersion) !== "0.1") {
        errors.push(`${relFile}: schemaVersion must be "0.1"`);
      }
      if (frontmatter.slug !== slug) {
        errors.push(`${relFile}: slug '${frontmatter.slug}' must match directory '${slug}'`);
      }
      if (!ALLOWED_WORKER_ROLES.has(frontmatter.workerRole)) {
        errors.push(
          `${relFile}: invalid workerRole '${frontmatter.workerRole}' (allowed: ${[...ALLOWED_WORKER_ROLES].join(", ")})`,
        );
      }
      if (Array.isArray(frontmatter.mcpServers)) {
        for (const srv of frontmatter.mcpServers) {
          if (mcpServerNames.size > 0 && !mcpServerNames.has(srv)) {
            errors.push(`${relFile}: references unknown mcpServer '${srv}'`);
          }
        }
      }
      workers.push({ slug, file: relFile, ...frontmatter });
    } catch (err) {
      errors.push(err.message);
    }
  }

  const foremen = workers.filter((w) => w.workerRole === "foreman");
  if (foremen.length !== 1) {
    errors.push(`Factory must define exactly one worker with workerRole: foreman (found ${foremen.length})`);
  }
  const workerSlugs = new Set(workers.map((w) => w.slug));

  // Scorers
  const scorersDir = join(rootDir, "scorers");
  for (const slug of listSubdirs(scorersDir)) {
    const scorerFile = join(scorersDir, slug, "scorer.md");
    const relFile = `scorers/${slug}/scorer.md`;
    if (!existsSync(scorerFile)) {
      errors.push(`Missing ${relFile}`);
      continue;
    }
    try {
      const { frontmatter } = parseFrontmatter(readFileSync(scorerFile, "utf8"), relFile);
      if (String(frontmatter.schemaVersion) !== "0.1") {
        errors.push(`${relFile}: schemaVersion must be "0.1"`);
      }
      if (frontmatter.slug !== slug) {
        errors.push(`${relFile}: slug '${frontmatter.slug}' must match directory '${slug}'`);
      }
      if (!isValidScore(frontmatter.passingScore)) {
        errors.push(
          `${relFile}: passingScore must be a number in [0, 1] (got ${JSON.stringify(frontmatter.passingScore)})`,
        );
      }
      if (frontmatter["x-checks"] !== undefined) {
        if (!Array.isArray(frontmatter["x-checks"])) {
          errors.push(`${relFile}: x-checks must be an array`);
        } else {
          frontmatter["x-checks"].forEach((chk, idx) => {
            if (!chk || typeof chk !== "object" || !chk.id || !chk.kind) {
              errors.push(`${relFile}: x-checks[${idx}] must declare 'id' and 'kind'`);
            }
          });
        }
      }
      scorers.push({ slug, file: relFile, ...frontmatter });
    } catch (err) {
      errors.push(err.message);
    }
  }
  const scorerSlugs = new Set(scorers.map((s) => s.slug));

  // Stages
  const stagesDir = join(rootDir, "stages");
  const stageFileSlugs = new Map();
  if (existsSync(stagesDir)) {
    for (const file of readdirSync(stagesDir).filter((f) => f.endsWith(".md")).sort()) {
      const relFile = `stages/${file}`;
      const stem = file.replace(/\.md$/, "");
      try {
        const { frontmatter } = parseFrontmatter(readFileSync(join(stagesDir, file), "utf8"), relFile);
        if (String(frontmatter.schemaVersion) !== "0.1") {
          errors.push(`${relFile}: schemaVersion must be "0.1"`);
        }
        if (frontmatter.slug !== stem) {
          errors.push(`${relFile}: slug '${frontmatter.slug}' must match filename stem '${stem}'`);
        }
        if (!workerSlugs.has(frontmatter.worker)) {
          errors.push(`${relFile}: references unknown worker '${frontmatter.worker}'`);
        }
        if (Array.isArray(frontmatter.scorers)) {
          for (const sc of frontmatter.scorers) {
            if (!scorerSlugs.has(sc)) {
              errors.push(`${relFile}: references unknown scorer '${sc}'`);
            }
          }
        }
        stageFileSlugs.set(relFile, frontmatter);
        stages.push({ slug: stem, file: relFile, ...frontmatter });
      } catch (err) {
        errors.push(err.message);
      }
    }
  }

  // Blueprint cross-references
  if (factory?.blueprint) {
    const bp = factory.blueprint;
    if (!bp.foreman || !foremen.some((f) => f.slug === bp.foreman)) {
      errors.push(`factory.yaml blueprint.foreman '${bp.foreman}' must reference the foreman worker`);
    }
    if (!Array.isArray(bp.stages) || bp.stages.length === 0) {
      errors.push("factory.yaml blueprint.stages must be a non-empty array");
    } else {
      const bpSlugs = new Set();
      for (const st of bp.stages) {
        if (!st?.slug) {
          errors.push("factory.yaml blueprint stage missing slug");
          continue;
        }
        if (bpSlugs.has(st.slug)) {
          errors.push(`factory.yaml blueprint has duplicate stage slug '${st.slug}'`);
        }
        bpSlugs.add(st.slug);
      }
      for (const st of bp.stages) {
        if (!st?.slug) continue;
        if (st.next && !bpSlugs.has(st.next)) {
          errors.push(`factory.yaml blueprint stage '${st.slug}' next '${st.next}' does not exist`);
        }
        if (st.onFail && !bpSlugs.has(st.onFail)) {
          errors.push(`factory.yaml blueprint stage '${st.slug}' onFail '${st.onFail}' does not exist`);
        }
        if (st.kind !== "human-gate") {
          if (!workerSlugs.has(st.worker)) {
            errors.push(`factory.yaml blueprint stage '${st.slug}' references unknown worker '${st.worker}'`);
          }
          if (!st.stageFile || !stageFileSlugs.has(st.stageFile)) {
            errors.push(`factory.yaml blueprint stage '${st.slug}' references missing stageFile '${st.stageFile}'`);
          }
          if (Array.isArray(st.scorers)) {
            for (const sc of st.scorers) {
              if (!scorerSlugs.has(sc)) {
                errors.push(`factory.yaml blueprint stage '${st.slug}' references unknown scorer '${sc}'`);
              }
            }
          }
        }
      }
    }
  }

  // Benchmarks
  const benchmarksDir = join(rootDir, "benchmarks");
  for (const slug of listSubdirs(benchmarksDir)) {
    const suiteFile = join(benchmarksDir, slug, "suite.yaml");
    const relFile = `benchmarks/${slug}/suite.yaml`;
    if (!existsSync(suiteFile)) {
      errors.push(`Missing ${relFile}`);
      continue;
    }
    try {
      const suite = parseYaml(readFileSync(suiteFile, "utf8"), relFile);
      if (String(suite?.schemaVersion) !== "0.1") {
        errors.push(`${relFile}: schemaVersion must be "0.1"`);
      }
      if (suite?.slug !== slug) {
        errors.push(`${relFile}: slug '${suite?.slug}' must match directory '${slug}'`);
      }
      if (!isValidScore(suite?.passingScore)) {
        errors.push(
          `${relFile}: passingScore must be a number in [0, 1] (got ${JSON.stringify(suite?.passingScore)})`,
        );
      }
      if (Array.isArray(suite?.scorers)) {
        for (const sc of suite.scorers) {
          if (!scorerSlugs.has(sc)) {
            errors.push(`${relFile}: references unknown scorer '${sc}'`);
          }
        }
      }
      const parsedTasks = [];
      if (!Array.isArray(suite?.tasks) || suite.tasks.length === 0) {
        errors.push(`${relFile}: tasks must be a non-empty array`);
      } else {
        for (const relTask of suite.tasks) {
          const taskAbs = join(benchmarksDir, slug, relTask);
          const taskDisplay = `benchmarks/${slug}/${relTask}`;
          if (!existsSync(taskAbs)) {
            errors.push(`${relFile}: missing task file '${taskDisplay}'`);
            continue;
          }
          try {
            const task = parseYaml(readFileSync(taskAbs, "utf8"), taskDisplay);
            if (String(task?.schemaVersion) !== "0.1") {
              errors.push(`${taskDisplay}: schemaVersion must be "0.1"`);
            }
            if (!task?.id) {
              errors.push(`${taskDisplay}: missing required 'id'`);
            }
            parsedTasks.push({ id: task?.id, file: taskDisplay, title: task?.title });
          } catch (err) {
            errors.push(err.message);
          }
        }
      }
      benchmarks.push({ slug, file: relFile, name: suite?.name, passingScore: suite?.passingScore, tasks: parsedTasks });
    } catch (err) {
      errors.push(err.message);
    }
  }

  // Inline secret scan across all OFS files
  const secretFindings = scanPathsForInlineSecrets(rootDir, [
    "factory.yaml",
    "workers",
    "stages",
    "scorers",
    "benchmarks",
  ]);
  for (const finding of secretFindings) {
    if (!errors.includes(finding)) errors.push(finding);
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    counts: {
      workers: workers.length,
      stages: stages.length,
      scorers: scorers.length,
      benchmarks: benchmarks.length,
      mcpServers: mcpServerNames.size,
    },
    factory,
    workers,
    stages,
    scorers,
    benchmarks,
  };
}

export function inspectFactory(rootDir = DEFAULT_ROOT) {
  const res = validateFactory(rootDir);
  return {
    valid: res.valid,
    name: res.factory?.name || null,
    schemaVersion: res.factory?.schemaVersion || null,
    mcpServers: Object.entries(res.factory?.mcpServers || {}).map(([name, cfg]) => ({
      name,
      transport: cfg?.transport || "unknown",
      scope: cfg?.scope || cfg?.mode || "remote",
    })),
    workers: res.workers.map((w) => ({
      slug: w.slug,
      role: w.workerRole,
      mcpServers: w.mcpServers || [],
      omlx: w["x-omlx"] ? { model: w["x-omlx"].model, mode: w["x-omlx"].mode } : undefined,
    })),
    blueprint: {
      foreman: res.factory?.blueprint?.foreman || null,
      stages: (res.factory?.blueprint?.stages || []).map((st) => ({
        slug: st.slug,
        kind: st.kind || "worker",
        worker: st.worker || null,
        scorers: st.scorers || [],
        next: st.next || null,
        onFail: st.onFail || null,
      })),
    },
    scorers: res.scorers.map((s) => ({
      slug: s.slug,
      passingScore: s.passingScore,
      checks: (s["x-checks"] || []).map((c) => c.id),
      systemone: s["x-omlx"]?.mode === "systemone" ? s["x-omlx"].model : undefined,
    })),
    benchmarks: res.benchmarks.map((b) => ({
      slug: b.slug,
      passingScore: b.passingScore,
      tasks: b.tasks.map((t) => t.id),
    })),
    errors: res.errors,
  };
}

function runSingleCheck(check, targetDir) {
  const weight = typeof check.weight === "number" && check.weight > 0 ? check.weight : 1;

  if (check.kind === "path-exists") {
    const full = join(targetDir, check.path);
    const pass = existsSync(full);
    return {
      id: check.id,
      kind: check.kind,
      weight,
      pass,
      detail: pass ? `found ${check.path}` : `missing ${check.path}`,
    };
  }

  if (check.kind === "no-matching-files") {
    const exts = new Set((check.extensions || []).map((e) => e.toLowerCase()));
    const files = listTargetFiles(targetDir);
    const matched = files.filter((f) => exts.has(extname(f).toLowerCase()));
    return {
      id: check.id,
      kind: check.kind,
      weight,
      pass: matched.length === 0,
      detail: matched.length === 0 ? `0 matching files (${files.length} scanned)` : `found: ${matched.slice(0, 5).join(", ")}`,
    };
  }

  if (check.kind === "forbidden-pattern") {
    const regex = new RegExp(check.pattern, "m");
    const exts = check.extensions ? new Set(check.extensions.map((e) => e.toLowerCase())) : null;
    const excludes = check.excludePaths || [];
    const files = listTargetFiles(targetDir);
    const hits = [];
    for (const rel of files) {
      if (exts && !exts.has(extname(rel).toLowerCase())) continue;
      if (excludes.some((ex) => rel === ex || rel.startsWith(ex))) continue;
      const abs = join(targetDir, rel);
      let text = "";
      try {
        text = readFileSync(abs, "utf8");
      } catch {
        continue;
      }
      if (text.includes("\0")) continue;
      if (regex.test(text)) hits.push(rel);
    }
    return {
      id: check.id,
      kind: check.kind,
      weight,
      pass: hits.length === 0,
      detail: hits.length === 0 ? `0 forbidden matches` : `matched in: ${hits.slice(0, 5).join(", ")}`,
    };
  }

  if (check.kind === "command") {
    if (!Array.isArray(check.command) || check.command.length === 0) {
      return { id: check.id, kind: check.kind, weight, pass: false, detail: "invalid empty command" };
    }
    const r = Bun.spawnSync(check.command, { cwd: targetDir, stdout: "pipe", stderr: "pipe" });
    const pass = r.exitCode === 0;
    const stderr = new TextDecoder().decode(r.stderr || new Uint8Array()).trim();
    return {
      id: check.id,
      kind: check.kind,
      weight,
      pass,
      detail: pass ? `exit 0 (${check.command.join(" ")})` : `exit ${r.exitCode}: ${stderr.slice(0, 180)}`,
    };
  }

  if (check.kind === "no-inline-secrets") {
    const findings = scanPathsForInlineSecrets(targetDir, check.paths || ["factory.yaml"]);
    return {
      id: check.id,
      kind: check.kind,
      weight,
      pass: findings.length === 0,
      detail: findings.length === 0 ? "0 inline secrets detected" : findings.slice(0, 3).join("; "),
    };
  }

  return {
    id: check.id,
    kind: check.kind,
    weight,
    pass: false,
    detail: `unsupported check kind: ${check.kind}`,
  };
}

async function runOptionalSystemOne(scorer, targetDir, { limit = 3, emit }) {
  const cfg = scorer["x-omlx"];
  if (!cfg || cfg.mode !== "systemone") return null;

  const endpoint = String(cfg.endpoint || "http://127.0.0.1:8000/v1/systemone");
  const baseUrl = endpoint.replace(/\/v1\/systemone\/?$/, "");
  const apiKey = process.env.OMLX_API_KEY || "cf-access";

  try {
    const probe = await fetch(`${baseUrl}/v1/models`, {
      headers: { authorization: `Bearer ${apiKey}` },
      signal: AbortSignal.timeout(1500),
    });
    if (!probe.ok) {
      emit?.("warn", { scorer: scorer.slug, message: `oMLX probe HTTP ${probe.status}; skipped optional SystemOne scoring` });
      return { reachable: false, skipped: true };
    }
  } catch {
    emit?.("warn", { scorer: scorer.slug, message: "Local oMLX unreachable; skipped optional SystemOne scoring" });
    return { reachable: false, skipped: true };
  }

  const ruleRel = Array.isArray(scorer.rules) ? scorer.rules[0] : ".agents/rules/00-core.md";
  const ruleAbs = join(targetDir, ruleRel);
  if (!existsSync(ruleAbs)) {
    emit?.("warn", { scorer: scorer.slug, message: `Rule file ${ruleRel} not found; skipped SystemOne scoring` });
    return { reachable: true, skipped: true };
  }

  const ruleContent = readFileSync(ruleAbs, "utf8");
  const model = cfg.model || "OpenJev-Flash-9B-MLX-4bit";
  const threshold = typeof cfg.threshold === "number" ? cfg.threshold : 0.3;
  const sampleFiles = listTargetFiles(targetDir)
    .filter((f) => (f.endsWith(".js") || f.endsWith(".ts")) && !f.startsWith(".agents/rules/"))
    .slice(0, limit);

  const evaluations = [];
  for (const rel of sampleFiles) {
    const content = readFileSync(join(targetDir, rel), "utf8").slice(0, 8000);
    const state = [`=== COMPANY CORE RULE (${ruleRel}) ===`, ruleContent.trim(), "", `=== FILE: ${rel} ===`, content].join(
      "\n",
    );
    try {
      const resp = await fetch(endpoint, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}` },
        body: JSON.stringify({
          model,
          state,
          questions: {
            follows_rule: {
              type: "noul",
              instructions: `Does '${rel}' comply with the rule above? Answer YES if compliant, NO only on clear violation.`,
            },
          },
        }),
        signal: AbortSignal.timeout(15_000),
      });
      if (!resp.ok) continue;
      const data = await resp.json();
      const pFollows = Number(data?.answers?.follows_rule?.noul ?? 0.5);
      evaluations.push({ file: rel, pFollows: Number(pFollows.toFixed(4)), pass: pFollows >= threshold });
      emit?.("progress", { scorer: scorer.slug, mode: "systemone", file: rel, pFollows: Number(pFollows.toFixed(4)) });
    } catch {
      // Non-fatal optional SystemOne failure
    }
  }

  const meanScore =
    evaluations.length > 0
      ? Number((evaluations.reduce((acc, e) => acc + e.pFollows, 0) / evaluations.length).toFixed(4))
      : null;

  return { reachable: true, model, threshold, evaluated: evaluations.length, meanScore, evaluations };
}

export async function runScorer(slug, { rootDir = DEFAULT_ROOT, targetDir, noOmlx = false, limit = 3, emit } = {}) {
  const scorerFile = join(rootDir, "scorers", slug, "scorer.md");
  if (!existsSync(scorerFile)) {
    throw new Error(`Scorer not found: scorers/${slug}/scorer.md`);
  }
  const { frontmatter } = parseFrontmatter(readFileSync(scorerFile, "utf8"), `scorers/${slug}/scorer.md`);
  if (!isValidScore(frontmatter.passingScore)) {
    throw new Error(`Scorer '${slug}' has invalid passingScore: ${JSON.stringify(frontmatter.passingScore)}`);
  }

  const resolvedTarget = resolve(targetDir || rootDir);
  const checks = Array.isArray(frontmatter["x-checks"]) ? frontmatter["x-checks"] : [];
  const results = [];

  for (const check of checks) {
    const res = runSingleCheck(check, resolvedTarget);
    results.push(res);
    emit?.("step", { scorer: slug, check: res.id, pass: res.pass, detail: res.detail });
  }

  const totalWeight = results.reduce((sum, r) => sum + r.weight, 0);
  const earnedWeight = results.reduce((sum, r) => sum + (r.pass ? r.weight : 0), 0);
  const score = totalWeight > 0 ? Number((earnedWeight / totalWeight).toFixed(4)) : 1;
  const passed = score >= frontmatter.passingScore;

  const systemone = noOmlx ? null : await runOptionalSystemOne(frontmatter, resolvedTarget, { limit, emit });

  return {
    slug,
    target: resolvedTarget,
    score,
    passingScore: frontmatter.passingScore,
    passed,
    checks: results,
    systemone,
  };
}

function parseCliArgs(argv) {
  const positional = [];
  const flags = { root: DEFAULT_ROOT, target: null, noOmlx: false, limit: 3 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--root") flags.root = resolve(argv[++i] || ".");
    else if (a === "--target") flags.target = resolve(argv[++i] || ".");
    else if (a === "--no-omlx") flags.noOmlx = true;
    else if (a === "--limit") flags.limit = Number(argv[++i] || 3);
    else positional.push(a);
  }
  return { command: positional[0] || "", args: positional.slice(1), flags };
}

async function main() {
  const { command, args, flags } = parseCliArgs(process.argv.slice(2));

  if (command === "validate") {
    emitEvent("start", { command: "validate", root: flags.root });
    const res = validateFactory(flags.root);
    emitEvent("step", { phase: "structural-validation", counts: res.counts });
    for (const w of res.warnings) emitEvent("warn", { message: w });
    for (const e of res.errors) emitEvent("error", { message: e });
    emitEvent("done", {
      command: "validate",
      valid: res.valid,
      counts: res.counts,
      errorCount: res.errors.length,
      warningCount: res.warnings.length,
      errors: res.errors,
    });
    process.exit(res.valid ? 0 : 1);
  }

  if (command === "inspect") {
    emitEvent("start", { command: "inspect", root: flags.root });
    const summary = inspectFactory(flags.root);
    emitEvent("step", { phase: "factory-graph", workers: summary.workers.length, stages: summary.blueprint.stages.length });
    emitEvent("done", { command: "inspect", ...summary });
    process.exit(summary.valid ? 0 : 1);
  }

  if (command === "run-scorer") {
    const slug = args[0];
    if (!slug) {
      emitEvent("error", { command: "run-scorer", message: "Missing scorer slug. Usage: bun scripts/ofs.js run-scorer <slug> [--target <path>]" });
      process.exit(1);
    }
    emitEvent("start", { command: "run-scorer", slug, root: flags.root, target: flags.target || flags.root });
    try {
      const res = await runScorer(slug, {
        rootDir: flags.root,
        targetDir: flags.target || flags.root,
        noOmlx: flags.noOmlx,
        limit: flags.limit,
        emit: emitEvent,
      });
      emitEvent("done", { command: "run-scorer", ...res });
      process.exit(res.passed ? 0 : 1);
    } catch (err) {
      emitEvent("error", { command: "run-scorer", slug, message: err?.message || String(err) });
      process.exit(1);
    }
  }

  emitEvent("error", {
    message: `Unknown subcommand '${command}'. Expected: validate | inspect | run-scorer <slug>`,
  });
  process.exit(1);
}

if (import.meta.main) {
  await main();
}
