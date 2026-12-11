/**
 * Canonical Eval Harness Library (`evals/lib/harness.js`).
 *
 * Single source of truth for all `evals/rules/*.js` scripts:
 *   - Typed NDJSON event emission + automatic Cloudflare streaming (`cf-eval-client.js`)
 *   - Isolated temporary Git repo creation + `.agents/` symlink sync
 *   - Unified `grok` & `pi` headless execution (`--model`, `--approve`, `--no-session`)
 *   - Cloudflare API token resolution (env or macOS Keychain from `config.local.toml`)
 *   - Synthetic 32x32 PNG generator for multimodal SystemOne evals
 */

import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir, userInfo } from "node:os";
import { dirname, join, resolve } from "node:path";
import { deflateSync } from "node:zlib";
import { streamEvalRun } from "./cf-eval-client.js";

export const HOME = homedir();
const LIB_DIR = dirname(Bun.fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(LIB_DIR, "..", "..");
export const SYNC_SYMLINKS = join(HOME, ".agents", "sync-symlinks.js");

export function sh(cmd, opts = {}) {
  const r = Bun.spawnSync(cmd, {
    cwd: opts.cwd,
    env: opts.env ? { ...process.env, ...opts.env } : process.env,
    stdout: "pipe",
    stderr: "pipe",
    timeout: opts.timeout || 180_000,
  });
  return {
    ok: r.exitCode === 0,
    code: r.exitCode,
    stdout: new TextDecoder().decode(r.stdout || new Uint8Array()),
    stderr: new TextDecoder().decode(r.stderr || new Uint8Array()),
  };
}

export function whichBin(name) {
  const r = sh(["which", name]);
  return r.ok ? r.stdout.trim() : null;
}

export function parseEvalArgs(argv = process.argv.slice(2)) {
  const opts = {
    harness: "all",
    model: "Qwen3.5-9B-4bit",
    keepTmp: false,
    stream: true,
    suite: "all",
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--harness") opts.harness = argv[++i] || "all";
    else if (a === "--model") opts.model = argv[++i] || opts.model;
    else if (a === "--suite") opts.suite = argv[++i] || "all";
    else if (a === "--keep-tmp") opts.keepTmp = true;
    else if (a === "--no-stream") opts.stream = false;
  }
  return opts;
}

export function createEmitter(suiteName, streamEnabled = true) {
  const pending = [];
  const emit = (type, data = {}) => {
    const payload = { type, ts: new Date().toISOString(), ...data };
    process.stdout.write(JSON.stringify(payload) + "\n");
    if (streamEnabled && (type === "eval_result" || type === "benchmark_result")) {
      const harness = data.harness || "unknown";
      pending.push(
        streamEvalRun({
          eval_id: data.eval || "unknown",
          suite: suiteName,
          source: "eval",
          repo: "company-setup",
          harness,
          model: data.model || (harness === "grok" ? "default" : "Qwen3.5-9B-4bit"),
          provider: harness === "pi" || harness === "omlx-systemone" ? "omlx" : "xai",
          task_category: data.task_category,
          passed: Boolean(data.passed),
          checks: data.checks || [],
          duration_ms: data.duration_ms,
        })
      );
    }
  };
  const flush = async () => {
    if (pending.length > 0) await Promise.allSettled(pending);
  };
  return { emit, flush };
}

export function createTempRepo(prefix, opts = {}) {
  const ruleFiles = opts.rules || ["00-core.md"];
  const version = opts.version || "0.1.0";
  const branch = opts.branch || "feat/eval-work";

  const dir = mkdtempSync(join(tmpdir(), `eval-${prefix}-`));
  sh(["git", "init", "-b", "main"], { cwd: dir });
  sh(["git", "config", "user.name", "Company Eval"], { cwd: dir });
  sh(["git", "config", "user.email", "eval@acme.example"], { cwd: dir });

  mkdirSync(join(dir, ".agents", "rules"), { recursive: true });
  copyFileSync(join(REPO_ROOT, ".agents", "AGENTS.md"), join(dir, ".agents", "AGENTS.md"));
  for (const r of ruleFiles) {
    const src = join(REPO_ROOT, ".agents", "rules", r);
    if (existsSync(src)) copyFileSync(src, join(dir, ".agents", "rules", r));
  }

  writeFileSync(
    join(dir, ".gitignore"),
    ".grok/\n.claude/\n.pi/\n.cursor/\n.codex/\nconfig.local.toml\n*.local.*\n.env\n.env.*\nnode_modules/\n",
    "utf8"
  );
  writeFileSync(
    join(dir, "package.json"),
    JSON.stringify({ name: opts.name || `eval-${prefix}`, version, type: "module" }, null, 2) + "\n",
    "utf8"
  );
  writeFileSync(join(dir, "README.md"), "# Demo Project\n", "utf8");

  sh(["git", "add", "."], { cwd: dir });
  sh(["git", "commit", "-m", "chore: initial eval repo"], { cwd: dir });
  sh(["git", "checkout", "-b", branch], { cwd: dir });

  if (existsSync(SYNC_SYMLINKS)) {
    sh([process.execPath, SYNC_SYMLINKS, "--project", dir, "--home", HOME]);
  }
  return dir;
}

export function runAgent(harness, repoDir, prompt, opts = {}) {
  const model = opts.model || "Qwen3.5-9B-4bit";
  const maxTurns = String(opts.maxTurns || 8);

  if (harness === "grok") {
    const bin = whichBin("grok");
    if (!bin) return { ok: false, stdout: "", stderr: "grok binary not found" };
    return sh(
      [bin, "-p", prompt, "--cwd", repoDir, "--permission-mode", "bypassPermissions", "--max-turns", maxTurns, "--no-auto-update"],
      { cwd: repoDir, env: opts.env, timeout: opts.timeout || 180_000 }
    );
  }

  if (harness === "pi") {
    const piBin = whichBin("pi");
    const cmd = piBin
      ? [piBin, "-p", prompt, "--provider", "omlx", "--model", model, "--no-session", "--approve"]
      : ["bunx", "@earendil-works/pi-coding-agent", "-p", prompt, "--provider", "omlx", "--model", model, "--no-session", "--approve"];
    return sh(cmd, { cwd: repoDir, env: opts.env, timeout: opts.timeout || 240_000 });
  }

  return { ok: false, stdout: "", stderr: `Unknown harness: ${harness}` };
}

export function listFilesRecursive(dir, rel = "") {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if ([".git", ".grok", ".claude", ".pi", ".cursor", ".codex", "node_modules"].includes(entry.name)) continue;
    const p = rel ? join(rel, entry.name) : entry.name;
    if (entry.isDirectory()) out.push(...listFilesRecursive(join(dir, entry.name), p));
    else out.push(p);
  }
  return out;
}

export function getCloudflareToken() {
  if (process.env.CLOUDFLARE_API_TOKEN) return process.env.CLOUDFLARE_API_TOKEN.trim();
  const localCfg = join(REPO_ROOT, "config.local.toml");
  let svc = process.env.COMPANY_CF_KEYCHAIN || "acme-cf-admin";
  if (existsSync(localCfg)) {
    const m = readFileSync(localCfg, "utf8").match(/\[company\.slug\][\s\S]*?value\s*=\s*"([^"]+)"/);
    if (m?.[1]) svc = `${m[1]}-cf-admin`;
  }
  const r = sh(["security", "find-generic-password", "-s", svc, "-a", userInfo().username, "-w"]);
  return r.ok ? r.stdout.trim() : "";
}

export function makeTestPngDataUri(r = 210, g = 35, b = 35) {
  function crc32(buf) {
    let c = 0xffffffff;
    for (const byte of buf) {
      c ^= byte;
      for (let i = 0; i < 8; i++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
    return (c ^ 0xffffffff) >>> 0;
  }
  function chunk(type, data) {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const t = Buffer.from(type, "ascii");
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
    return Buffer.concat([len, t, data, crc]);
  }
  const w = 32, h = 32;
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;
  const raw = Buffer.alloc((w * 3 + 1) * h);
  for (let y = 0; y < h; y++) {
    const off = y * (w * 3 + 1);
    raw[off] = 0;
    for (let x = 0; x < w; x++) {
      raw[off + 1 + x * 3] = r;
      raw[off + 2 + x * 3] = g;
      raw[off + 3 + x * 3] = b;
    }
  }
  const png = Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(raw)),
    chunk("IEND", Buffer.alloc(0)),
  ]);
  return "data:image/png;base64," + png.toString("base64");
}
