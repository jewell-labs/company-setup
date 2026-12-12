/**
 * Local Grok CLI subagent delegation (`run_local_coder`) backed by free Apple Silicon oMLX models.
 */

import { existsSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { resolveSafeLocalDir } from "./workspace-guard.js";

const CHILD_ENV_ALLOWLIST = [
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "TERM",
  "LANG",
  "LC_ALL",
  "TMPDIR",
  "OMLX_BASE_URL",
  "GROK_HOME",
];

function isExecutable(p) {
  try {
    return existsSync(p) && (statSync(p).mode & 0o111) !== 0;
  } catch {
    return false;
  }
}

export function resolveGrokBin() {
  const candidates = [
    process.env.GROK_BIN,
    Bun.which("grok"),
    join(homedir(), ".local", "bin", "grok"),
    join(homedir(), ".grok", "bin", "grok"),
    "/opt/homebrew/bin/grok",
    "/usr/local/bin/grok",
  ].filter(Boolean);
  for (const c of candidates) {
    if (isExecutable(c)) return c;
  }
  throw new Error("grok CLI binary not found on PATH or in ~/.local/bin/grok");
}

/** Union permission.deny arrays so a child overlay cannot drop parent denies. */
export function mergeGrokConfigOverlay(parentConfig, childOverlay) {
  const parentDenies = Array.isArray(parentConfig?.permission?.deny)
    ? parentConfig.permission.deny.map(String)
    : [];
  const childDenies = Array.isArray(childOverlay?.permission?.deny)
    ? childOverlay.permission.deny.map(String)
    : [];
  const deny = [...new Set([...parentDenies, ...childDenies])];
  return {
    ...childOverlay,
    permission: {
      ...(childOverlay?.permission && typeof childOverlay.permission === "object"
        ? childOverlay.permission
        : {}),
      deny,
    },
  };
}

function extractTomlDenyList(tomlText) {
  const m = String(tomlText || "").match(/(^|\n)deny\s*=\s*\[([\s\S]*?)\n\]/m);
  if (!m) return [];
  const out = [];
  for (const line of m[2].split("\n")) {
    const q = line.match(/^\s*"((?:\\.|[^"\\])*)"/);
    if (q) out.push(q[1].replace(/\\"/g, '"'));
  }
  return out;
}

function loadParentPermissionDenies() {
  const grokHome = process.env.GROK_HOME || join(homedir(), ".grok");
  const cfgPath = join(grokHome, "config.toml");
  if (!existsSync(cfgPath)) return [];
  try {
    return extractTomlDenyList(readFileSync(cfgPath, "utf8"));
  } catch {
    return [];
  }
}

function buildSafeChildEnv(timeoutSecs) {
  const childOverlay = {
    models: { inference_idle_timeout_secs: Math.max(120, timeoutSecs) },
  };
  const merged = mergeGrokConfigOverlay(
    { permission: { deny: loadParentPermissionDenies() } },
    childOverlay,
  );
  const env = {
    GROK_CONFIG: JSON.stringify(merged),
  };
  for (const key of CHILD_ENV_ALLOWLIST) {
    if (process.env[key] !== undefined) env[key] = process.env[key];
  }
  return env;
}

export async function toolRunLocalCoder(args, { httpMode = false } = {}) {
  if (httpMode) {
    throw new Error("run_local_coder is disabled in --http mode for security (use stdio locally).");
  }

  const prompt = String(args?.prompt || "").trim();
  if (!prompt) throw new Error("prompt is required");

  const model = String(args?.model || "omlx-qwen3.5-9b").trim();
  if (!model.startsWith("omlx-")) {
    throw new Error(
      `Refusing non-local model '${model}'. run_local_coder only accepts local oMLX model IDs starting with 'omlx-'.`
    );
  }

  const cwd = resolveSafeLocalDir(args?.cwd);
  const maxTurns = Math.max(1, Math.min(20, Number.parseInt(String(args?.max_turns ?? 6), 10) || 6));
  const timeoutSecs = Math.max(15, Math.min(600, Number.parseInt(String(args?.timeout_secs ?? 180), 10) || 180));

  const cmd = [
    resolveGrokBin(),
    "-p",
    prompt,
    "-m",
    model,
    "--cwd",
    cwd,
    "--permission-mode",
    "auto",
    "--no-subagents",
    "--no-memory",
    "--max-turns",
    String(maxTurns),
  ];

  const t0 = performance.now();
  const proc = Bun.spawnSync(cmd, {
    cwd,
    env: buildSafeChildEnv(timeoutSecs),
    stdout: "pipe",
    stderr: "pipe",
    timeout: timeoutSecs * 1000,
  });
  const duration = Number(((performance.now() - t0) / 1000).toFixed(2));
  const stdout = new TextDecoder().decode(proc.stdout || new Uint8Array());
  const stderr = new TextDecoder().decode(proc.stderr || new Uint8Array());

  if (proc.signalCode === "SIGTERM" && proc.exitCode !== 0) {
    return {
      model,
      cwd,
      exit_code: 124,
      duration_secs: duration,
      error: `Local coder timed out after ${timeoutSecs}s`,
      stdout: stdout.slice(-4000),
      stderr: stderr.slice(-2000),
    };
  }

  return {
    model,
    cwd,
    exit_code: proc.exitCode ?? 1,
    duration_secs: duration,
    stdout: stdout.slice(-12000),
    stderr: stderr.slice(-4000),
  };
}
