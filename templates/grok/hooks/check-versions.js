#!/usr/bin/env bun
/**
 * Grok Build SessionStart hook: compares installed system package versions
 * against static ~/.grok/versions.json and cached upstream latest releases.
 *
 * Emits SessionStart hookSpecificOutput.additionalContext only when there is
 * a version discrepancy or a newer upstream release available.
 */

import { existsSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join } from "node:path";

const HOME = homedir();
const GROK_DIR = join(HOME, ".grok");
const VERSIONS_PATH = join(GROK_DIR, "versions.json");
const CACHE_DIR = join(GROK_DIR, "cache");
const CACHE_PATH = join(CACHE_DIR, "latest-versions.json");

const SHELL_BINARIES = new Set([
  "bash", "sh", "zsh", "dash", "fish", "csh", "tcsh", "ksh", "env",
]);

const MAX_REGEX_LEN = 200;

export function assertSafeVersionsLock(path) {
  let st;
  try {
    st = lstatSync(path);
  } catch (err) {
    if (err?.code === "ENOENT") throw new Error(`versions.json missing: ${path}`);
    throw err;
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing symlinked or non-regular versions.json: ${path}`);
  }
}

function assertSafeRegex(pattern) {
  const src = String(pattern || "");
  if (!src || src.length > MAX_REGEX_LEN) {
    throw new Error(`Refusing versions.json regex (empty or >${MAX_REGEX_LEN} chars)`);
  }
  if (/\(\?[=!<]|\{[0-9]{3,}/.test(src)) {
    throw new Error("Refusing versions.json regex with lookaround or large quantifiers");
  }
  try {
    return new RegExp(src);
  } catch (err) {
    throw new Error(`Refusing invalid versions.json regex: ${err?.message || err}`);
  }
}

function assertAllowlistedCommand(cmd) {
  if (!Array.isArray(cmd) || cmd.length === 0 || cmd.length > 12) {
    throw new Error("Refusing versions.json command: must be a non-empty argv array (max 12)");
  }
  const bin = String(cmd[0] || "");
  const expandedHint = bin.replaceAll("__HOME__", HOME);
  const base = basename(expandedHint);
  if (SHELL_BINARIES.has(base) || SHELL_BINARIES.has(bin)) {
    throw new Error(`Refusing versions.json command: shell binary '${bin}' is not on the allowlist`);
  }
  const homePrefixed = bin.startsWith("__HOME__/");
  const simpleName = /^[A-Za-z0-9._+-]+$/.test(bin);
  if (!homePrefixed && !simpleName) {
    throw new Error(`Refusing versions.json command binary '${bin}' (allowlist: simple name or __HOME__/…)`);
  }
  if (homePrefixed && (bin.includes("..") || bin.includes("//"))) {
    throw new Error(`Refusing versions.json command path traversal: ${bin}`);
  }
  for (const arg of cmd.slice(1)) {
    const a = String(arg);
    if (a === "-c" || a === "--command" || a === "-e" || a === "--eval" || a === "-p" || a === "--print") {
      throw new Error(`Refusing versions.json command: unsupported flag '${a}'`);
    }
  }
  return cmd.map((c) => String(c).replaceAll("__HOME__", HOME));
}

/** Spawn an allowlisted package version probe; returns matched version or null. */
export function runPackageCommand(spec) {
  const argv = assertAllowlistedCommand(spec.command);
  const re = assertSafeRegex(spec.regex);
  try {
    const res = Bun.spawnSync(argv, { stdout: "pipe", stderr: "pipe" });
    if (res.exitCode !== 0) return null;
    const out = new TextDecoder().decode(res.stdout) + "\n" + new TextDecoder().decode(res.stderr);
    const m = out.match(re);
    return m ? m[1].trim() : null;
  } catch {
    return null;
  }
}

function isHostMachine() {
  return existsSync(join(HOME, ".omlx", "bin", "omlx"));
}

function getInstalledVersion(spec) {
  // Allowlist / regex failures throw (fail closed); spawn/match failures return null.
  return runPackageCommand(spec);
}

async function fetchUpstreamLatest(upstream) {
  if (!upstream) return null;
  try {
    if (upstream.type === "github_release") {
      const resp = await fetch(`https://api.github.com/repos/${upstream.repo}/releases/latest`, {
        headers: { Accept: "application/vnd.github+json", "User-Agent": "company-setup-version-check" },
        signal: AbortSignal.timeout(2500),
      });
      if (!resp.ok) return null;
      const data = await resp.json();
      let tag = String(data.tag_name || "").trim();
      if (upstream.strip_prefix && tag.startsWith(upstream.strip_prefix)) {
        tag = tag.slice(upstream.strip_prefix.length);
      }
      return tag || null;
    }
    if (upstream.type === "npm") {
      const resp = await fetch(`https://registry.npmjs.org/${upstream.package}/latest`, {
        signal: AbortSignal.timeout(2500),
      });
      if (!resp.ok) return null;
      const data = await resp.json();
      return data.version ? String(data.version).trim() : null;
    }
  } catch {
    return null;
  }
  return null;
}

async function getUpstreamMap(packages, ttlHours) {
  const ttlMs = (ttlHours || 24) * 3600 * 1000;
  let cached = null;
  if (existsSync(CACHE_PATH)) {
    try {
      cached = JSON.parse(readFileSync(CACHE_PATH, "utf8"));
      if (cached && typeof cached.fetched_at === "number" && Date.now() - cached.fetched_at < ttlMs) {
        return cached.latest || {};
      }
    } catch {}
  }

  const entries = await Promise.all(
    Object.entries(packages).map(async ([name, spec]) => {
      const v = await fetchUpstreamLatest(spec.upstream);
      return [name, v];
    })
  );
  const latest = {};
  for (const [name, v] of entries) {
    if (v) latest[name] = v;
  }

  try {
    mkdirSync(CACHE_DIR, { recursive: true });
    writeFileSync(CACHE_PATH, JSON.stringify({ fetched_at: Date.now(), latest }, null, 2), "utf8");
  } catch {}
  return latest;
}

async function main() {
  if (!existsSync(VERSIONS_PATH)) {
    process.stdout.write("{}\n");
    return;
  }

  try {
    assertSafeVersionsLock(VERSIONS_PATH);
  } catch {
    process.stdout.write("{}\n");
    return;
  }

  const lock = JSON.parse(readFileSync(VERSIONS_PATH, "utf8"));
  const packages = lock.packages || {};
  const host = isHostMachine();
  const discrepancies = [];
  const upgrades = [];

  const upstreamMap = process.env.SKIP_UPSTREAM_CHECK === "1"
    ? {}
    : await getUpstreamMap(packages, lock.upstream_check_ttl_hours || 24);

  for (const [name, spec] of Object.entries(packages)) {
    let installed = null;
    try {
      installed = getInstalledVersion(spec);
    } catch (err) {
      discrepancies.push(`- ${name}: REFUSED unsafe command/regex (${err?.message || err})`);
      continue;
    }
    const optionalHere = !host && Boolean(spec.optional_on_client);

    if (!installed) {
      if (!optionalHere) {
        discrepancies.push(`- ${name}: NOT INSTALLED (pinned: ${spec.pinned})`);
      }
      continue;
    }

    if (installed !== spec.pinned) {
      discrepancies.push(`- ${name}: installed=${installed} != pinned=${spec.pinned} (hint: ${spec.upgrade_hint || "check versions.json"})`);
    }

    const latest = upstreamMap[name];
    const isPrerelease = (v) => /-(alpha|beta|rc|canary|nightly|dev)/i.test(String(v || ""));
    if (latest && latest !== installed && latest !== spec.pinned) {
      if (!isPrerelease(latest) || isPrerelease(spec.pinned)) {
        upgrades.push(`- ${name}: newer upstream available (${latest}; installed=${installed}, pinned=${spec.pinned})`);
      }
    }
  }

  if (discrepancies.length === 0 && upgrades.length === 0) {
    process.stdout.write("{}\n");
    return;
  }

  const lines = ["[company-setup version check — ~/.grok/versions.json]"];
  if (discrepancies.length > 0) {
    lines.push("Version discrepancies detected (installed vs pinned):");
    lines.push(...discrepancies);
  }
  if (upgrades.length > 0) {
    lines.push("Newer upstream versions available:");
    lines.push(...upgrades);
  }
  lines.push("Warn the user if relevant to the current task, or update versions.json after upgrading.");

  const out = {
    hookSpecificOutput: {
      hookEventName: "SessionStart",
      additionalContext: lines.join("\n"),
    },
  };
  process.stdout.write(JSON.stringify(out) + "\n");
}

if (import.meta.main) {
  await main();
}
