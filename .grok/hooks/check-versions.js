#!/usr/bin/env bun
/**
 * Grok Build SessionStart hook: compares installed system package versions
 * against static ~/.grok/versions.json and cached upstream latest releases.
 *
 * Emits SessionStart hookSpecificOutput.additionalContext only when there is
 * a version discrepancy or a newer upstream release available.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const HOME = homedir();
const GROK_DIR = join(HOME, ".grok");
const VERSIONS_PATH = join(GROK_DIR, "versions.json");
const CACHE_DIR = join(GROK_DIR, "cache");
const CACHE_PATH = join(CACHE_DIR, "latest-versions.json");

function isHostMachine() {
  return existsSync(join(HOME, ".omlx", "bin", "omlx"));
}

function getInstalledVersion(spec) {
  const cmd = spec.command.map((c) => c.replaceAll("__HOME__", HOME));
  try {
    const res = Bun.spawnSync(cmd, { stdout: "pipe", stderr: "pipe" });
    if (res.exitCode !== 0) return null;
    const out = new TextDecoder().decode(res.stdout) + "\n" + new TextDecoder().decode(res.stderr);
    const m = out.match(new RegExp(spec.regex));
    return m ? m[1].trim() : null;
  } catch {
    return null;
  }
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

  const lock = JSON.parse(readFileSync(VERSIONS_PATH, "utf8"));
  const packages = lock.packages || {};
  const host = isHostMachine();
  const discrepancies = [];
  const upgrades = [];

  const upstreamMap = process.env.SKIP_UPSTREAM_CHECK === "1"
    ? {}
    : await getUpstreamMap(packages, lock.upstream_check_ttl_hours || 24);

  for (const [name, spec] of Object.entries(packages)) {
    const installed = getInstalledVersion(spec);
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

await main();
