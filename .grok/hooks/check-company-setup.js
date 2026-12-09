#!/usr/bin/env bun
/**
 * Grok Build SessionStart hook: compares the locally installed
 * jewell-labs/company-setup commit against GitHub origin/main (cached 1h).
 * If behind, warns the agent and suggests pulling & re-running `bun setup.js grok`.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const HOME = homedir();
const GROK_DIR = join(HOME, ".grok");
const REPO_DIR = join(HOME, "github", "jewell-labs", "company-setup");
const STAMP_PATH = join(GROK_DIR, "company-setup.commit");
const CACHE_DIR = join(GROK_DIR, "cache");
const CACHE_PATH = join(CACHE_DIR, "company-setup-remote.json");
const TTL_MS = 60 * 60 * 1000; // 1 hour

function getLocalCommit() {
  if (existsSync(STAMP_PATH)) {
    const s = readFileSync(STAMP_PATH, "utf8").trim();
    if (s) return s;
  }
  if (existsSync(join(REPO_DIR, ".git"))) {
    try {
      const r = Bun.spawnSync(["git", "-C", REPO_DIR, "rev-parse", "HEAD"], {
        stdout: "pipe",
        stderr: "pipe",
        timeout: 1500,
      });
      if (r.exitCode === 0) return new TextDecoder().decode(r.stdout).trim();
    } catch {}
  }
  return null;
}

async function getRemoteCommit() {
  if (existsSync(CACHE_PATH)) {
    try {
      const cached = JSON.parse(readFileSync(CACHE_PATH, "utf8"));
      if (cached && typeof cached.fetched_at === "number" && Date.now() - cached.fetched_at < TTL_MS && cached.sha) {
        return cached;
      }
    } catch {}
  }
  try {
    const resp = await fetch("https://api.github.com/repos/jewell-labs/company-setup/commits/main", {
      headers: { Accept: "application/vnd.github+json", "User-Agent": "company-setup-sync-check" },
      signal: AbortSignal.timeout(2500),
    });
    if (!resp.ok) return null;
    const data = await resp.json();
    const sha = String(data.sha || "").trim();
    const message = String(data.commit?.message || "").split("\n")[0].trim();
    if (!sha) return null;
    const result = { fetched_at: Date.now(), sha, message };
    try {
      mkdirSync(CACHE_DIR, { recursive: true });
      writeFileSync(CACHE_PATH, JSON.stringify(result, null, 2), "utf8");
    } catch {}
    return result;
  } catch {
    return null;
  }
}

async function main() {
  const localSha = getLocalCommit();
  if (!localSha || process.env.SKIP_REMOTE_CHECK === "1") {
    process.stdout.write("{}\n");
    return;
  }

  const remote = await getRemoteCommit();
  if (!remote || !remote.sha || remote.sha.startsWith(localSha) || localSha.startsWith(remote.sha)) {
    process.stdout.write("{}\n");
    return;
  }

  const lines = [
    "[company-setup update available]",
    `Local installed commit (${localSha.slice(0, 7)}) is behind jewell-labs/company-setup@main (${remote.sha.slice(0, 7)}: "${remote.message}").`,
    "Suggest to the user (or run if appropriate) reinstalling on this machine:",
    `  git -C ${REPO_DIR} pull --ff-only && bun ${REPO_DIR}/setup.js grok`,
  ];

  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "SessionStart",
        additionalContext: lines.join("\n"),
      },
    }) + "\n"
  );
}

await main();
