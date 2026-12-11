#!/usr/bin/env bun
/**
 * Grok Build SessionStart hook:
 * 1. Compares locally installed company-setup commit against its GitHub origin/main (cached 1h).
 * 2. Compares locally installed cloudflare/security-audit-skill commit against GitHub main (cached 1h).
 * If either is missing or behind, warns the agent with the exact one-command refresh.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const HOME = homedir();
const GROK_DIR = join(HOME, ".grok");
const REPO_META_PATH = join(GROK_DIR, "company-setup.repo");
const STAMP_PATH = join(GROK_DIR, "company-setup.commit");
const SEC_AUDIT_STAMP_PATH = join(HOME, ".agents", "skills", "security-audit", ".commit");
const CACHE_DIR = join(GROK_DIR, "cache");
const COMPANY_CACHE_PATH = join(CACHE_DIR, "company-setup-remote.json");
const SEC_AUDIT_CACHE_PATH = join(CACHE_DIR, "security-audit-remote.json");
const TTL_MS = 60 * 60 * 1000; // 1 hour

function getRepoMeta() {
  if (!existsSync(REPO_META_PATH)) return { dir: "", repo: "" };
  try {
    const parsed = JSON.parse(readFileSync(REPO_META_PATH, "utf8"));
    return {
      dir: String(parsed?.dir || "").trim(),
      repo: String(parsed?.repo || "").trim(),
    };
  } catch {
    return { dir: "", repo: "" };
  }
}

function getLocalCompanyCommit(repoDir) {
  if (existsSync(STAMP_PATH)) {
    const s = readFileSync(STAMP_PATH, "utf8").trim();
    if (s) return s;
  }
  if (repoDir && existsSync(join(repoDir, ".git"))) {
    try {
      const r = Bun.spawnSync(["git", "-C", repoDir, "rev-parse", "HEAD"], {
        stdout: "pipe",
        stderr: "pipe",
        timeout: 1500,
      });
      if (r.exitCode === 0) return new TextDecoder().decode(r.stdout).trim();
    } catch {}
  }
  return null;
}

function getLocalSecurityAuditCommit() {
  if (!existsSync(SEC_AUDIT_STAMP_PATH)) return null;
  try {
    const s = readFileSync(SEC_AUDIT_STAMP_PATH, "utf8").trim();
    return s || null;
  } catch {
    return null;
  }
}

async function getRemoteCommit(repo, cachePath) {
  if (!repo || repo.startsWith("your-org/")) return null;
  if (existsSync(cachePath)) {
    try {
      const cached = JSON.parse(readFileSync(cachePath, "utf8"));
      if (cached && typeof cached.fetched_at === "number" && Date.now() - cached.fetched_at < TTL_MS && cached.sha) {
        return cached;
      }
    } catch {}
  }
  try {
    const resp = await fetch(`https://api.github.com/repos/${repo}/commits/main`, {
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
      writeFileSync(cachePath, JSON.stringify(result, null, 2), "utf8");
    } catch {}
    return result;
  } catch {
    return null;
  }
}

async function main() {
  if (process.env.SKIP_REMOTE_CHECK === "1") {
    process.stdout.write("{}\n");
    return;
  }

  const warnings = [];
  const meta = getRepoMeta();
  const localCompanySha = getLocalCompanyCommit(meta.dir);
  const localSecAuditSha = getLocalSecurityAuditCommit();
  const setupCmd = meta.dir ? `bun ${meta.dir}/setup.js` : "bun setup.js";

  const [remoteCompany, remoteSecAudit] = await Promise.all([
    localCompanySha && meta.repo ? getRemoteCommit(meta.repo, COMPANY_CACHE_PATH) : Promise.resolve(null),
    getRemoteCommit("cloudflare/security-audit-skill", SEC_AUDIT_CACHE_PATH),
  ]);

  if (
    localCompanySha &&
    remoteCompany?.sha &&
    !remoteCompany.sha.startsWith(localCompanySha) &&
    !localCompanySha.startsWith(remoteCompany.sha)
  ) {
    warnings.push(
      "[company-setup update available]",
      `Local installed commit (${localCompanySha.slice(0, 7)}) is behind ${meta.repo}@main (${remoteCompany.sha.slice(0, 7)}: "${remoteCompany.message}").`,
      meta.dir ? `Refresh: git -C ${meta.dir} pull --ff-only && ${setupCmd} grok` : `Refresh: git pull --ff-only && bun setup.js grok`
    );
  }

  if (!localSecAuditSha) {
    warnings.push(
      "[security-audit skill missing]",
      "Required Cloudflare security-audit skill is not installed in ~/.agents/skills/security-audit.",
      `Install: ${setupCmd} grok`
    );
  } else if (
    remoteSecAudit?.sha &&
    !remoteSecAudit.sha.startsWith(localSecAuditSha) &&
    !localSecAuditSha.startsWith(remoteSecAudit.sha)
  ) {
    warnings.push(
      "[security-audit skill update available]",
      `Installed cloudflare/security-audit-skill (${localSecAuditSha.slice(0, 7)}) is behind main (${remoteSecAudit.sha.slice(0, 7)}: "${remoteSecAudit.message}").`,
      `Update to latest: ${setupCmd} update`
    );
  }

  if (warnings.length === 0) {
    process.stdout.write("{}\n");
    return;
  }

  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "SessionStart",
        additionalContext: warnings.join("\n"),
      },
    }) + "\n"
  );
}

await main();
