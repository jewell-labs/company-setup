/**
 * Deterministic Grok Build (`~/.grok`), canonical `~/.agents/`, runtime harness symlinks,
 * and required Cloudflare `security-audit` skill installer & verifier.
 */

import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
import { dirname, join, relative, resolve, sep } from "node:path";
import {
  SCRIPT_DIR,
  WORK_DIR,
  checkFail,
  checkPass,
  checkWarn,
  die,
  fetchAsset,
  say,
  section,
  sh,
} from "./common.js";
import { ensurePinnedGrok, verifyAllPinnedVersions } from "./versions.js";

const SECURITY_AUDIT_REPO_URL = "https://github.com/cloudflare/security-audit-skill.git";
const SECURITY_AUDIT_GITHUB_REPO = "cloudflare/security-audit-skill";

export const CORE_RULE_FILES = [
  "00-core.md",
  "01-semver.md",
  "02-cloudflare-cd.md",
  "03-parallel-workers.md",
  "04-testing-and-hooks.md",
  "05-mcpfs.md",
];

export const MCPFS_CLIENT_FILES = [
  ["common.js", 0o644],
  ["broker.js", 0o755],
  ["headers-helper.js", 0o755],
  ["stdio-shim.js", 0o755],
  ["mcpfs-cli.js", 0o755],
];

async function getPinnedSecurityAuditSha(cfg) {
  const localVersions = SCRIPT_DIR ? join(SCRIPT_DIR, "versions.json") : "";
  const candidate = localVersions && existsSync(localVersions)
    ? localVersions
    : join(WORK_DIR, "versions.json");
  if (!existsSync(candidate)) {
    const ok = await fetchAsset("versions.json", candidate, cfg?.repo, cfg?.ref);
    if (!ok) die("Failed to fetch versions.json to resolve pinned security-audit commit SHA");
  }
  const parsed = JSON.parse(readFileSync(candidate, "utf8"));
  const sha = String(parsed?.skills?.["security-audit"]?.pinned_commit || "").trim();
  if (!/^[0-9a-f]{40}$/.test(sha)) {
    die("versions.json missing valid 40-char skills.security-audit.pinned_commit SHA");
  }
  return sha;
}

export async function installOrUpdateSecurityAuditSkill(targetHome, cfg) {
  const pinnedSha = await getPinnedSecurityAuditSha(cfg);
  const cacheRepoDir = join(targetHome, ".grok", "cache", "repos", "security-audit-skill");
  const agentsSkillsDir = join(targetHome, ".agents", "skills");
  const dstDir = join(agentsSkillsDir, "security-audit");
  const tmpDstDir = join(agentsSkillsDir, `.security-audit.tmp-${process.pid}`);

  mkdirSync(dirname(cacheRepoDir), { recursive: true });
  mkdirSync(agentsSkillsDir, { recursive: true });

  if (!existsSync(join(cacheRepoDir, ".git"))) {
    rmSync(cacheRepoDir, { recursive: true, force: true });
    const init = sh(["git", "init", cacheRepoDir]);
    if (!init.ok) die(`Failed to init cache repo for ${SECURITY_AUDIT_GITHUB_REPO}: ${init.stderr}`);
    const addOrigin = sh(["git", "-C", cacheRepoDir, "remote", "add", "origin", SECURITY_AUDIT_REPO_URL]);
    if (!addOrigin.ok) die(`Failed to configure origin for ${SECURITY_AUDIT_GITHUB_REPO}: ${addOrigin.stderr}`);
  }

  const fetched = sh(["git", "-C", cacheRepoDir, "fetch", "--depth", "1", "origin", pinnedSha]);
  if (!fetched.ok) die(`Failed to fetch pinned commit ${pinnedSha} of ${SECURITY_AUDIT_GITHUB_REPO}: ${fetched.stderr}`);
  const reset = sh(["git", "-C", cacheRepoDir, "reset", "--hard", pinnedSha]);
  if (!reset.ok) die(`Failed to checkout pinned commit ${pinnedSha} of ${SECURITY_AUDIT_GITHUB_REPO}: ${reset.stderr}`);

  const headRes = sh(["git", "-C", cacheRepoDir, "rev-parse", "HEAD"]);
  const sha = headRes.ok ? headRes.stdout.trim() : "";
  if (sha !== pinnedSha) {
    die(`Security audit skill SHA mismatch: expected ${pinnedSha}, got ${sha || "(empty)"}`);
  }

  const srcSkillDir = join(cacheRepoDir, "skills", "security-audit");
  if (!existsSync(join(srcSkillDir, "SKILL.md"))) {
    die(`${SECURITY_AUDIT_GITHUB_REPO} missing skills/security-audit/SKILL.md`);
  }

  // Copy with links resolved (per Cloudflare's install instructions; never symlink to live git clone)
  rmSync(tmpDstDir, { recursive: true, force: true });
  const cpRes = sh(["cp", "-rL", srcSkillDir, tmpDstDir]);
  if (!cpRes.ok) die(`Failed to copy security-audit skill: ${cpRes.stderr}`);
  writeFileSync(join(tmpDstDir, ".commit"), sha + "\n", "utf8");

  rmSync(dstDir, { recursive: true, force: true });
  const mvRes = sh(["mv", tmpDstDir, dstDir]);
  if (!mvRes.ok) die(`Failed to activate security-audit skill at ${dstDir}: ${mvRes.stderr}`);

  say(`Synced required Cloudflare security-audit skill (${sha.slice(0, 7)}) -> ${dstDir}`);
  return sha;
}

export async function checkSecurityAuditSkillLatest(targetHome) {
  const dstDir = join(targetHome, ".agents", "skills", "security-audit");
  const stampPath = join(dstDir, ".commit");
  if (!existsSync(join(dstDir, "SKILL.md")) || !existsSync(stampPath)) {
    checkWarn(`security-audit skill NOT INSTALLED in ${dstDir} (run: bun setup.js update)`);
    return;
  }
  const localSha = readFileSync(stampPath, "utf8").trim();
  try {
    const resp = await fetch(`https://api.github.com/repos/${SECURITY_AUDIT_GITHUB_REPO}/commits/main`, {
      headers: { Accept: "application/vnd.github+json", "User-Agent": "company-setup-update-check" },
      signal: AbortSignal.timeout(5000),
    });
    if (!resp.ok) {
      checkPass(`security-audit installed at ${localSha.slice(0, 7)} (upstream GitHub API HTTP ${resp.status})`);
      return;
    }
    const data = await resp.json();
    const remoteSha = String(data.sha || "").trim();
    if (remoteSha && !remoteSha.startsWith(localSha) && !localSha.startsWith(remoteSha)) {
      checkWarn(`security-audit ${localSha.slice(0, 7)} is behind ${SECURITY_AUDIT_GITHUB_REPO}@main (${remoteSha.slice(0, 7)}; run: bun setup.js update)`);
    } else {
      checkPass(`security-audit ${localSha.slice(0, 7)} is up to date with ${SECURITY_AUDIT_GITHUB_REPO}@main`);
    }
  } catch {
    checkPass(`security-audit installed at ${localSha.slice(0, 7)} (offline; skipped upstream check)`);
  }
}

function lstatOrNull(p) {
  try {
    return lstatSync(p);
  } catch (err) {
    if (err?.code === "ENOENT") return null;
    throw err;
  }
}

/**
 * Reject any symlink (including dangling symlinks) along every component from `rootDir`
 * down to `targetPath` (THREAT-MODEL.md I13 / CWE-59).
 */
function assertNoSymlinkPath(rootDir, targetPath) {
  const rootAbs = resolve(rootDir);
  const targetAbs = resolve(targetPath);
  const rel = relative(rootAbs, targetAbs);
  if (!rel || rel.startsWith("..") || rel.startsWith(sep)) {
    die(`Refusing path outside target home (${rootAbs}): ${targetAbs}`);
  }
  let cur = rootAbs;
  for (const part of rel.split(sep).filter(Boolean)) {
    cur = join(cur, part);
    const lst = lstatOrNull(cur);
    if (lst && lst.isSymbolicLink()) {
      die(`Refusing symlinked path component under ${rootAbs}: ${cur}`);
    }
  }
}

function ensureSafeDir(rootDir, dirPath, mode = null) {
  assertNoSymlinkPath(rootDir, dirPath);
  const rootAbs = resolve(rootDir);
  const rel = relative(rootAbs, resolve(dirPath));
  let cur = rootAbs;
  for (const part of rel.split(sep).filter(Boolean)) {
    cur = join(cur, part);
    const lst = lstatOrNull(cur);
    if (!lst) {
      mkdirSync(cur, mode ? { mode } : undefined);
    } else if (lst.isSymbolicLink() || !lst.isDirectory()) {
      die(`Refusing non-directory or symlinked path: ${cur}`);
    }
  }
  if (mode !== null) {
    assertNoSymlinkPath(rootDir, dirPath);
    chmodSync(dirPath, mode);
  }
}

function writeFileAtomicNoFollow(rootDir, dstPath, contentBuf, mode) {
  ensureSafeDir(rootDir, dirname(dstPath));
  assertNoSymlinkPath(rootDir, dstPath);
  const existing = lstatOrNull(dstPath);
  if (existing && (existing.isSymbolicLink() || !existing.isFile())) {
    die(`Refusing to overwrite symlink or non-regular file: ${dstPath}`);
  }
  const tmpPath = join(dirname(dstPath), `.tmp.${process.pid}.${randomBytes(8).toString("hex")}`);
  const flags =
    fsConstants.O_WRONLY |
    fsConstants.O_CREAT |
    fsConstants.O_EXCL |
    (fsConstants.O_NOFOLLOW || 0);
  const fd = openSync(tmpPath, flags, mode);
  try {
    writeSync(fd, contentBuf);
    closeSync(fd);
  } catch (err) {
    try { closeSync(fd); } catch {}
    try { unlinkSync(tmpPath); } catch {}
    throw err;
  }
  chmodSync(tmpPath, mode);
  renameSync(tmpPath, dstPath);
}

export async function installGrokConfig(targetHome, cfg) {
  const grokDir = join(targetHome, ".grok");
  const mcpDir = join(grokDir, "mcp");
  const hooksDir = join(grokDir, "hooks");
  const agentsRoot = join(targetHome, ".agents");

  const mcpfsDir = join(agentsRoot, "mcpfs");

  section(`Installing deterministic Grok Build & canonical .agents config (${grokDir}, ${agentsRoot})`);

  // Enforce non-symlinked ancestors + 0700 ~/.agents/mcpfs/ directory before installing client files (THREAT-MODEL.md I13)
  ensureSafeDir(targetHome, mcpfsDir, 0o700);

  // Declarative asset table: [repoRelPath, destPath, mode, shouldRenderTemplate]
  const assets = [
    [".grok/mcp/systemone.js", join(mcpDir, "systemone.js"), 0o644, false],
    [".grok/mcp/omlx-local-mcp.js", join(mcpDir, "omlx-local-mcp.js"), 0o755, false],
    [".agents/AGENTS.md", join(agentsRoot, "AGENTS.md"), 0o644, false],
    [".agents/mcpfs.json", join(agentsRoot, "mcpfs.json"), 0o644, true],
    ...MCPFS_CLIENT_FILES.map(([f, mode]) => [`apps/mcpfs/client/${f}`, join(mcpfsDir, f), mode, false]),
    ...CORE_RULE_FILES.map((f) => [`.agents/rules/${f}`, join(agentsRoot, "rules", f), 0o644, false]),
    [".agents/skills/local-first-coding/SKILL.md", join(agentsRoot, "skills", "local-first-coding", "SKILL.md"), 0o644, false],
    [".agents/agents/local-coder.md", join(agentsRoot, "agents", "local-coder.md"), 0o644, false],
    [".agents/sync-symlinks.js", join(agentsRoot, "sync-symlinks.js"), 0o755, false],
    ["versions.json", join(grokDir, "versions.json"), 0o644, false],
    [".grok/hooks/session-start-agent-symlinks.json", join(hooksDir, "session-start-agent-symlinks.json"), 0o644, true],
    [".grok/hooks/check-versions.js", join(hooksDir, "check-versions.js"), 0o755, false],
    [".grok/hooks/session-start-versions.json", join(hooksDir, "session-start-versions.json"), 0o644, true],
    [".grok/hooks/repo-context.js", join(hooksDir, "repo-context.js"), 0o755, false],
    [".grok/hooks/session-start-repo-context.json", join(hooksDir, "session-start-repo-context.json"), 0o644, true],
    [".grok/hooks/check-company-setup.js", join(hooksDir, "check-company-setup.js"), 0o755, false],
    [".grok/hooks/session-start-company-setup.json", join(hooksDir, "session-start-company-setup.json"), 0o644, true],
    [".grok/statusline.sh", join(grokDir, "statusline.sh"), 0o755, false],
    [".grok/hooks/statusline-state.sh", join(hooksDir, "statusline-state.sh"), 0o755, false],
    [".grok/hooks/statusline-state.json", join(hooksDir, "statusline-state.json"), 0o644, false],
  ];

  const apex = cfg.apex || "acme.example";
  const mcpfsSubdomain = cfg.mcpfsSubdomain || "mcp";
  const renderTemplate = (raw) =>
    raw
      .replaceAll("__HOME__", targetHome)
      .replaceAll("__APEX__", apex)
      .replaceAll("__MCPFS_SUBDOMAIN__", mcpfsSubdomain);

  // Fetch & install all declarative assets first via atomic O_NOFOLLOW writes so ~/.agents/mcpfs/headers-helper.js exists before config.toml rendering
  for (const [relPath, dstPath, mode, shouldRender] of assets) {
    const tmpPath = join(WORK_DIR, "grok-assets", relPath);
    if (!(await fetchAsset(relPath, tmpPath, cfg.repo, cfg.ref))) die(`Failed to fetch ${relPath}`);
    const payload = shouldRender
      ? Buffer.from(renderTemplate(readFileSync(tmpPath, "utf8")), "utf8")
      : readFileSync(tmpPath);
    writeFileAtomicNoFollow(targetHome, dstPath, payload, mode);
  }

  // Fetch and render ~/.grok/config.toml (with backup on diff)
  const cfgTpl = join(WORK_DIR, "grok-config.toml");
  if (!(await fetchAsset(".grok/config.toml", cfgTpl, cfg.repo, cfg.ref))) die("Failed to fetch .grok/config.toml");
  let rendered = renderTemplate(readFileSync(cfgTpl, "utf8"));
  if (cfg.omlxPort !== 8000) {
    rendered = rendered.replace("http://127.0.0.1:8000/v1", `http://127.0.0.1:${cfg.omlxPort}/v1`);
  }
  const mcpfsHelperPath = join(mcpfsDir, "headers-helper.js");
  if (cfg.mcpfsEnabled && existsSync(mcpfsHelperPath)) {
    rendered = rendered.replace(
      /(\[mcp_servers\.mcpfs\][\s\S]*?headers_helper = "[^\n]+"\n)enabled = false/,
      "$1enabled = true"
    );
  }
  ensureSafeDir(targetHome, grokDir);
  const dstCfg = join(grokDir, "config.toml");
  assertNoSymlinkPath(targetHome, dstCfg);
  if (existsSync(dstCfg) && readFileSync(dstCfg, "utf8") !== rendered) {
    const ts = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 15);
    const bak = `${dstCfg}.bak-${ts}`;
    copyFileSync(dstCfg, bak);
    say(`Backed up existing ${dstCfg} to ${bak}`);
  }
  writeFileAtomicNoFollow(targetHome, dstCfg, Buffer.from(rendered, "utf8"), 0o600);

  // Record checkout metadata & install repo pre-commit hook when running from a checkout
  if (SCRIPT_DIR && existsSync(join(SCRIPT_DIR, ".git"))) {
    const gitHead = sh(["git", "-C", SCRIPT_DIR, "rev-parse", "HEAD"]);
    if (gitHead.ok && gitHead.stdout.trim()) {
      writeFileSync(join(grokDir, "company-setup.commit"), gitHead.stdout.trim() + "\n", "utf8");
    }
    const remoteUrl = sh(["git", "-C", SCRIPT_DIR, "remote", "get-url", "origin"]);
    let ghRepo = cfg.repo || "";
    const m = remoteUrl.ok ? remoteUrl.stdout.trim().match(/github\.com[:/]([^/]+\/[^/.]+)(?:\.git)?$/i) : null;
    if (m) ghRepo = m[1];
    writeFileSync(join(grokDir, "company-setup.repo"), JSON.stringify({ dir: SCRIPT_DIR, repo: ghRepo }, null, 2) + "\n", "utf8");
    if (existsSync(join(SCRIPT_DIR, ".githooks"))) {
      sh(["git", "-C", SCRIPT_DIR, "config", "core.hooksPath", ".githooks"]);
    }
  }

  await installOrUpdateSecurityAuditSkill(targetHome, cfg);

  // Clear and recreate relative symlinks from ~/.agents/ (and repo .agents/) into .grok, .claude, .pi, .cursor
  const dstSyncSymlinks = join(agentsRoot, "sync-symlinks.js");
  const syncArgs = [process.execPath, dstSyncSymlinks, "--home", targetHome];
  if (SCRIPT_DIR && existsSync(join(SCRIPT_DIR, ".agents"))) syncArgs.push("--project", SCRIPT_DIR);
  const syncRes = sh(syncArgs);
  if (!syncRes.ok) die(`Failed to sync .agents symlinks: ${syncRes.stderr}`);

  ensurePinnedGrok(targetHome, dstCfg, rendered);
  say("Installed canonical ~/.agents/ + runtime symlinks (.grok, .claude, .pi, .cursor), deterministic ~/.grok/config.toml, omlx-local MCP, versions.json, SessionStart hooks, and custom statusline.");
}

function verifyHookScriptAndDef(scriptPath, defPath, expectedCmdSubstr, env = {}) {
  if (existsSync(scriptPath) && (statSync(scriptPath).mode & 0o111) !== 0) {
    const r = sh([process.execPath, scriptPath], { env });
    let ok = false;
    try { JSON.parse(r.stdout.trim() || "{}"); ok = r.ok; } catch {}
    if (ok) checkPass(`${scriptPath} executable and returns valid SessionStart JSON`);
    else checkFail(`${scriptPath} failed execution or returned invalid JSON`);
  } else {
    checkFail(`${scriptPath} missing or not executable`);
  }

  if (existsSync(defPath) && readFileSync(defPath, "utf8").includes(expectedCmdSubstr)) {
    checkPass(`${defPath} configured for SessionStart`);
  } else {
    checkFail(`${defPath} missing or unrendered`);
  }
}

export function verifyGrokConfig(targetHome, omlxPort) {
  const grokDir = join(targetHome, ".grok");
  const cfgPath = join(grokDir, "config.toml");
  const mcpPath = join(grokDir, "mcp", "omlx-local-mcp.js");
  const skillPath = join(grokDir, "skills", "local-first-coding", "SKILL.md");

  if (existsSync(cfgPath)) {
    const text = readFileSync(cfgPath, "utf8");
    const required = [
      "[managed_mcps]",
      "enabled = false",
      "gateway_tools_enabled = false",
      "managed_config = false",
      "[compat.cursor]",
      "[compat.claude]",
      "[model_providers.omlx]",
      "[mcp_servers.omlx-local]",
      "[mcp_servers.mcpfs]",
      "Read(~/.agents/mcpfs/oauth*.json)",
      "Bash(*broker.sock*)",
      "Bash(*headers-helper*)",
      `${targetHome}/.grok/mcp/omlx-local-mcp.js`,
      "[ui.status_line]",
      "[permission]",
    ];
    const hasUnrendered = /__(HOME|APEX|MCPFS_SUBDOMAIN)__/.test(text);
    if (required.every((r) => text.includes(r)) && !hasUnrendered) {
      checkPass(`${cfgPath} enforces deterministic lockdown + permissions + statusline + omlx-local & mcpfs MCP entries`);
    } else {
      checkFail(`${cfgPath} missing required deterministic lockdown, permissions, statusline, mcpfs entries, or contains unrendered placeholders`);
    }
  } else {
    checkFail(`${cfgPath} missing`);
  }

  if (existsSync(mcpPath) && (statSync(mcpPath).mode & 0o111) !== 0) {
    const payload =
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } }) + "\n" +
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n";
    const r = sh([process.execPath, mcpPath], {
      stdin: new TextEncoder().encode(payload),
      env: { OMLX_BASE_URL: `http://127.0.0.1:${omlxPort}` },
    });
    const lines = r.stdout.trim().split("\n").filter(Boolean);
    let ok = false;
    try {
      const r1 = JSON.parse(lines[0] || "{}");
      const r2 = JSON.parse(lines[1] || "{}");
      const names = (r2?.result?.tools || []).map((t) => t.name);
      ok = r1?.result?.serverInfo?.name === "omlx-local" && names.includes("list_local_models") && names.includes("run_local_coder");
    } catch {}
    if (ok) checkPass(`${mcpPath} passes Bun MCP JSON-RPC initialize & tools/list handshake`);
    else checkFail(`${mcpPath} failed MCP JSON-RPC handshake`);
  } else {
    checkFail(`${mcpPath} missing or not executable`);
  }

  if (existsSync(skillPath)) checkPass(`${skillPath} present`);
  else checkFail(`${skillPath} missing`);

  const versionsPath = join(grokDir, "versions.json");
  if (existsSync(versionsPath)) checkPass(`${versionsPath} present`);
  else checkFail(`${versionsPath} missing`);

  verifyAllPinnedVersions(targetHome);

  verifyHookScriptAndDef(
    join(grokDir, "hooks", "check-versions.js"),
    join(grokDir, "hooks", "session-start-versions.json"),
    `${targetHome}/.grok/hooks/check-versions.js`,
    { SKIP_UPSTREAM_CHECK: "1" }
  );

  const repoHookScriptPath = join(grokDir, "hooks", "repo-context.js");
  const repoHookDefPath = join(grokDir, "hooks", "session-start-repo-context.json");
  if (existsSync(repoHookScriptPath) && (statSync(repoHookScriptPath).mode & 0o111) !== 0) {
    const rRepo = sh([process.execPath, repoHookScriptPath], { env: { SKIP_GH_PR_CHECK: "1" } });
    const rTmp = sh([process.execPath, repoHookScriptPath], { cwd: "/tmp", env: { SKIP_GH_PR_CHECK: "1" } });
    let ok = false;
    try {
      JSON.parse(rRepo.stdout.trim() || "{}");
      const tmpObj = JSON.parse(rTmp.stdout.trim() || "{}");
      ok = rRepo.ok && rTmp.ok && Object.keys(tmpObj).length === 0;
    } catch {}
    if (ok) checkPass(`${repoHookScriptPath} works in both Git repos and non-Git directories (/tmp)`);
    else checkFail(`${repoHookScriptPath} failed execution or returned invalid JSON`);
  } else {
    checkFail(`${repoHookScriptPath} missing or not executable`);
  }
  if (existsSync(repoHookDefPath) && readFileSync(repoHookDefPath, "utf8").includes(`${targetHome}/.grok/hooks/repo-context.js`)) {
    checkPass(`${repoHookDefPath} configured for SessionStart`);
  } else {
    checkFail(`${repoHookDefPath} missing or unrendered`);
  }

  const statuslinePath = join(grokDir, "statusline.sh");
  const statusStateShPath = join(grokDir, "hooks", "statusline-state.sh");
  const statusStateJsonPath = join(grokDir, "hooks", "statusline-state.json");
  if (
    existsSync(statuslinePath) && (statSync(statuslinePath).mode & 0o111) !== 0 &&
    existsSync(statusStateShPath) && (statSync(statusStateShPath).mode & 0o111) !== 0 &&
    existsSync(statusStateJsonPath)
  ) {
    checkPass(`Custom statusline (${statuslinePath}) + state hook installed`);
  } else {
    checkFail(`Custom statusline or state hook missing in ${grokDir}`);
  }

  const agentsRoot = join(targetHome, ".agents");
  const canonicalAgentsMd = join(agentsRoot, "AGENTS.md");
  const canonicalMcpfsJson = join(agentsRoot, "mcpfs.json");
  const canonicalRulePaths = CORE_RULE_FILES.map((f) => [f, join(agentsRoot, "rules", f)]);
  const canonicalSkillDir = join(agentsRoot, "skills", "local-first-coding");
  const canonicalLocalCoder = join(agentsRoot, "agents", "local-coder.md");
  const syncSymlinksPath = join(agentsRoot, "sync-symlinks.js");
  const symlinkHookDefPath = join(grokDir, "hooks", "session-start-agent-symlinks.json");

  const missingRules = canonicalRulePaths.filter(([, p]) => !existsSync(p)).map(([f]) => f);
  const rulesWithoutMermaid = canonicalRulePaths
    .filter(([, p]) => existsSync(p) && !readFileSync(p, "utf8").includes("```mermaid"))
    .map(([f]) => f);
  if (
    existsSync(canonicalAgentsMd) &&
    missingRules.length === 0 &&
    rulesWithoutMermaid.length === 0 &&
    existsSync(join(canonicalSkillDir, "SKILL.md")) &&
    existsSync(canonicalLocalCoder)
  ) {
    checkPass(`Canonical ${agentsRoot} (AGENTS.md, ${CORE_RULE_FILES.length} rules w/ Mermaid diagrams, skills, agents) present`);
  } else {
    checkFail(`Canonical ${agentsRoot} incomplete (missingRules=[${missingRules.join(",")}], missingMermaid=[${rulesWithoutMermaid.join(",")}])`);
  }

  if (existsSync(canonicalMcpfsJson)) {
    const rawMcpfs = readFileSync(canonicalMcpfsJson, "utf8");
    let mcpfsOk = false;
    try {
      const parsed = JSON.parse(rawMcpfs);
      mcpfsOk =
        parsed?.$schema_version === "2.0" &&
        typeof parsed?.gateway === "string" &&
        parsed.gateway.startsWith("https://") &&
        !/__(HOME|APEX|MCPFS_SUBDOMAIN)__/.test(rawMcpfs) &&
        Boolean(parsed?.servers?.["omlx-local"]) &&
        Boolean(parsed?.servers?.sem);
    } catch {}
    if (mcpfsOk) {
      checkPass(`Canonical ${canonicalMcpfsJson} valid v2.0 global mcpfs manifest (gateway + omlx-local + sem)`);
    } else {
      checkFail(`Canonical ${canonicalMcpfsJson} invalid JSON, wrong schema version, missing servers, or unrendered placeholders`);
    }
  } else {
    checkFail(`Canonical ${canonicalMcpfsJson} missing`);
  }

  const mcpfsClientDir = join(agentsRoot, "mcpfs");
  const missingClientFiles = MCPFS_CLIENT_FILES.filter(([f, mode]) => {
    const p = join(mcpfsClientDir, f);
    if (!existsSync(p)) return true;
    if ((mode & 0o111) !== 0 && (statSync(p).mode & 0o111) === 0) return true;
    return false;
  }).map(([f]) => f);
  const mcpfsDirSafe =
    existsSync(mcpfsClientDir) &&
    !lstatSync(mcpfsClientDir).isSymbolicLink() &&
    (statSync(mcpfsClientDir).mode & 0o777) === 0o700;
  if (mcpfsDirSafe && missingClientFiles.length === 0) {
    checkPass(`Local mcpfs client (${mcpfsClientDir}, mode 0700) with broker, headers-helper, stdio-shim & CLI installed`);
  } else {
    checkFail(`Local mcpfs client incomplete or insecure at ${mcpfsClientDir} (dirSafe=${mcpfsDirSafe}, missing=[${missingClientFiles.join(",")}])`);
  }

  if (existsSync(syncSymlinksPath) && (statSync(syncSymlinksPath).mode & 0o111) !== 0) {
    const r = sh([process.execPath, syncSymlinksPath, "--hook", "--home", targetHome]);
    let ok = false;
    try { JSON.parse(r.stdout.trim() || "{}"); ok = r.ok; } catch {}
    if (ok) checkPass(`${syncSymlinksPath} executable and returns valid SessionStart JSON`);
    else checkFail(`${syncSymlinksPath} failed execution or returned invalid JSON`);
  } else {
    checkFail(`${syncSymlinksPath} missing or not executable`);
  }
  if (existsSync(symlinkHookDefPath) && readFileSync(symlinkHookDefPath, "utf8").includes(`${targetHome}/.agents/sync-symlinks.js`)) {
    checkPass(`${symlinkHookDefPath} configured for SessionStart`);
  } else {
    checkFail(`${symlinkHookDefPath} missing or unrendered`);
  }

  const canonicalSecurityAuditDir = join(agentsRoot, "skills", "security-audit");
  const securityAuditStamp = join(canonicalSecurityAuditDir, ".commit");
  const securityAuditAdvise = join(canonicalSecurityAuditDir, "advise.cjs");
  if (
    existsSync(join(canonicalSecurityAuditDir, "SKILL.md")) &&
    existsSync(securityAuditAdvise) &&
    existsSync(securityAuditStamp) &&
    !lstatSync(canonicalSecurityAuditDir).isSymbolicLink()
  ) {
    const sha = readFileSync(securityAuditStamp, "utf8").trim().slice(0, 7);
    checkPass(`Canonical ${canonicalSecurityAuditDir} present (${sha}, resolved copy)`);
    const adviseRes = sh([process.execPath, join(grokDir, "skills", "security-audit", "advise.cjs"), "--repo", SCRIPT_DIR || "/tmp"]);
    if (adviseRes.ok) checkPass(`security-audit advise.cjs smoke check passed via bun`);
    else checkFail(`security-audit advise.cjs smoke check failed: ${adviseRes.stderr.trim()}`);
  } else {
    checkFail(`Required Cloudflare security-audit skill missing or symlinked at ${canonicalSecurityAuditDir}`);
  }

  const symlinkChecks = [
    [join(grokDir, "skills", "local-first-coding"), canonicalSkillDir],
    [join(targetHome, ".claude", "skills", "local-first-coding"), canonicalSkillDir],
    [join(targetHome, ".pi", "agent", "skills", "local-first-coding"), canonicalSkillDir],
    [join(targetHome, ".cursor", "skills", "local-first-coding"), canonicalSkillDir],
    [join(grokDir, "skills", "security-audit"), canonicalSecurityAuditDir],
    [join(targetHome, ".claude", "skills", "security-audit"), canonicalSecurityAuditDir],
    [join(targetHome, ".pi", "agent", "skills", "security-audit"), canonicalSecurityAuditDir],
    [join(targetHome, ".cursor", "skills", "security-audit"), canonicalSecurityAuditDir],
    ...canonicalRulePaths.flatMap(([f, canonicalRule]) => [
      [join(grokDir, "rules", f), canonicalRule],
      [join(targetHome, ".claude", "rules", f), canonicalRule],
      [join(targetHome, ".pi", "agent", "rules", f), canonicalRule],
      [join(targetHome, ".cursor", "rules", f), canonicalRule],
    ]),
    [join(grokDir, "agents", "local-coder.md"), canonicalLocalCoder],
    [join(grokDir, "AGENTS.md"), canonicalAgentsMd],
    [join(targetHome, ".claude", "CLAUDE.md"), canonicalAgentsMd],
    [join(targetHome, ".pi", "agent", "AGENTS.md"), canonicalAgentsMd],
  ];
  const brokenLinks = symlinkChecks.filter(([linkPath, expectedTarget]) => {
    try {
      return !lstatSync(linkPath).isSymbolicLink() || realpathSync(linkPath) !== realpathSync(expectedTarget);
    } catch {
      return true;
    }
  });
  if (brokenLinks.length === 0) {
    checkPass(`All ${symlinkChecks.length} harness symlinks (.grok, .claude, .pi, .cursor) resolve cleanly to ${agentsRoot}`);
  } else {
    checkFail(`Broken or non-symlink harness paths: ${brokenLinks.map(([p]) => p).join(", ")}`);
  }

  verifyHookScriptAndDef(
    join(grokDir, "hooks", "check-company-setup.js"),
    join(grokDir, "hooks", "session-start-company-setup.json"),
    `${targetHome}/.grok/hooks/check-company-setup.js`,
    { SKIP_REMOTE_CHECK: "1" }
  );
}
