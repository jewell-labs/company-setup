/**
 * Deterministic Grok Build (`~/.grok`), canonical `~/.agents/`, runtime harness symlinks,
 * and required Cloudflare `security-audit` skill installer & verifier.
 */

import {
  existsSync,
  lstatSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
} from "node:fs";
import { dirname, join } from "node:path";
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
import {
  assertNoSymlinkPath,
  ensureSafeDir,
  unlinkRegularFileNoFollow,
  writeFileAtomicNoFollow,
} from "./safe-fs.js";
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
  "06-logging.md",
];

export const MCPFS_CLIENT_FILES = [
  ["common.js", 0o644],
  ["telemetry.js", 0o644],
  ["broker.js", 0o755],
  ["headers-helper.js", 0o755],
  ["stdio-shim.js", 0o755],
  ["mcp-proxy.js", 0o755],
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

  ensureSafeDir(targetHome, dirname(cacheRepoDir));
  ensureSafeDir(targetHome, agentsSkillsDir);

  if (!existsSync(join(cacheRepoDir, ".git"))) {
    assertNoSymlinkPath(targetHome, cacheRepoDir);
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
  assertNoSymlinkPath(targetHome, tmpDstDir);
  rmSync(tmpDstDir, { recursive: true, force: true });
  const cpRes = sh(["cp", "-rL", srcSkillDir, tmpDstDir]);
  if (!cpRes.ok) die(`Failed to copy security-audit skill: ${cpRes.stderr}`);
  writeFileAtomicNoFollow(targetHome, join(tmpDstDir, ".commit"), Buffer.from(sha + "\n", "utf8"), 0o644);

  assertNoSymlinkPath(targetHome, dstDir);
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
    ["templates/grok/mcp/systemone.js", join(mcpDir, "systemone.js"), 0o644, false],
    ["templates/grok/mcp/workspace-guard.js", join(mcpDir, "workspace-guard.js"), 0o644, false],
    ["templates/grok/mcp/local-coder.js", join(mcpDir, "local-coder.js"), 0o644, false],
    ["templates/grok/mcp/multimodal.js", join(mcpDir, "multimodal.js"), 0o644, false],
    ["templates/grok/mcp/http-transport.js", join(mcpDir, "http-transport.js"), 0o644, false],
    ["templates/grok/mcp/omlx-local-mcp.js", join(mcpDir, "omlx-local-mcp.js"), 0o755, false],
    [".agents/AGENTS.md", join(agentsRoot, "AGENTS.md"), 0o644, false],
    [".agents/mcpfs.json", join(agentsRoot, "mcpfs.json"), 0o644, true],
    ...MCPFS_CLIENT_FILES.map(([f, mode]) => [`apps/mcpfs/client/${f}`, join(mcpfsDir, f), mode, false]),
    ...CORE_RULE_FILES.map((f) => [`.agents/rules/${f}`, join(agentsRoot, "rules", f), 0o644, false]),
    [".agents/skills/local-first-coding/SKILL.md", join(agentsRoot, "skills", "local-first-coding", "SKILL.md"), 0o644, false],
    [".agents/agents/local-coder.md", join(agentsRoot, "agents", "local-coder.md"), 0o644, false],
    [".agents/sync-symlinks.js", join(agentsRoot, "sync-symlinks.js"), 0o755, false],
    ["versions.json", join(grokDir, "versions.json"), 0o644, false],
    ["templates/grok/hooks/session-start-agent-symlinks.json", join(hooksDir, "session-start-agent-symlinks.json"), 0o644, false],
    ["templates/grok/hooks/check-versions.js", join(hooksDir, "check-versions.js"), 0o755, false],
    ["templates/grok/hooks/session-start-versions.json", join(hooksDir, "session-start-versions.json"), 0o644, false],
    ["templates/grok/hooks/repo-context.js", join(hooksDir, "repo-context.js"), 0o755, false],
    ["templates/grok/hooks/session-start-repo-context.json", join(hooksDir, "session-start-repo-context.json"), 0o644, false],
    ["templates/grok/hooks/check-company-setup.js", join(hooksDir, "check-company-setup.js"), 0o755, false],
    ["templates/grok/hooks/session-start-company-setup.json", join(hooksDir, "session-start-company-setup.json"), 0o644, false],
    ["templates/grok/statusline.sh", join(grokDir, "statusline.sh"), 0o755, false],
    ["templates/grok/hooks/statusline-state.sh", join(hooksDir, "statusline-state.sh"), 0o755, false],
    ["templates/grok/hooks/statusline-state.json", join(hooksDir, "statusline-state.json"), 0o644, false],
    ["templates/grok/hooks/mcp-telemetry-hook.js", join(hooksDir, "mcp-telemetry-hook.js"), 0o755, false],
    ["templates/grok/hooks/post-tool-use-mcp-telemetry.json", join(hooksDir, "post-tool-use-mcp-telemetry.json"), 0o644, false],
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

  // Prune obsolete numbered company-setup rule files (e.g. legacy 10-logging.md)
  const rulesDir = join(agentsRoot, "rules");
  if (existsSync(rulesDir)) {
    const allowedRules = new Set(CORE_RULE_FILES);
    for (const name of readdirSync(rulesDir)) {
      if (/^\d{2}-.*\.md$/.test(name) && !allowedRules.has(name)) {
        try {
          unlinkRegularFileNoFollow(targetHome, join(rulesDir, name));
          say(`Removed obsolete rule ${join(rulesDir, name)}`);
        } catch {}
      }
    }
  }

  // Fetch and render ~/.grok/config.toml (with backup on diff)
  const cfgTpl = join(WORK_DIR, "grok-config.toml");
  if (!(await fetchAsset("templates/grok/config.toml", cfgTpl, cfg.repo, cfg.ref))) die("Failed to fetch templates/grok/config.toml");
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
  const backupIfChanged = (dstPath, renderedText) => {
    assertNoSymlinkPath(targetHome, dstPath);
    if (existsSync(dstPath) && readFileSync(dstPath, "utf8") !== renderedText) {
      const ts = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 15);
      const bak = `${dstPath}.bak-${ts}`;
      assertNoSymlinkPath(targetHome, bak);
      writeFileAtomicNoFollow(targetHome, bak, readFileSync(dstPath), 0o600);
      say(`Backed up existing ${dstPath} to ${bak}`);
    }
  };

  ensureSafeDir(targetHome, grokDir);
  const dstCfg = join(grokDir, "config.toml");
  backupIfChanged(dstCfg, rendered);
  writeFileAtomicNoFollow(targetHome, dstCfg, Buffer.from(rendered, "utf8"), 0o600);

  // Render deterministic ~/.pi/agent/mcp.json so Pi sessions share the exact same MCP setup
  const piAgentDir = join(targetHome, ".pi", "agent");
  ensureSafeDir(targetHome, piAgentDir);
  const piMcpServers = {
    "omlx-local": {
      command: "/opt/homebrew/bin/bun",
      args: [
        join(mcpfsDir, "mcp-proxy.js"),
        "--app",
        "omlx-local",
        "--source",
        "local-stdio",
        "--",
        "/opt/homebrew/bin/bun",
        join(mcpDir, "omlx-local-mcp.js"),
      ],
      exposure: "direct",
      description: "Local oMLX models, multimodal SystemOne decisions, and Cloudflare eval model routing.",
    },
    sem: {
      command: "/opt/homebrew/bin/sem",
      args: ["mcp"],
      exposure: "direct",
      description: "Ataraxy-Labs/sem entity-level semantic diff, caller graph, impact analysis, and review certificates.",
    },
  };
  const mcpfsShimPath = join(mcpfsDir, "stdio-shim.js");
  if (cfg.mcpfsEnabled && existsSync(mcpfsShimPath)) {
    piMcpServers.mcpfs = {
      command: "/opt/homebrew/bin/bun",
      args: [mcpfsShimPath],
      exposure: "direct",
      description: "Central Cloudflare mcpfs gateway (strict 4-tool Code Mode via broker.sock).",
    };
  }
  const dstPiMcp = join(piAgentDir, "mcp.json");
  const renderedPiMcp = JSON.stringify({ mcpServers: piMcpServers }, null, 2) + "\n";
  backupIfChanged(dstPiMcp, renderedPiMcp);
  writeFileAtomicNoFollow(targetHome, dstPiMcp, Buffer.from(renderedPiMcp, "utf8"), 0o644);

  // Record checkout metadata & install repo pre-commit hook when running from a checkout
  if (SCRIPT_DIR && existsSync(join(SCRIPT_DIR, ".git"))) {
    const gitHead = sh(["git", "-C", SCRIPT_DIR, "rev-parse", "HEAD"]);
    if (gitHead.ok && gitHead.stdout.trim()) {
      writeFileAtomicNoFollow(
        targetHome,
        join(grokDir, "company-setup.commit"),
        Buffer.from(gitHead.stdout.trim() + "\n", "utf8"),
        0o644,
      );
    }
    const remoteUrl = sh(["git", "-C", SCRIPT_DIR, "remote", "get-url", "origin"]);
    let ghRepo = cfg.repo || "";
    const m = remoteUrl.ok ? remoteUrl.stdout.trim().match(/github\.com[:/]([^/]+\/[^/.]+)(?:\.git)?$/i) : null;
    if (m) ghRepo = m[1];
    writeFileAtomicNoFollow(
      targetHome,
      join(grokDir, "company-setup.repo"),
      Buffer.from(JSON.stringify({ dir: SCRIPT_DIR, repo: ghRepo }, null, 2) + "\n", "utf8"),
      0o644,
    );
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

function hookDefMatchesPath(defPath, targetHome, relScriptPath) {
  if (!existsSync(defPath)) return false;
  const raw = readFileSync(defPath, "utf8");
  return (
    !raw.includes("__HOME__") &&
    (raw.includes(`$HOME/${relScriptPath}`) || raw.includes(`${targetHome}/${relScriptPath}`))
  );
}

function verifyHookScriptAndDef(scriptPath, defPath, targetHome, relScriptPath, env = {}) {
  if (existsSync(scriptPath) && (statSync(scriptPath).mode & 0o111) !== 0) {
    const r = sh([process.execPath, scriptPath], { env });
    let ok = false;
    try { JSON.parse(r.stdout.trim() || "{}"); ok = r.ok; } catch {}
    if (ok) checkPass(`${scriptPath} executable and returns valid SessionStart JSON`);
    else checkFail(`${scriptPath} failed execution or returned invalid JSON`);
  } else {
    checkFail(`${scriptPath} missing or not executable`);
  }

  if (hookDefMatchesPath(defPath, targetHome, relScriptPath)) {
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
      "[mcp_servers.sem]",
      "[mcp_servers.mcpfs]",
      "Read(~/.agents/mcpfs/oauth*.json)",
      "Bash(*agents/mcpfs/*)",
      "Bash(*broker.sock*)",
      "Bash(*headers-helper*)",
      `${targetHome}/.grok/mcp/omlx-local-mcp.js`,
      "[ui.status_line]",
      "[permission]",
    ];
    const hasUnrendered = /__(HOME|APEX|MCPFS_SUBDOMAIN)__/.test(text);
    if (required.every((r) => text.includes(r)) && !hasUnrendered) {
      checkPass(`${cfgPath} enforces deterministic lockdown + permissions + statusline + omlx-local, sem & mcpfs MCP entries`);
    } else {
      checkFail(`${cfgPath} missing required deterministic lockdown, permissions, statusline, MCP entries, or contains unrendered placeholders`);
    }
  } else {
    checkFail(`${cfgPath} missing`);
  }

  const mcpProxyPath = join(targetHome, ".agents", "mcpfs", "mcp-proxy.js");
  if (
    existsSync(mcpPath) && (statSync(mcpPath).mode & 0o111) !== 0 &&
    existsSync(mcpProxyPath) && (statSync(mcpProxyPath).mode & 0o111) !== 0
  ) {
    const payload =
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } }) + "\n" +
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n";
    const r = sh(
      [process.execPath, mcpProxyPath, "--app", "omlx-local", "--source", "local-stdio", "--", process.execPath, mcpPath],
      {
        stdin: new TextEncoder().encode(payload),
        env: { OMLX_BASE_URL: `http://127.0.0.1:${omlxPort}`, MCPFS_LOCAL_TELEMETRY: "0" },
      }
    );
    const lines = r.stdout.trim().split("\n").filter(Boolean);
    let ok = false;
    try {
      const r1 = JSON.parse(lines[0] || "{}");
      const r2 = JSON.parse(lines[1] || "{}");
      const names = (r2?.result?.tools || []).map((t) => t.name);
      ok = r1?.result?.serverInfo?.name === "omlx-local" && names.includes("list_local_models") && names.includes("run_local_coder");
    } catch {}
    if (ok) checkPass(`${mcpPath} passes Bun MCP JSON-RPC initialize & tools/list handshake via mcp-proxy.js`);
    else checkFail(`${mcpPath} failed MCP JSON-RPC handshake via mcp-proxy.js`);
  } else {
    checkFail(`${mcpPath} or ${mcpProxyPath} missing or not executable`);
  }

  const piMcpPath = join(targetHome, ".pi", "agent", "mcp.json");
  if (existsSync(piMcpPath)) {
    const rawPiMcp = readFileSync(piMcpPath, "utf8");
    let piOk = false;
    try {
      const parsed = JSON.parse(rawPiMcp);
      piOk =
        !/__(HOME|APEX|MCPFS_SUBDOMAIN)__/.test(rawPiMcp) &&
        Boolean(parsed?.mcpServers?.["omlx-local"]?.command) &&
        Boolean(parsed?.mcpServers?.sem?.command);
    } catch {}
    if (piOk) checkPass(`${piMcpPath} configured for Pi sessions (omlx-local, sem${rawPiMcp.includes('"mcpfs"') ? ", mcpfs" : ""})`);
    else checkFail(`${piMcpPath} invalid JSON, missing omlx-local/sem servers, or contains unrendered placeholders`);
  } else {
    checkFail(`${piMcpPath} missing`);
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
    targetHome,
    ".grok/hooks/check-versions.js",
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
  if (hookDefMatchesPath(repoHookDefPath, targetHome, ".grok/hooks/repo-context.js")) {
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
  if (hookDefMatchesPath(symlinkHookDefPath, targetHome, ".agents/sync-symlinks.js")) {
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
    targetHome,
    ".grok/hooks/check-company-setup.js",
    { SKIP_REMOTE_CHECK: "1" }
  );

  const telemetryHookScript = join(grokDir, "hooks", "mcp-telemetry-hook.js");
  const telemetryHookDef = join(grokDir, "hooks", "post-tool-use-mcp-telemetry.json");
  if (
    existsSync(telemetryHookScript) &&
    (statSync(telemetryHookScript).mode & 0o111) !== 0 &&
    hookDefMatchesPath(telemetryHookDef, targetHome, ".grok/hooks/mcp-telemetry-hook.js")
  ) {
    checkPass(`PostToolUse MCP telemetry hook (${telemetryHookDef}) configured`);
  } else {
    checkFail(`PostToolUse MCP telemetry hook missing or not executable in ${grokDir}/hooks`);
  }
}
