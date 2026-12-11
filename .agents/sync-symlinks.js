#!/usr/bin/env bun
/**
 * Canonical `.agents/` -> harness symlink synchronizer (vercel-labs/skills pattern).
 *
 * - Canonical sources live in `~/.agents/` (global) and `<repo>/.agents/` (project).
 * - Clears each managed target symlink directory completely before recreating
 *   per-entry relative symlinks so removed/renamed items are never left behind.
 * - Uses strict root-confinement & non-symlink ancestor checks so neither canonical
 *   `.agents/` nor any path outside `rootDir` can ever be deleted or overwritten.
 * - Designed to run both during `bun setup.js` and on every Grok Build `SessionStart`.
 */

import { randomBytes } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";

function safeRealpath(p) {
  try {
    return realpathSync(p);
  } catch {
    return resolve(p);
  }
}

function resolveParentSymlinks(p) {
  const abs = resolve(p);
  const parent = dirname(abs);
  const realParent = safeRealpath(parent);
  return join(realParent, abs.slice(parent.length).replace(/^\/+/, ""));
}

function isSamePhysicalPath(a, b) {
  return safeRealpath(a) === safeRealpath(b) || resolveParentSymlinks(a) === resolveParentSymlinks(b);
}

function isInsideRoot(realRoot, candidatePath) {
  return candidatePath === realRoot || candidatePath.startsWith(realRoot + sep);
}

/**
 * Verify that `targetPath` stays strictly inside `rootDir` and that no existing
 * ancestor directory between `rootDir` and `targetPath` is a symlink.
 * Prevents untrusted repositories with committed symlinks (e.g. `.grok -> ~/.grok`)
 * from redirecting deletions or writes outside `rootDir`.
 */
function assertTargetWithinRoot(rootDir, targetPath, { allowLeafSymlink = true } = {}) {
  const absRoot = resolve(rootDir);
  const realRoot = safeRealpath(absRoot);
  const absTarget = resolve(targetPath);
  const rel = relative(absRoot, absTarget);
  if (!rel || rel.startsWith("..") || rel.startsWith(sep)) {
    throw new Error(`Refusing target outside root: ${targetPath}`);
  }

  const parts = rel.split(sep).filter(Boolean);
  let cur = absRoot;
  for (let i = 0; i < parts.length; i++) {
    cur = join(cur, parts[i]);
    const isLeaf = i === parts.length - 1;
    let st;
    try {
      st = lstatSync(cur);
    } catch {
      // Non-existent component will be created beneath verified real ancestors
      break;
    }
    if (st.isSymbolicLink() && (!isLeaf || !allowLeafSymlink)) {
      throw new Error(`Refusing to traverse symlinked path component: ${cur}`);
    }
    if (!st.isSymbolicLink()) {
      const realCur = safeRealpath(cur);
      if (!isInsideRoot(realRoot, realCur)) {
        throw new Error(`Resolved path escapes root: ${cur} -> ${realCur}`);
      }
    }
  }

  if (existsSync(dirname(absTarget))) {
    const realParent = safeRealpath(dirname(absTarget));
    if (!isInsideRoot(realRoot, realParent)) {
      throw new Error(`Target parent escapes root: ${targetPath} (parent -> ${realParent})`);
    }
  }
}

function listCanonicalEntries(dir) {
  if (!existsSync(dir)) return [];
  try {
    return readdirSync(dir)
      .filter((name) => !name.startsWith("."))
      .sort();
  } catch {
    return [];
  }
}

function assertCanonicalSourceWithinRoot(rootDir, sourcePath, isGlobal) {
  if (isGlobal) return;
  const realRoot = safeRealpath(rootDir);
  assertTargetWithinRoot(realRoot, sourcePath, { allowLeafSymlink: false });
  const realSource = safeRealpath(sourcePath);
  if (!isInsideRoot(realRoot, realSource)) {
    throw new Error(`Canonical source escapes root: ${sourcePath} -> ${realSource}`);
  }
}

function createRelativeSymlink(rootDir, canonicalTarget, linkPath, isGlobal) {
  assertTargetWithinRoot(rootDir, linkPath, { allowLeafSymlink: true });
  assertCanonicalSourceWithinRoot(rootDir, canonicalTarget, isGlobal);
  if (isSamePhysicalPath(canonicalTarget, linkPath)) return false;

  const linkDir = dirname(linkPath);
  mkdirSync(linkDir, { recursive: true });

  // Remove any existing file, dir, or broken/circular symlink at linkPath
  try {
    lstatSync(linkPath);
    rmSync(linkPath, { recursive: true, force: true });
  } catch (err) {
    if (err && err.code === "ELOOP") {
      try {
        rmSync(linkPath, { force: true });
      } catch {}
    }
  }

  const realLinkDir = safeRealpath(linkDir);
  const targetForRel = isGlobal ? resolve(canonicalTarget) : safeRealpath(canonicalTarget);
  const relTarget = relative(realLinkDir, targetForRel);
  symlinkSync(relTarget, linkPath);
  return true;
}

function syncDirectoryTarget(rootDir, canonicalDir, targetDir, isGlobal, stats) {
  assertTargetWithinRoot(rootDir, targetDir, { allowLeafSymlink: true });
  if (existsSync(canonicalDir)) {
    assertCanonicalSourceWithinRoot(rootDir, canonicalDir, isGlobal);
  }
  if (isSamePhysicalPath(canonicalDir, targetDir)) return;

  // Always clear existing target folder first so deleted/renamed items are removed everywhere
  try {
    lstatSync(targetDir);
    rmSync(targetDir, { recursive: true, force: true });
    stats.clearedDirs.push(targetDir);
  } catch (err) {
    if (err && err.code === "ELOOP") {
      try {
        rmSync(targetDir, { force: true });
        stats.clearedDirs.push(targetDir);
      } catch {}
    }
  }

  const entries = listCanonicalEntries(canonicalDir);
  if (entries.length === 0) return;

  mkdirSync(targetDir, { recursive: true });
  for (const name of entries) {
    const src = join(canonicalDir, name);
    const dst = join(targetDir, name);
    if (createRelativeSymlink(rootDir, src, dst, isGlobal)) {
      stats.linked.push({ src, dst });
    }
  }
}

function syncFileTarget(rootDir, canonicalFile, targetFile, isGlobal, stats) {
  assertTargetWithinRoot(rootDir, targetFile, { allowLeafSymlink: true });
  if (isSamePhysicalPath(canonicalFile, targetFile)) return;

  // Clear existing target file/symlink first so removals propagate
  try {
    lstatSync(targetFile);
    rmSync(targetFile, { recursive: true, force: true });
  } catch (err) {
    if (err && err.code === "ELOOP") {
      try {
        rmSync(targetFile, { force: true });
      } catch {}
    }
  }

  if (!existsSync(canonicalFile)) return;
  assertCanonicalSourceWithinRoot(rootDir, canonicalFile, isGlobal);
  if (createRelativeSymlink(rootDir, canonicalFile, targetFile, isGlobal)) {
    stats.linked.push({ src: canonicalFile, dst: targetFile });
  }
}

function syncScope(rawRootDir, isGlobal, stats) {
  const rootDir = safeRealpath(rawRootDir);
  const canonicalRoot = join(rootDir, ".agents");
  if (!existsSync(canonicalRoot)) return false;

  // For project scopes, refuse a symlinked .agents root that escapes the repo
  if (!isGlobal) {
    assertTargetWithinRoot(rootDir, canonicalRoot, { allowLeafSymlink: false });
  }

  const canonicalSkills = join(canonicalRoot, "skills");
  const canonicalAgents = join(canonicalRoot, "agents");
  const canonicalRules = join(canonicalRoot, "rules");
  const canonicalInstructions = join(canonicalRoot, "AGENTS.md");

  const skillTargets = isGlobal
    ? [
        join(rootDir, ".grok", "skills"),
        join(rootDir, ".claude", "skills"),
        join(rootDir, ".pi", "agent", "skills"),
        join(rootDir, ".cursor", "skills"),
      ]
    : [
        join(rootDir, ".grok", "skills"),
        join(rootDir, ".claude", "skills"),
        join(rootDir, ".pi", "skills"),
        join(rootDir, ".cursor", "skills"),
      ];

  const agentTargets = isGlobal
    ? [
        join(rootDir, ".grok", "agents"),
        join(rootDir, ".claude", "agents"),
        join(rootDir, ".pi", "agent", "agents"),
        join(rootDir, ".cursor", "agents"),
      ]
    : [
        join(rootDir, ".grok", "agents"),
        join(rootDir, ".claude", "agents"),
        join(rootDir, ".pi", "agents"),
        join(rootDir, ".cursor", "agents"),
      ];

  const ruleTargets = isGlobal
    ? [
        join(rootDir, ".grok", "rules"),
        join(rootDir, ".claude", "rules"),
        join(rootDir, ".pi", "agent", "rules"),
        join(rootDir, ".cursor", "rules"),
      ]
    : [
        join(rootDir, ".grok", "rules"),
        join(rootDir, ".claude", "rules"),
        join(rootDir, ".pi", "rules"),
        join(rootDir, ".cursor", "rules"),
      ];

  const instructionTargets = isGlobal
    ? [
        join(rootDir, ".grok", "AGENTS.md"),
        join(rootDir, ".claude", "CLAUDE.md"),
        join(rootDir, ".pi", "agent", "AGENTS.md"),
      ]
    : [
        join(rootDir, ".grok", "AGENTS.md"),
        join(rootDir, ".claude", "CLAUDE.md"),
        join(rootDir, ".pi", "AGENTS.md"),
      ];

  const runGuarded = (label, fn) => {
    try {
      fn();
    } catch (err) {
      stats.errors.push(`${label}: ${err?.message || String(err)}`);
    }
  };

  for (const dir of skillTargets) runGuarded(dir, () => syncDirectoryTarget(rootDir, canonicalSkills, dir, isGlobal, stats));
  for (const dir of agentTargets) runGuarded(dir, () => syncDirectoryTarget(rootDir, canonicalAgents, dir, isGlobal, stats));
  for (const dir of ruleTargets) runGuarded(dir, () => syncDirectoryTarget(rootDir, canonicalRules, dir, isGlobal, stats));
  for (const file of instructionTargets) runGuarded(file, () => syncFileTarget(rootDir, canonicalInstructions, file, isGlobal, stats));

  // Pi native context injection primitive: atomically synthesize APPEND_SYSTEM.md from canonical .agents/rules/*.md
  const piAppendTarget = isGlobal
    ? join(rootDir, ".pi", "agent", "APPEND_SYSTEM.md")
    : join(rootDir, ".pi", "APPEND_SYSTEM.md");
  runGuarded(piAppendTarget, () => {
    assertTargetWithinRoot(rootDir, piAppendTarget, { allowLeafSymlink: false });
    if (existsSync(canonicalRules)) {
      assertCanonicalSourceWithinRoot(rootDir, canonicalRules, isGlobal);
    }
    const realRoot = safeRealpath(rootDir);
    const realRulesDir = safeRealpath(canonicalRules);
    if (existsSync(canonicalRules) && !isInsideRoot(realRoot, realRulesDir)) {
      throw new Error(`Canonical rules directory escapes root: ${canonicalRules} -> ${realRulesDir}`);
    }
    const ruleFiles = listCanonicalEntries(canonicalRules).filter((n) => n.endsWith(".md"));
    const safeContents = [];
    for (const name of ruleFiles) {
      const full = join(canonicalRules, name);
      const st = lstatSync(full);
      if (st.isSymbolicLink() || !st.isFile()) continue;
      if (!isInsideRoot(realRulesDir, safeRealpath(full))) continue;
      safeContents.push(readFileSync(full, "utf8").trim());
    }
    if (safeContents.length > 0) {
      mkdirSync(dirname(piAppendTarget), { recursive: true });
      const tmpTarget = `${piAppendTarget}.tmp.${randomBytes(16).toString("hex")}`;
      const fd = openSync(
        tmpTarget,
        fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW,
        0o644
      );
      try {
        writeSync(fd, safeContents.join("\n\n---\n\n") + "\n", undefined, "utf8");
      } finally {
        closeSync(fd);
      }
      renameSync(tmpTarget, piAppendTarget);
    } else {
      try {
        lstatSync(piAppendTarget);
        rmSync(piAppendTarget, { recursive: true, force: true });
      } catch {}
    }
  });

  return true;
}

function detectProjectRoot(cwd) {
  try {
    const r = Bun.spawnSync(["git", "-C", cwd, "rev-parse", "--show-toplevel"], {
      stdout: "pipe",
      stderr: "pipe",
      timeout: 1500,
    });
    if (r.exitCode === 0) {
      const top = new TextDecoder().decode(r.stdout).trim();
      if (top && existsSync(join(top, ".agents"))) return top;
    }
  } catch {}
  if (existsSync(join(cwd, ".agents"))) return cwd;
  return null;
}

function parseArgs(argv) {
  const opts = { hook: false, verbose: false, home: homedir(), project: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--hook") opts.hook = true;
    else if (a === "--verbose") opts.verbose = true;
    else if (a === "--home") opts.home = resolve(argv[++i]);
    else if (a === "--project") opts.project = resolve(argv[++i]);
  }
  return opts;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const stats = { clearedDirs: [], linked: [], errors: [] };

  try {
    syncScope(opts.home, true, stats);
  } catch (err) {
    stats.errors.push(`global(${opts.home}): ${err?.message || String(err)}`);
  }

  const projectRoot = opts.project || detectProjectRoot(process.cwd());
  if (projectRoot && safeRealpath(projectRoot) !== safeRealpath(opts.home)) {
    try {
      syncScope(projectRoot, false, stats);
    } catch (err) {
      stats.errors.push(`project(${projectRoot}): ${err?.message || String(err)}`);
    }
  }

  if (opts.hook) {
    if (stats.errors.length > 0) {
      process.stdout.write(
        JSON.stringify({
          hookSpecificOutput: {
            hookEventName: "SessionStart",
            additionalContext: `[agent-symlinks warning]\n${stats.errors.join("\n")}`,
          },
        }) + "\n"
      );
    } else {
      process.stdout.write("{}\n");
    }
    return;
  }

  if (opts.verbose) {
    console.log(`Cleared ${stats.clearedDirs.length} symlink directories, created ${stats.linked.length} relative symlinks.`);
    for (const item of stats.linked) {
      console.log(`  ${item.dst} -> ${item.src}`);
    }
  }
  if (stats.errors.length > 0) {
    console.error("Errors:", stats.errors.join("\n"));
    process.exit(1);
  }
}

main();
