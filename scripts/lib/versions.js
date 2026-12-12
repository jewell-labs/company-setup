/**
 * Pinned package version verification & update helpers backed by `versions.json`.
 */

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  SCRIPT_DIR,
  checkFail,
  checkPass,
  checkSkip,
  checkWarn,
  die,
  say,
  section,
  sh,
} from "./common.js";
import { writeFileAtomicNoFollow } from "./safe-fs.js";

export function loadVersionsLock() {
  const pinPath = join(SCRIPT_DIR || process.cwd(), "versions.json");
  return JSON.parse(readFileSync(pinPath, "utf8"));
}

export function grokPinSpec() {
  const lock = loadVersionsLock();
  const spec = lock?.packages?.grok;
  if (!spec?.pinned) die("versions.json has no packages.grok.pinned");
  return spec;
}

export function grokBinary(targetHome) {
  return [join(targetHome, ".grok", "bin", "grok"), join(targetHome, ".local", "bin", "grok")].find((p) => existsSync(p)) || "";
}

export function grokVersionText(bin) {
  if (!bin) return "";
  const r = sh([bin, "--version"]);
  return `${r.stdout}\n${r.stderr}`;
}

export function extractPackageVersion(name, spec, targetHome) {
  const cmd = (spec.command || []).map((c) => c.replaceAll("__HOME__", targetHome));
  if (name === "grok") {
    const bin = grokBinary(targetHome);
    if (bin) cmd[0] = bin;
  }
  let r;
  try {
    r = sh(cmd);
  } catch {
    return { ok: false, version: "", raw: "" };
  }
  const raw = `${r.stdout}\n${r.stderr}`.trim();
  if (!r.ok) return { ok: false, version: "", raw };
  const m = raw.match(new RegExp(spec.regex));
  return { ok: Boolean(m?.[1]), version: m ? m[1].trim() : "", raw };
}

export function versionMatchesSpec(spec, extracted) {
  if (!extracted.ok || extracted.version !== spec.pinned) return false;
  if (spec.public_stable && !extracted.raw.includes(`public ${spec.public_stable}`)) return false;
  return true;
}

export function detectRole(targetHome, overrideRole) {
  if (overrideRole === "host" || overrideRole === "client") return overrideRole;
  return existsSync(join(targetHome, ".omlx", "bin", "omlx")) ? "host" : "client";
}

export function verifyAllPinnedVersions(targetHome, roleOverride = "") {
  const lock = loadVersionsLock();
  const role = detectRole(targetHome, roleOverride);
  for (const [name, spec] of Object.entries(lock.packages || {})) {
    const optionalHere = role !== "host" && Boolean(spec.optional_on_client);
    const ex = extractPackageVersion(name, spec, targetHome);
    if (!ex.ok) {
      if (optionalHere) checkSkip(`${name}: not installed (optional on client; pinned ${spec.pinned})`);
      else checkFail(`${name}: NOT INSTALLED (pinned ${spec.pinned})`);
      continue;
    }
    if (versionMatchesSpec(spec, ex)) {
      const extra = spec.public_stable ? ` (public ${spec.public_stable})` : "";
      checkPass(`${name} ${ex.version}${extra} matches versions.json`);
    } else {
      const hint = (spec.upgrade_hint || "").replaceAll("__PINNED__", spec.pinned);
      checkFail(`${name} ${ex.version} != pinned ${spec.pinned}${spec.public_stable ? ` public ${spec.public_stable}` : ""} (run: ${hint || "bun setup.js update"})`);
    }
  }
}

export function updateAllPinnedPackages(targetHome, roleOverride = "", checkOnly = false) {
  const lock = loadVersionsLock();
  const role = detectRole(targetHome, roleOverride);
  section(`${checkOnly ? "Checking" : "Updating"} all pinned packages against versions.json (role: ${role})`);
  for (const [name, spec] of Object.entries(lock.packages || {})) {
    const optionalHere = role !== "host" && Boolean(spec.optional_on_client);
    const before = extractPackageVersion(name, spec, targetHome);
    if (!before.ok && optionalHere) {
      checkSkip(`${name}: not installed (optional on client; pinned ${spec.pinned})`);
      continue;
    }
    if (versionMatchesSpec(spec, before)) {
      const extra = spec.public_stable ? ` (public ${spec.public_stable})` : "";
      checkPass(`${name} ${before.version}${extra} already matches versions.json`);
      continue;
    }
    if (checkOnly) {
      checkFail(`${name}: installed=${before.version || "missing"} != pinned=${spec.pinned} (run: bun setup.js update)`);
      continue;
    }
    const updateCmd = (spec.update_cmd || "").replaceAll("__PINNED__", spec.pinned).replaceAll("__HOME__", targetHome);
    if (!updateCmd) {
      checkFail(`${name}: installed=${before.version || "missing"} != pinned=${spec.pinned} (no update_cmd in versions.json)`);
      continue;
    }
    say(`  -> updating ${name} (${before.version || "missing"} -> ${spec.pinned}): ${updateCmd}`);
    const run = sh(["bash", "-lc", updateCmd], { inherit: true });
    if (!run.ok) {
      checkFail(`${name}: update command exited ${run.code}`);
      continue;
    }
    const after = extractPackageVersion(name, spec, targetHome);
    if (versionMatchesSpec(spec, after)) {
      const extra = spec.public_stable ? ` (public ${spec.public_stable})` : "";
      checkPass(`${name} updated and verified via CLI: ${after.version}${extra}`);
    } else {
      checkFail(`${name}: after update, CLI reported '${after.version || "missing"}' != pinned '${spec.pinned}'`);
    }
  }
}

export function ensurePinnedGrok(targetHome, dstCfg, rendered) {
  const spec = grokPinSpec();
  const pointer = sh(["curl", "-fsSL", "--max-time", "20", "https://x.ai/cli/stable"]);
  const stable = pointer.ok ? pointer.stdout.trim().split(/\s+/)[0] : "";
  if (!stable) {
    checkWarn("Could not read https://x.ai/cli/stable; installing the versions.json pin only");
  } else if (spec.public_stable && stable !== spec.public_stable) {
    die(`https://x.ai/cli/stable is ${stable}; versions.json public_stable is ${spec.public_stable}. Pin that stable release, then rerun.`);
  }

  let bin = grokBinary(targetHome);
  if (!bin) {
    section(`Installing latest stable Grok (pin ${spec.pinned}, public ${spec.public_stable || "unset"})`);
    const inst = sh(["bash", "-lc", "curl -fsSL https://x.ai/cli/install.sh | bash"], { inherit: true });
    if (!inst.ok) die("Grok stable installer failed");
    writeFileAtomicNoFollow(targetHome, dstCfg, Buffer.from(rendered, "utf8"), 0o600);
    bin = grokBinary(targetHome);
  }
  if (!bin) die("grok binary not found after install");

  const upd = sh([bin, "update"], { inherit: true });
  if (!upd.ok) die("grok update failed");
  if (readFileSync(dstCfg, "utf8") !== rendered) {
    writeFileAtomicNoFollow(targetHome, dstCfg, Buffer.from(rendered, "utf8"), 0o600);
  }

  const text = grokVersionText(bin);
  const got = (text.match(/grok\s+([0-9]+\.[0-9]+\.[0-9]+)/) || [])[1] || "";
  if (got !== spec.pinned) {
    die(`grok ${got || "unknown"} != versions.json pin ${spec.pinned} (${text.trim()})`);
  }
  if (spec.public_stable && !text.includes(`public ${spec.public_stable}`)) {
    die(`grok ${got} does not report public ${spec.public_stable}: ${text.trim()}`);
  }
  checkPass(`grok ${got} (public ${spec.public_stable}) matches versions.json`);
}
