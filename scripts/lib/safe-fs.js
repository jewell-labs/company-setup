/**
 * Symlink-safe directory creation and atomic `O_CREAT | O_EXCL | O_NOFOLLOW` file writes
 * confined under a target root directory (THREAT-MODEL.md I13 / CWE-59).
 */

import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  lstatSync,
  mkdirSync,
  openSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
import { dirname, join, relative, resolve, sep } from "node:path";
import { die } from "./common.js";

function lstatOrNull(p) {
  try {
    return lstatSync(p);
  } catch (err) {
    if (err?.code === "ENOENT") return null;
    throw err;
  }
}

export function assertNoSymlinkPath(rootDir, targetPath) {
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

export function ensureSafeDir(rootDir, dirPath, mode = null) {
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

export function writeFileAtomicNoFollow(rootDir, dstPath, contentBuf, mode) {
  ensureSafeDir(rootDir, dirname(dstPath));
  assertNoSymlinkPath(rootDir, dstPath);
  const existing = lstatOrNull(dstPath);
  if (existing && (existing.isSymbolicLink() || !existing.isFile())) {
    die(`Refusing to overwrite symlink or non-regular file: ${dstPath}`);
  }
  const tmpPath = join(dirname(dstPath), `.tmp.${process.pid}.${randomBytes(8).toString("hex")}`);
  const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW || 0);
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
