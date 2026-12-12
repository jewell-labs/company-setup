/**
 * Shared fail-closed filesystem, OAuth PKCE, gateway discovery, and typed NDJSON
 * primitives for the local `mcpfs` auth broker & CLI (`apps/mcpfs/client/`).
 *
 * Enforces THREAT-MODEL.md invariants:
 *   - I13: `~/.agents/mcpfs/` must be a non-symlinked, invoker-owned `0700` directory;
 *     `oauth.json` writes use `O_CREAT | O_EXCL | O_NOFOLLOW` temp file (`0600`) + atomic rename.
 *   - I3: Gateway URLs must be public `https://` (or explicit `http://127.0.0.1:<port>` for local tests).
 *   - 00-core.md: Typed NDJSON event output (`emitEvent`).
 */

import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
import { homedir, hostname, userInfo } from "node:os";
import { basename, dirname, join, relative, resolve, sep } from "node:path";

const TEXT_ENC = new TextEncoder();

export function emitEvent(type, data = {}) {
  process.stdout.write(JSON.stringify({ type, ts: new Date().toISOString(), data }) + "\n");
}

export function getMcpfsDir() {
  return (process.env.MCPFS_DIR || join(homedir(), ".agents", "mcpfs")).trim();
}

export function getOAuthFilePath(dir = getMcpfsDir()) {
  return join(dir, "oauth.json");
}

export function getBrokerSocketPath(dir = getMcpfsDir()) {
  return (process.env.MCPFS_BROKER_SOCKET || join(dir, "broker.sock")).trim();
}

/**
 * Ensure `dir` exists as a non-symlinked, invoker-owned `0700` directory (THREAT-MODEL.md I13).
 * Every ancestor component must be a real directory (no symlink parents).
 */
export function ensureSafeMcpfsDir(dir = getMcpfsDir()) {
  const uid = typeof process.getuid === "function" ? process.getuid() : userInfo().uid;
  const abs = resolve(dir);
  const home = resolve(homedir());
  // Confine checks to $HOME normally; for MCPFS_DIR/test sandboxes outside home,
  // stop at the grandparent of mcpfs (e.g. <sandbox>/.agents/mcpfs → <sandbox>).
  // Do not walk into OS symlink farms such as macOS /var → /private/var.
  let stopAt = home;
  const relHome = relative(home, abs);
  if (relHome.startsWith("..") || relHome.startsWith(sep)) {
    stopAt = dirname(dirname(abs));
  }

  const chain = [];
  let cur = abs;
  for (;;) {
    chain.push(cur);
    if (resolve(cur) === resolve(stopAt)) break;
    const parent = dirname(cur);
    if (parent === cur) break;
    const relStop = relative(stopAt, parent);
    if (relStop.startsWith("..")) break;
    cur = parent;
  }
  for (const p of chain) {
    if (!existsSync(p)) continue;
    const lst = lstatSync(p);
    if (lst.isSymbolicLink()) {
      throw new Error(`Refusing symlinked path component for mcpfs dir: ${p}`);
    }
  }

  if (existsSync(abs)) {
    const lst = lstatSync(abs);
    if (lst.isSymbolicLink()) {
      throw new Error(`Refusing symlinked mcpfs directory: ${abs}`);
    }
    if (!lst.isDirectory()) {
      throw new Error(`mcpfs path is not a directory: ${abs}`);
    }
    if (typeof uid === "number" && uid >= 0 && lst.uid !== uid) {
      throw new Error(`Refusing mcpfs directory not owned by current user (${uid}): ${abs} (owner ${lst.uid})`);
    }
    chmodSync(abs, 0o700);
    return abs;
  }

  // Create component-by-component so mkdir cannot follow a planted symlink.
  const toCreate = [];
  cur = abs;
  while (!existsSync(cur)) {
    toCreate.push(cur);
    const parent = dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  for (const p of toCreate.reverse()) {
    mkdirSync(p, { mode: 0o700 });
    const lst = lstatSync(p);
    if (lst.isSymbolicLink() || !lst.isDirectory()) {
      throw new Error(`Created mcpfs path failed non-symlink directory check: ${p}`);
    }
  }
  chmodSync(abs, 0o700);
  return abs;
}

/**
 * Read `~/.agents/mcpfs/oauth.json` safely with `O_NOFOLLOW` + owner check (mode `0600`).
 */
export function readOAuthState(dir = getMcpfsDir()) {
  const path = getOAuthFilePath(dir);
  if (!existsSync(path)) return null;
  const lst = lstatSync(path);
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`Refusing symlinked or non-regular oauth.json: ${path}`);
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : userInfo().uid;
  if (typeof uid === "number" && uid >= 0 && lst.uid !== uid) {
    throw new Error(`Refusing oauth.json not owned by current user (${uid})`);
  }
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW || 0);
  const fd = openSync(path, flags);
  try {
    const raw = readFileSync(fd, "utf8");
    return JSON.parse(raw);
  } finally {
    closeSync(fd);
  }
}

/**
 * Write `~/.agents/mcpfs/oauth.json` atomically (`0600`, `O_CREAT | O_EXCL | O_NOFOLLOW`).
 */
export function writeOAuthStateAtomic(state, dir = getMcpfsDir()) {
  ensureSafeMcpfsDir(dir);
  const target = getOAuthFilePath(dir);
  if (existsSync(target) && lstatSync(target).isSymbolicLink()) {
    throw new Error(`Refusing to overwrite symlinked oauth.json: ${target}`);
  }
  const tmp = join(dir, `.oauth.tmp.${process.pid}.${randomBytes(8).toString("hex")}`);
  const flags =
    fsConstants.O_WRONLY |
    fsConstants.O_CREAT |
    fsConstants.O_EXCL |
    (fsConstants.O_NOFOLLOW || 0);
  const fd = openSync(tmp, flags, 0o600);
  try {
    writeSync(fd, JSON.stringify(state, null, 2) + "\n", undefined, "utf8");
    closeSync(fd);
  } catch (err) {
    try { closeSync(fd); } catch {}
    try { unlinkSync(tmp); } catch {}
    throw err;
  }
  chmodSync(tmp, 0o600);
  renameSync(tmp, target);
  chmodSync(target, 0o600);
  return target;
}

export function validateGatewayUrl(rawUrl, allowLoopbackHttp = true) {
  let u;
  try {
    u = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error(`Invalid gateway URL: ${rawUrl}`);
  }
  if (u.username || u.password) {
    throw new Error("Gateway URL must not contain embedded credentials");
  }
  if (u.protocol === "https:") {
    return u.origin;
  }
  if (allowLoopbackHttp && u.protocol === "http:" && u.hostname === "127.0.0.1") {
    return u.origin;
  }
  throw new Error(`Gateway URL must use https:// (or http://127.0.0.1 for local dev): ${rawUrl}`);
}

export function resolveGatewayOrigin(explicitUrl = "") {
  const candidate =
    String(explicitUrl || "").trim() ||
    (process.env.MCPFS_GATEWAY_URL || "").trim() ||
    (() => {
      const manifestPath = join(homedir(), ".agents", "mcpfs.json");
      if (existsSync(manifestPath)) {
        try {
          const parsed = JSON.parse(readFileSync(manifestPath, "utf8"));
          if (typeof parsed?.gateway === "string") return parsed.gateway.trim();
        } catch {}
      }
      return "";
    })();

  if (!candidate || candidate.includes("__") || candidate.includes("<")) {
    throw new Error("No mcpfs gateway URL configured. Pass --gateway https://mcp.<apex> or configure ~/.agents/mcpfs.json.");
  }
  return validateGatewayUrl(candidate, true);
}

export function base64UrlEncode(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function generatePkceVerifier() {
  return base64UrlEncode(randomBytes(48));
}

export async function computePkceChallenge(verifier) {
  const digest = await crypto.subtle.digest("SHA-256", TEXT_ENC.encode(String(verifier)));
  return base64UrlEncode(new Uint8Array(digest));
}

export function defaultMachineName() {
  return (process.env.MCPFS_MACHINE_NAME || hostname().split(".")[0] || "mac")
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, "-")
    .slice(0, 64);
}

export function detectRepoSlug(cwd = process.cwd()) {
  if (process.env.MCPFS_REPO) return process.env.MCPFS_REPO.slice(0, 128);
  const res = Bun.spawnSync(["git", "-C", cwd, "rev-parse", "--show-toplevel"], {
    stdout: "pipe",
    stderr: "pipe",
  });
  if (res.exitCode === 0) {
    const top = new TextDecoder().decode(res.stdout).trim();
    if (top) return basename(top).slice(0, 128);
  }
  return basename(cwd || "unknown").slice(0, 128);
}

export function isSocketPath(p) {
  try {
    return existsSync(p) && statSync(p).isSocket();
  } catch {
    return false;
  }
}
