/**
 * Workspace-root confinement, secret-path denylist, SSRF host guard, and error
 * classifier shared by local oMLX MCP tools.
 */

import { existsSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve, sep } from "node:path";

const DENIED_SECRET_DIRS = [
  join(homedir(), ".ssh"),
  join(homedir(), ".grok"),
  join(homedir(), ".agents", "mcpfs"),
  join(homedir(), ".omlx"),
  join(homedir(), ".aws"),
  join(homedir(), ".gnupg"),
  join(homedir(), ".cloudflared"),
  join(homedir(), ".config"),
  join(homedir(), ".kube"),
];

const DENIED_SECRET_BASENAME_RE =
  /^(\.env(\..+)?|.*\.local\..+|.*\.(pem|key|p12|pfx)|\.netrc|\.git-credentials|oauth.*\.json|id_(rsa|ed25519|ecdsa)(\.pub)?)$/i;

export function isSubpath(parent, child) {
  return child === parent || child.startsWith(parent + sep);
}

export function isDeniedSecretPath(candidatePath) {
  const base = candidatePath.split(sep).pop() || "";
  if (DENIED_SECRET_BASENAME_RE.test(base)) return true;
  for (const denied of DENIED_SECRET_DIRS) {
    let realDenied = denied;
    try { realDenied = realpathSync(denied); } catch {}
    if (isSubpath(denied, candidatePath) || isSubpath(realDenied, candidatePath)) return true;
  }
  return false;
}

function resolveAllowedRoot(label) {
  const allowedRoot = realpathSync(process.env.OMLX_ALLOWED_ROOT || process.cwd());
  const realHome = realpathSync(homedir());
  if (allowedRoot === "/" || allowedRoot === realHome) {
    throw new Error(`Refusing ${label} when root is $HOME or '/'; set OMLX_ALLOWED_ROOT to a project directory.`);
  }
  return allowedRoot;
}

export function resolveSafeLocalDir(inputDir) {
  const allowedRoot = resolveAllowedRoot("local workspace access");
  const target = inputDir ? String(inputDir).trim() : "";
  const candidateAbs = target ? resolve(allowedRoot, target) : allowedRoot;
  if (!isSubpath(allowedRoot, candidateAbs) || isDeniedSecretPath(candidateAbs)) {
    throw new Error(`Access denied for directory: ${inputDir || "."}`);
  }
  if (!existsSync(candidateAbs)) throw new Error(`Access denied or directory not found: ${inputDir || "."}`);
  const realDir = realpathSync(candidateAbs);
  if (!isSubpath(allowedRoot, realDir) || isDeniedSecretPath(realDir)) {
    throw new Error(`Access denied for directory: ${inputDir || "."}`);
  }
  if (!statSync(realDir).isDirectory()) throw new Error(`Not a directory: ${inputDir || "."}`);
  return realDir;
}

export function resolveSafeLocalFile(inputPath) {
  const allowedRoot = resolveAllowedRoot("local file read");
  const candidateAbs = resolve(allowedRoot, String(inputPath));
  if (!isSubpath(allowedRoot, candidateAbs) || isDeniedSecretPath(candidateAbs)) {
    throw new Error(`Access denied for path: ${inputPath}`);
  }
  if (!existsSync(candidateAbs)) throw new Error(`Access denied or file not found: ${inputPath}`);
  const realFile = realpathSync(candidateAbs);
  if (!isSubpath(allowedRoot, realFile) || isDeniedSecretPath(realFile)) {
    throw new Error(`Access denied for path: ${inputPath}`);
  }
  if (!statSync(realFile).isFile()) throw new Error(`Not a regular file: ${inputPath}`);
  return realFile;
}

export function isDisallowedRemoteHost(host) {
  const h = String(host || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!h || h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (h.includes(":") || !h.includes(".")) return true;
  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)) return true;
  }
  return false;
}

export function classifyError(err) {
  const msg = String(err?.message || err || "").toLowerCase();
  if (err?.name === "TimeoutError" || msg.includes("timed out") || msg.includes("timeout")) return "timeout";
  if (msg.includes("401") || msg.includes("403") || msg.includes("unauthorized") || msg.includes("auth")) return "auth_failed";
  if (msg.includes("429") || msg.includes("rate limit")) return "rate_limited";
  if (msg.includes("access denied") || msg.includes("refusing") || msg.includes("disallowed")) return "policy_denied";
  if (msg.includes("is required") || msg.includes("unknown tool") || msg.includes("invalid") || msg.includes("does not exist")) return "invalid_args";
  if (msg.includes("http 5")) return "upstream_5xx";
  if (msg.includes("http 4")) return "upstream_4xx";
  if (msg.includes("cannot reach") || msg.includes("econnrefused") || msg.includes("fetch failed")) return "network";
  return "internal";
}
