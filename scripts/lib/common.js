/**
 * Shared runtime helpers for `setup.js` and `scripts/*.js` (pure Bun + JS, zero deps).
 */

import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { homedir, hostname, tmpdir, totalmem, userInfo } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { createHash } from "node:crypto";
import { assertNoSymlinkPath, writeFileAtomicNoFollow } from "./safe-fs.js";

export const SCRIPT_DIR = (() => {
  try {
    const root = resolve(dirname(Bun.fileURLToPath(import.meta.url)), "..", "..");
    if (existsSync(join(root, "config.toml")) && existsSync(join(root, "scripts", "access-ssh-setup.js"))) {
      return root;
    }
  } catch {}
  return "";
})();

export const WORK_DIR = mkdtempSync(join(tmpdir(), "company-setup-"));
chmodSync(WORK_DIR, 0o700);
process.on("exit", () => {
  try { rmSync(WORK_DIR, { recursive: true, force: true }); } catch {}
});

export const SLUG_RE = /^[A-Za-z0-9._-]+$/;
export const UINT_RE = /^[0-9]+$/;

const counts = { pass: 0, warn: 0, skip: 0, fail: 0 };

export const say = (msg) => console.log(msg);
export const section = (title) => console.log(`\n==> ${title}`);
export const die = (msg) => { console.error(`ERROR: ${msg}`); process.exit(1); };
export const checkPass = (msg) => { console.log(`  [PASS] ${msg}`); counts.pass++; };
export const checkWarn = (msg) => { console.log(`  [WARN] ${msg}`); counts.warn++; };
export const checkSkip = (msg) => { console.log(`  [SKIP] ${msg}`); counts.skip++; };
export const checkFail = (msg) => { console.log(`  [FAIL] ${msg}`); counts.fail++; };

export function printSummary() {
  console.log("\n=== Verification Summary ===");
  console.log(`  PASS: ${counts.pass}`);
  console.log(`  WARN: ${counts.warn}`);
  if (counts.skip > 0) console.log(`  SKIP: ${counts.skip}`);
  console.log(`  FAIL: ${counts.fail}`);
  if (counts.fail > 0) process.exit(1);
}

export function sh(cmd, opts = {}) {
  const res = Bun.spawnSync(cmd, {
    stdout: opts.inherit ? "inherit" : "pipe",
    stderr: opts.inherit ? "inherit" : "pipe",
    stdin: opts.stdin ?? (opts.inherit ? "inherit" : "ignore"),
    env: opts.env ? { ...process.env, ...opts.env } : process.env,
    cwd: opts.cwd,
    timeout: opts.timeout,
  });
  return {
    ok: res.exitCode === 0,
    code: res.exitCode,
    stdout: res.stdout ? new TextDecoder().decode(res.stdout) : "",
    stderr: res.stderr ? new TextDecoder().decode(res.stderr) : "",
  };
}

export function shQuote(str) {
  const s = String(str);
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(s) && s.length > 0) return s;
  return "'" + s.replace(/'/g, "'\\''") + "'";
}

export function validateSlug(label, val) {
  if (!val || !SLUG_RE.test(String(val))) {
    die(`Invalid value for ${label}: '${val}' (allowed: letters, digits, '.', '_', '-')`);
  }
}

export function validateUint(label, val) {
  if (!UINT_RE.test(String(val))) {
    die(`Invalid integer for ${label}: '${val}'`);
  }
}

export function defaultLocalHost() {
  const r = sh(["scutil", "--get", "LocalHostName"]);
  const raw = (r.ok ? r.stdout.trim() : hostname().split(".")[0]) || "mac";
  return raw.toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/^-+|-+$/g, "") || "mac";
}

export function computeWiredMb() {
  const totalMb = Math.floor(totalmem() / (1024 * 1024));
  return totalMb > 0 ? Math.floor((totalMb * 29) / 32) : 29696;
}

export function userHomeDir(user) {
  if (process.platform === "darwin") {
    const r = sh(["dscl", ".", "-read", join("/Users", user), "NFSHomeDirectory"]);
    if (r.ok) {
      const parts = r.stdout.trim().split(/\s+/);
      if (parts[1]) return parts[1];
    }
  }
  return user === userInfo().username ? homedir() : join("/Users", user);
}

export function userPrimaryGroup(user) {
  const r = sh(["id", "-gn", user]);
  return r.ok ? r.stdout.trim() : "staff";
}

export function findCloudflared() {
  for (const p of ["/opt/homebrew/bin/cloudflared", "/usr/local/bin/cloudflared", Bun.which("cloudflared")]) {
    if (p && existsSync(p)) return p;
  }
  return "";
}

export function hasTty() {
  try {
    const fd = Bun.spawnSync(["/bin/sh", "-c", ": <> /dev/tty"]);
    return fd.exitCode === 0;
  } catch {
    return false;
  }
}

export function promptLine(question, defaultVal = "", secret = false) {
  if (!hasTty()) return defaultVal;
  const suffix = defaultVal ? ` [${defaultVal}]` : "";
  const label = secret ? `${question} (hidden): ` : `${question}${suffix}: `;
  const cmd = secret
    ? `printf '%s' "$1" >/dev/tty; stty -echo </dev/tty; IFS= read -r val </dev/tty; stty echo </dev/tty; printf '\\n' >/dev/tty; printf '%s' "$val"`
    : `printf '%s' "$1" >/dev/tty; IFS= read -r val </dev/tty; printf '%s' "$val"`;
  const r = sh(["/bin/sh", "-c", cmd, "_", label]);
  const ans = r.stdout.trim();
  return ans || defaultVal;
}

export function ensureValue(current, label, fallback, required, nonInteractive) {
  if (current !== undefined && current !== null && String(current).trim() !== "") return String(current).trim();
  if (nonInteractive || !hasTty()) {
    if (fallback) return String(fallback);
    if (required) die(`Missing required setting: ${label}`);
    return "";
  }
  const ans = promptLine(label, fallback || "", false);
  if (!ans && required) die(`${label} is required.`);
  return ans;
}

export async function fetchAsset(relPath, dstPath, repo, ref) {
  if (SCRIPT_DIR) {
    const local = join(SCRIPT_DIR, relPath);
    if (existsSync(local)) {
      mkdirSync(dirname(dstPath), { recursive: true });
      copyFileSync(local, dstPath);
      return true;
    }
  }
  const cleanRepo = String(repo || "").trim();
  if (!cleanRepo || /^(your-org|your-company)\//i.test(cleanRepo) || !/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(cleanRepo)) {
    die(`Refusing remote asset fetch from unset or placeholder repo '${cleanRepo || "(empty)"}'. Set --repo <org>/<repo> or COMPANY_SETUP_REPO.`);
  }
  const cleanRef = String(ref || "main").trim();
  if (!/^[A-Za-z0-9._/-]+$/.test(cleanRef)) {
    die(`Invalid remote ref '${cleanRef}'`);
  }
  const url = `https://raw.githubusercontent.com/${cleanRepo}/${cleanRef}/${relPath}`;
  const resp = await fetch(url);
  if (!resp.ok) return false;
  mkdirSync(dirname(dstPath), { recursive: true });
  await Bun.write(dstPath, await resp.arrayBuffer());
  return true;
}

export function ensureBrewPkg(bin, formula) {
  if (Bun.which(bin) || existsSync(`/opt/homebrew/bin/${bin}`) || existsSync(`/usr/local/bin/${bin}`)) return;
  const brew = Bun.which("brew") || (existsSync("/opt/homebrew/bin/brew") ? "/opt/homebrew/bin/brew" : "");
  if (!brew) die(`Required tool '${bin}' missing and Homebrew is not installed.`);
  say(`Installing ${formula} via Homebrew...`);
  const r = sh([brew, "install", "--yes", formula], { inherit: true });
  if (!r.ok) die(`Failed to install ${formula} via Homebrew.`);
}

export function daemonState(label) {
  const r = sh(["launchctl", "print", `system/${label}`]);
  return r.ok ? r.stdout : "";
}

export function reloadDaemonIfNeeded(stagedPlist, label, forceReload, isOneshot) {
  const dst = `/Library/LaunchDaemons/${label}.plist`;
  const stagedBuf = readFileSync(stagedPlist);
  const plistSame = existsSync(dst) && Buffer.compare(stagedBuf, readFileSync(dst)) === 0;
  const info = daemonState(label);
  const state = (info.match(/state = ([^\n]+)/)?.[1] || "").trim();
  const exitCode = (info.match(/last exit code = ([^\n]+)/)?.[1] || "").trim();
  const healthy = isOneshot ? (exitCode === "0" || state === "running") : state === "running";

  if (plistSame && !forceReload && healthy) {
    say(`LaunchDaemon ${label} unchanged and healthy (skipping reload).`);
    return;
  }

  const inst = sh(["sudo", "install", "-o", "root", "-g", "wheel", "-m", "644", stagedPlist, dst], { inherit: true });
  if (!inst.ok) die(`Failed to install ${dst}`);

  if (process.env.SSH_CONNECTION && label.endsWith("-tunnel")) {
    say(`Reloading tunnel LaunchDaemon ${label} in background to avoid SSH lockout...`);
    sh([
      "sudo", "nohup", "/bin/sh", "-c",
      'label="$1"; dst="$2"; launchctl bootout "system/$label" 2>/dev/null || true; i=0; while [ "$i" -lt 25 ]; do launchctl print "system/$label" >/dev/null 2>&1 || break; sleep 0.2; i=$((i+1)); done; launchctl bootstrap system "$dst"; launchctl enable "system/$label"',
      "_", label, dst,
    ]);
    Bun.sleepSync(2000);
    return;
  }

  sh(["sudo", "launchctl", "bootout", `system/${label}`]);
  for (let i = 0; i < 25; i++) {
    if (!daemonState(label)) break;
    Bun.sleepSync(200);
  }
  const boot = sh(["sudo", "launchctl", "bootstrap", "system", dst], { inherit: true });
  if (!boot.ok) die(`Failed to bootstrap ${dst}`);
  sh(["sudo", "launchctl", "enable", `system/${label}`]);
}

export function sha256Files(paths) {
  const h = createHash("sha256");
  for (const p of paths) {
    if (existsSync(p)) h.update(readFileSync(p));
  }
  return h.digest("hex");
}

export function writeFileAtomic(filePath, data, mode = 0o600, rootDir = null) {
  const raw = typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data);
  if (rootDir) {
    writeFileAtomicNoFollow(rootDir, filePath, raw, mode);
    return;
  }
  mkdirSync(dirname(filePath), { recursive: true });
  const tmp = join(dirname(filePath), `.${basename(filePath)}.tmp.${process.pid}`);
  const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_TRUNC;
  const fd = openSync(tmp, flags, mode);
  try {
    writeSync(fd, raw);
    closeSync(fd);
  } catch (err) {
    try { closeSync(fd); } catch {}
    try { unlinkSync(tmp); } catch {}
    throw err;
  }
  renameSync(tmp, filePath);
  chmodSync(filePath, mode);
}

export function writeIfChanged(filePath, data, mode, rootDir = null) {
  const raw = typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data);
  if (rootDir) {
    assertNoSymlinkPath(rootDir, filePath);
    if (existsSync(filePath)) {
      try {
        const cur = readFileSync(filePath);
        if (cur.equals(raw)) {
          chmodSync(filePath, mode);
          return false;
        }
      } catch {}
    }
    writeFileAtomicNoFollow(rootDir, filePath, raw, mode);
    return true;
  }
  mkdirSync(dirname(filePath), { recursive: true });
  if (existsSync(filePath)) {
    try {
      const cur = readFileSync(filePath);
      if (cur.equals(raw)) {
        chmodSync(filePath, mode);
        return false;
      }
    } catch {}
  }

  if ((mode & 0o077) === 0) {
    writeFileAtomic(filePath, raw, mode);
  } else {
    writeFileSync(filePath, raw);
    chmodSync(filePath, mode);
  }
  return true;
}

export function resolveCfToken(company, nonInteractive) {
  const kcService = `${company}-cf-admin`;
  const kcAccount = userInfo().username;
  if (process.env.CF_API_TOKEN) return process.env.CF_API_TOKEN.trim();
  const kc = sh(["security", "find-generic-password", "-s", kcService, "-a", kcAccount, "-w"]);
  if (kc.ok && kc.stdout.trim()) {
    say(`Using Cloudflare API token from macOS Keychain (${kcService}).`);
    return kc.stdout.trim();
  }
  if (nonInteractive) {
    die(`CF_API_TOKEN not set and Keychain item '${kcService}' not found in --non-interactive mode.`);
  }
  const tok = promptLine("Cloudflare API token (Zone/Tunnel/Access permissions)", "", true);
  if (!tok) die("Cloudflare API token is required for Cloudflare provisioning.");
  const save = sh(["security", "-i"], {
    stdin: new TextEncoder().encode(`add-generic-password -U -s ${kcService} -a ${kcAccount} -w ${tok}\n`),
  });
  if (save.ok) say(`Saved Cloudflare API token to macOS Keychain (${kcService}).`);
  return tok;
}
