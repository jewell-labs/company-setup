import { afterEach, describe, expect, test } from "bun:test";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  assertNoSymlinkPath,
  ensureSafeDir,
  unlinkRegularFileNoFollow,
  writeFileAtomicNoFollow,
} from "./lib/safe-fs.js";
import { writeFileAtomic } from "./lib/common.js";
import { ensureSafeMcpfsDir } from "../apps/mcpfs/client/common.js";

const dirs = [];

function tmp() {
  const d = mkdtempSync(join(tmpdir(), "safe-fs-test-"));
  dirs.push(d);
  return d;
}

afterEach(() => {
  while (dirs.length) {
    try {
      rmSync(dirs.pop(), { recursive: true, force: true });
    } catch {}
  }
});

describe("safe-fs symlink confinement", () => {
  test("assertNoSymlinkPath refuses a symlinked ancestor under root", () => {
    const root = tmp();
    const outside = tmp();
    writeFileSync(join(outside, "secret"), "x");
    mkdirSync(join(root, "home"));
    symlinkSync(outside, join(root, "home", "redir"));
    expect(() => assertNoSymlinkPath(join(root, "home"), join(root, "home", "redir", "secret"))).toThrow(
      /symlinked path component/,
    );
  });

  test("writeFileAtomic with rootDir refuses leaf symlink", () => {
    const root = tmp();
    const home = join(root, "home");
    const outside = join(root, "outside");
    mkdirSync(home);
    mkdirSync(outside);
    const target = join(outside, "admin-file");
    writeFileSync(target, "keep");
    const leaf = join(home, "authorized_keys");
    symlinkSync(target, leaf);
    expect(() => writeFileAtomic(leaf, "cleared\n", 0o600, home)).toThrow(/symlink|Refusing/i);
    expect(readFileSync(target, "utf8")).toBe("keep");
  });

  test("unlinkRegularFileNoFollow refuses symlink leaf", () => {
    const root = tmp();
    const home = join(root, "home");
    const outside = join(root, "outside");
    mkdirSync(home);
    mkdirSync(outside);
    const target = join(outside, "victim");
    writeFileSync(target, "alive");
    const leaf = join(home, "authorized_keys");
    symlinkSync(target, leaf);
    expect(() => unlinkRegularFileNoFollow(home, leaf)).toThrow(/symlink|Refusing/i);
    expect(readFileSync(target, "utf8")).toBe("alive");
  });

  test("unlinkRegularFileNoFollow removes a regular file under root", () => {
    const root = tmp();
    const home = join(root, "home");
    mkdirSync(home);
    const f = join(home, "authorized_keys");
    writeFileSync(f, "key\n");
    unlinkRegularFileNoFollow(home, f);
    expect(() => readFileSync(f)).toThrow();
  });

  test("ensureSafeDir refuses creating under symlinked component", () => {
    const root = tmp();
    const home = join(root, "home");
    const outside = join(root, "outside");
    mkdirSync(home);
    mkdirSync(outside);
    symlinkSync(outside, join(home, ".local"));
    expect(() => ensureSafeDir(home, join(home, ".local", "bin"))).toThrow(/symlink/i);
  });
});

describe("P5-home writers pass rootDir", () => {
  test("host/client/cloudflare-local/grok home writes use safe-fs or rootDir", () => {
    const files = [
      "scripts/lib/host.js",
      "scripts/lib/client.js",
      "scripts/lib/cloudflare-local.js",
      "scripts/lib/grok.js",
    ];
    const dangerous = /\b(writeFileSync|mkdirSync)\s*\(/;
    for (const rel of files) {
      const text = readFileSync(join(import.meta.dir, "..", rel), "utf8");
      const lines = text.split("\n");
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (!dangerous.test(line)) continue;
        if (line.includes("WORK_DIR") || line.includes("stage,") || line.includes("join(stage")) continue;
        if (line.includes("//") && line.trim().startsWith("//")) continue;
        // Allow WORK_DIR / LaunchDaemon staging and portless system paths only
        if (/WORK_DIR|\/Library\/LaunchDaemons|portless|stagePlist|join\(stage/.test(line)) continue;
        if (/writeFileSync\(\s*tmpPortless|writeFileSync\(\s*path,|mkdirSync\(stage/.test(line)) continue;
        // Fail if writing under home-like joins without going through safe helpers on nearby lines
        if (/home|targetHome|localHome|homedir\(/.test(line)) {
          throw new Error(`${rel}:${i + 1} looks like a home write via ${line.trim()} — use safe-fs / writeIfChanged(..., rootDir)`);
        }
      }
    }
  });
});

describe("ensureSafeMcpfsDir ancestor checks", () => {
  test("refuses when an ancestor of mcpfs dir is a symlink", () => {
    const root = tmp();
    const realAgents = join(root, "real-agents");
    const home = join(root, "home");
    mkdirSync(realAgents);
    mkdirSync(home);
    symlinkSync(realAgents, join(home, ".agents"));
    const mcpfs = join(home, ".agents", "mcpfs");
    expect(() => ensureSafeMcpfsDir(mcpfs)).toThrow(/symlink/i);
  });

  test("creates a non-symlinked mcpfs dir under a real tree", () => {
    const root = tmp();
    const agents = join(root, ".agents");
    mkdirSync(agents);
    const mcpfs = join(agents, "mcpfs");
    const out = ensureSafeMcpfsDir(mcpfs);
    expect(out).toBe(mcpfs);
    writeFileAtomicNoFollow(agents, join(mcpfs, "probe"), Buffer.from("ok"), 0o600);
    expect(readFileSync(join(mcpfs, "probe"), "utf8")).toBe("ok");
  });
});
