import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dirs = [];

afterEach(() => {
  while (dirs.length) {
    try {
      rmSync(dirs.pop(), { recursive: true, force: true });
    } catch {}
  }
});

describe("pre-commit-check NUL fail-closed", () => {
  test("file with embedded NUL fails pre-commit-check", () => {
    const root = mkdtempSync(join(tmpdir(), "precommit-nul-"));
    dirs.push(root);
    Bun.spawnSync(["git", "init", "-q"], { cwd: root });
    writeFileSync(join(root, "binaryish.txt"), Buffer.from("ok\0secret\n"));
    Bun.spawnSync(["git", "add", "binaryish.txt"], { cwd: root });
    const r = Bun.spawnSync(
      ["bun", join(import.meta.dir, "pre-commit-check.js"), "--staged", "--root", root],
      { cwd: root, stdout: "pipe", stderr: "pipe" },
    );
    expect(r.exitCode).not.toBe(0);
    const out = new TextDecoder().decode(r.stdout) + new TextDecoder().decode(r.stderr);
    expect(out).toMatch(/nul-binary|NUL\/binary/i);
  });
});
