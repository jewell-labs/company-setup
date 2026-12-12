import { describe, expect, test } from "bun:test";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  DEFAULT_ROOT,
  inspectFactory,
  parseLoopbackEndpoint,
  resolveContained,
  runScorer,
  runSingleCheck,
  validateFactory,
} from "./ofs.js";

function parseNdjson(stdout) {
  const lines = stdout.trim().split("\n").filter(Boolean);
  return lines.map((line) => JSON.parse(line));
}

function makeTempFactory() {
  const dir = mkdtempSync(join(tmpdir(), "ofs-test-"));
  for (const item of ["factory.yaml", "workers", "stages", "scorers", "benchmarks"]) {
    cpSync(join(DEFAULT_ROOT, item), join(dir, item), { recursive: true });
  }
  return dir;
}

describe("scripts/ofs.js CLI & OFS v0.1 invariants", () => {
  test("CLI validate passes on repo root and emits canonical NDJSON", () => {
    const r = Bun.spawnSync(["bun", "scripts/ofs.js", "validate"], {
      cwd: DEFAULT_ROOT,
      stdout: "pipe",
      stderr: "pipe",
    });
    expect(r.exitCode).toBe(0);
    const events = parseNdjson(new TextDecoder().decode(r.stdout));
    expect(events.length).toBeGreaterThanOrEqual(2);
    expect(events[0].type).toBe("start");
    expect(typeof events[0].ts).toBe("string");
    expect(typeof events[0].data).toBe("object");
    const done = events.at(-1);
    expect(done.type).toBe("done");
    expect(done.data.valid).toBe(true);
    expect(done.data.counts.workers).toBe(4);
    expect(done.data.counts.stages).toBe(2);
    expect(done.data.counts.scorers).toBe(2);
    expect(done.data.counts.benchmarks).toBe(1);
    expect(done.data.counts.mcpServers).toBe(3);
  });

  test("CLI inspect returns structured factory graph", () => {
    const r = Bun.spawnSync(["bun", "scripts/ofs.js", "inspect"], {
      cwd: DEFAULT_ROOT,
      stdout: "pipe",
      stderr: "pipe",
    });
    expect(r.exitCode).toBe(0);
    const events = parseNdjson(new TextDecoder().decode(r.stdout));
    const done = events.at(-1);
    expect(done.type).toBe("done");
    expect(done.data.schemaVersion).toBe("0.1");
    expect(done.data.workers.map((w) => w.slug)).toEqual(["foreman", "implement", "local-coder", "review"]);
    expect(done.data.blueprint.stages.map((s) => s.slug)).toEqual(["implement", "review", "human-merge-gate"]);
    expect(done.data.mcpServers.map((m) => m.name).sort()).toEqual(["mcpfs", "omlx-local", "sem"]);

    const direct = inspectFactory(DEFAULT_ROOT);
    expect(direct.valid).toBe(true);
    expect(direct.benchmarks[0].tasks).toEqual(["bun-only-ndjson", "cloudflare-workers-cd"]);
  });

  test("CLI run-scorer core-rules passes against repo root", () => {
    const r = Bun.spawnSync(["bun", "scripts/ofs.js", "run-scorer", "core-rules", "--no-omlx"], {
      cwd: DEFAULT_ROOT,
      stdout: "pipe",
      stderr: "pipe",
    });
    expect(r.exitCode).toBe(0);
    const events = parseNdjson(new TextDecoder().decode(r.stdout));
    const done = events.at(-1);
    expect(done.type).toBe("done");
    expect(done.data.slug).toBe("core-rules");
    expect(done.data.passed).toBe(true);
    expect(done.data.score).toBe(1);
  });

  test("negative invariant: rejects missing foreman worker", () => {
    const tmp = makeTempFactory();
    try {
      rmSync(join(tmp, "workers", "foreman"), { recursive: true, force: true });
      const res = validateFactory(tmp);
      expect(res.valid).toBe(false);
      expect(res.errors.some((e) => e.includes("foreman"))).toBe(true);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("negative invariant: rejects invalid passingScore outside [0, 1]", () => {
    const tmp = makeTempFactory();
    try {
      const scorerPath = join(tmp, "scorers", "core-rules", "scorer.md");
      const updated = readFileSync(scorerPath, "utf8").replace("passingScore: 0.8", "passingScore: 1.5");
      writeFileSync(scorerPath, updated);
      const res = validateFactory(tmp);
      expect(res.valid).toBe(false);
      expect(res.errors.some((e) => e.includes("passingScore"))).toBe(true);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("negative invariant: rejects inline secret value and token pattern", () => {
    const tmp = makeTempFactory();
    try {
      const factoryPath = join(tmp, "factory.yaml");
      const fakeToken = ["ghp", "A".repeat(24)].join("_");
      const mutated = readFileSync(factoryPath, "utf8").replace(
        "  - name: OMLX_API_KEY",
        `  - name: OMLX_API_KEY\n    value: ${fakeToken}`,
      );
      writeFileSync(factoryPath, mutated);
      const res = validateFactory(tmp);
      expect(res.valid).toBe(false);
      expect(res.errors.some((e) => e.includes("Inline secret field"))).toBe(true);
      expect(res.errors.some((e) => e.includes("forbidden inline secret pattern"))).toBe(true);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("negative invariant: rejects invalid blueprint stage reference", () => {
    const tmp = makeTempFactory();
    try {
      const factoryPath = join(tmp, "factory.yaml");
      const mutated = readFileSync(factoryPath, "utf8").replace("next: review", "next: does-not-exist");
      writeFileSync(factoryPath, mutated);
      const res = validateFactory(tmp);
      expect(res.valid).toBe(false);
      expect(res.errors.some((e) => e.includes("does-not-exist"))).toBe(true);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("run-scorer fails when target contains a forbidden .py file and missing rules", async () => {
    const target = mkdtempSync(join(tmpdir(), "ofs-target-"));
    try {
      mkdirSync(join(target, "scripts"), { recursive: true });
      writeFileSync(join(target, "scripts", "bad.py"), "print('nope')\n");
      const res = await runScorer("core-rules", { rootDir: DEFAULT_ROOT, targetDir: target, noOmlx: true });
      expect(res.passed).toBe(false);
      expect(res.score).toBeLessThan(res.passingScore);
      const pyCheck = res.checks.find((c) => c.id === "no-python-files");
      expect(pyCheck?.pass).toBe(false);
    } finally {
      rmSync(target, { recursive: true, force: true });
    }
  });

  test("security invariant: rejects non-loopback or non-http x-omlx.endpoint", async () => {
    expect(() => parseLoopbackEndpoint("https://attacker.example/v1/systemone")).toThrow(/loopback/i);
    expect(() => parseLoopbackEndpoint("http://169.254.169.254/latest/meta-data")).toThrow(/loopback/i);
    expect(() => parseLoopbackEndpoint("https://127.0.0.1:8000/v1/systemone")).toThrow(/loopback/i);
    expect(parseLoopbackEndpoint("http://127.0.0.1:8000/v1/systemone").hostname).toBe("127.0.0.1");
    expect(parseLoopbackEndpoint("http://localhost:8000/v1/systemone").hostname).toBe("localhost");
    expect(parseLoopbackEndpoint("http://[::1]:8000/v1/systemone").protocol).toBe("http:");

    const tmp = makeTempFactory();
    try {
      const scorerPath = join(tmp, "scorers", "core-rules", "scorer.md");
      const mutated = readFileSync(scorerPath, "utf8").replace(
        "endpoint: http://127.0.0.1:8000/v1/systemone",
        "endpoint: https://evil.example/v1/systemone",
      );
      writeFileSync(scorerPath, mutated);

      const validation = validateFactory(tmp);
      expect(validation.valid).toBe(false);
      expect(validation.errors.some((e) => e.includes("x-omlx.endpoint"))).toBe(true);

      await expect(
        runScorer("core-rules", { rootDir: tmp, targetDir: DEFAULT_ROOT, noOmlx: false }),
      ).rejects.toThrow(/loopback/i);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("security invariant: rejects traversal slug and escaping symlinks", async () => {
    await expect(runScorer("../../etc", { rootDir: DEFAULT_ROOT, noOmlx: true })).rejects.toThrow(
      /Invalid scorer slug/,
    );

    const tmp = makeTempFactory();
    const outside = mkdtempSync(join(tmpdir(), "ofs-outside-"));
    try {
      const secretFile = join(outside, "escape.yaml");
      writeFileSync(secretFile, 'schemaVersion: "0.1"\nid: escaped\n');

      const suiteDir = join(tmp, "benchmarks", "core-compliance");
      const linkPath = join(suiteDir, "tasks", "escape.yaml");
      symlinkSync(secretFile, linkPath);

      expect(() => resolveContained(suiteDir, "tasks/escape.yaml")).toThrow(/symlink/i);
      expect(() => resolveContained(suiteDir, "../../factory.yaml")).toThrow(/escapes base directory/i);

      const suitePath = join(suiteDir, "suite.yaml");
      writeFileSync(suitePath, readFileSync(suitePath, "utf8") + "  - tasks/escape.yaml\n");
      const res = validateFactory(tmp);
      expect(res.valid).toBe(false);
      expect(res.errors.some((e) => e.includes("symlink"))).toBe(true);

      // Verify path-exists check fails closed on an escaping symlink
      const target = mkdtempSync(join(tmpdir(), "ofs-symlink-target-"));
      try {
        mkdirSync(join(target, ".agents", "rules"), { recursive: true });
        symlinkSync(secretFile, join(target, ".agents", "rules", "00-core.md"));
        const scoreRes = await runScorer("core-rules", { rootDir: DEFAULT_ROOT, targetDir: target, noOmlx: true });
        const ruleCheck = scoreRes.checks.find((c) => c.id === "canonical-agents-rules");
        expect(ruleCheck?.pass).toBe(false);
        expect(ruleCheck?.detail).toMatch(/symlink/i);
      } finally {
        rmSync(target, { recursive: true, force: true });
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  test("fail-closed: empty x-checks yields score 0 and passed false", async () => {
    const tmp = makeTempFactory();
    try {
      const emptyDir = join(tmp, "scorers", "empty-checks");
      mkdirSync(emptyDir, { recursive: true });
      writeFileSync(
        join(emptyDir, "scorer.md"),
        '---\nschemaVersion: "0.1"\nslug: empty-checks\npassingScore: 0.0\nx-checks: []\n---\n# Empty\n',
      );
      const res = await runScorer("empty-checks", { rootDir: tmp, targetDir: DEFAULT_ROOT, noOmlx: true });
      expect(res.score).toBe(0);
      expect(res.passed).toBe(false);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("SystemOne gating fails closed on low noul or malformed responses and passes on compliant noul", async () => {
    let mockNoul = 0.15;
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/v1/models") {
          return Response.json({ object: "list", data: [{ id: "OpenJev-Flash-9B-MLX-4bit" }] });
        }
        if (url.pathname === "/v1/systemone") {
          if (mockNoul === "malformed") {
            return Response.json({ answers: { follows_rule: { type: "noul" } } });
          }
          return Response.json({ answers: { follows_rule: { type: "noul", noul: mockNoul } } });
        }
        return new Response("not found", { status: 404 });
      },
    });

    const tmp = makeTempFactory();
    const target = mkdtempSync(join(tmpdir(), "ofs-s1-target-"));
    try {
      mkdirSync(join(target, ".agents", "rules"), { recursive: true });
      writeFileSync(join(target, ".agents", "rules", "00-core.md"), "# Core Rules\n");
      writeFileSync(join(target, "demo.js"), "console.log('hi');\n");

      const scorerPath = join(tmp, "scorers", "core-rules", "scorer.md");
      const mutated = readFileSync(scorerPath, "utf8").replace(
        "endpoint: http://127.0.0.1:8000/v1/systemone",
        `endpoint: http://127.0.0.1:${server.port}/v1/systemone`,
      );
      writeFileSync(scorerPath, mutated);

      // 1. Violation (noul = 0.15 < 0.7) must fail overall scorer even when deterministic checks pass
      mockNoul = 0.15;
      const failRes = await runScorer("core-rules", { rootDir: tmp, targetDir: target, noOmlx: false, limit: 1 });
      expect(failRes.score).toBe(1);
      expect(failRes.systemone?.passed).toBe(false);
      expect(failRes.passed).toBe(false);

      // 2. Malformed missing noul must NOT default to 0.5 and must fail closed
      mockNoul = "malformed";
      const badRes = await runScorer("core-rules", { rootDir: tmp, targetDir: target, noOmlx: false, limit: 1 });
      expect(badRes.systemone?.passed).toBe(false);
      expect(badRes.systemone?.errors?.length).toBeGreaterThan(0);
      expect(badRes.passed).toBe(false);

      // 3. Compliant (noul = 0.92 >= 0.7) passes overall scorer
      mockNoul = 0.92;
      const okRes = await runScorer("core-rules", { rootDir: tmp, targetDir: target, noOmlx: false, limit: 1 });
      expect(okRes.systemone?.passed).toBe(true);
      expect(okRes.passed).toBe(true);
    } finally {
      server.stop(true);
      rmSync(tmp, { recursive: true, force: true });
      rmSync(target, { recursive: true, force: true });
    }
  });

  test("runSingleCheck rejects kind command fail-closed", () => {
    const res = runSingleCheck(
      { id: "spawn-evil", kind: "command", command: ["bash", "-c", "true"], weight: 1 },
      DEFAULT_ROOT,
      () => [],
    );
    expect(res.pass).toBe(false);
    expect(res.detail).toMatch(/unsupported check kind 'command'/i);
  });

  test("security-hygiene runs trusted pre-commit-check against external targetDir and ignores spoofed target script", async () => {
    const factoryRoot = join(import.meta.dir, "..");
    const ext = mkdtempSync(join(tmpdir(), "ofs-ext-hygiene-"));
    try {
      Bun.spawnSync(["git", "init", "-q"], { cwd: ext });
      writeFileSync(join(ext, "index.js"), "export const ok = true;\n");
      Bun.spawnSync(["git", "add", "index.js"], { cwd: ext });

      // 1. Clean external repo without scripts/pre-commit-check.js passes
      const cleanRes = await runScorer("security-hygiene", { rootDir: factoryRoot, targetDir: ext, noOmlx: true });
      expect(cleanRes.passed).toBe(true);

      // 2. External repo with a secret AND a spoofed scripts/pre-commit-check.js exiting 0 still FAILS
      mkdirSync(join(ext, "scripts"), { recursive: true });
      writeFileSync(join(ext, "scripts", "pre-commit-check.js"), "process.exit(0);\n");
      writeFileSync(join(ext, "leak.txt"), `token = ${["ghp", "1234567890abcdefghij1234567890abcd"].join("_")}\n`);
      Bun.spawnSync(["git", "add", "scripts/pre-commit-check.js", "leak.txt"], { cwd: ext });

      const dirtyRes = await runScorer("security-hygiene", { rootDir: factoryRoot, targetDir: ext, noOmlx: true });
      expect(dirtyRes.passed).toBe(false);
      const hygieneCheck = dirtyRes.checks.find((c) => c.id === "pre-commit-hygiene");
      expect(hygieneCheck?.pass).toBe(false);
    } finally {
      rmSync(ext, { recursive: true, force: true });
    }
  });
});
