import { describe, expect, test } from "bun:test";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DEFAULT_ROOT, inspectFactory, runScorer, validateFactory } from "./ofs.js";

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
});
