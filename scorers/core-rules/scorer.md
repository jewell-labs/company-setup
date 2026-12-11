---
schemaVersion: "0.1"
slug: core-rules
name: Core Rules Compliance Scorer
description: >-
  Rule-compliance rubric migrated from scripts/scan-rules.js combining
  deterministic x-checks with optional local oMLX SystemOne scoring against
  .agents/rules/00-core.md.
passingScore: 0.8
rules:
  - .agents/rules/00-core.md
x-omlx:
  mode: systemone
  endpoint: http://127.0.0.1:8000/v1/systemone
  model: OpenJev-Flash-9B-MLX-4bit
  threshold: 0.7
x-checks:
  - id: no-python-files
    kind: no-matching-files
    extensions:
      - .py
    weight: 0.35
    description: No Python source files (.py) allowed under Bun-only runtime policy
  - id: no-forbidden-runtimes
    kind: forbidden-pattern
    pattern: "^#!.*\\b(?:python3?|node)\\b|\\b(?:spawn|spawnSync|exec|execSync)\\s*\\(\\s*\\[?\\s*[\"'](?:python3?|node|pnpm)\\b"
    extensions:
      - .js
      - .ts
      - .mjs
      - .cjs
    excludePaths:
      - scorers/
    weight: 0.35
    description: No forbidden python, node, or pnpm shebangs or subprocess invocations in tracked JS/TS files
  - id: canonical-agents-rules
    kind: path-exists
    path: .agents/rules/00-core.md
    weight: 0.3
    description: Canonical .agents/rules/00-core.md exists in the repository
---

# Core Rules Compliance Scorer

Migrates the `.agents/rules/00-core.md` compliance rubric from `scripts/scan-rules.js` into an Open Factory Spec (`v0.1`) scorer.

## Deterministic Checks (`x-checks`)

1. **No Python Files (`no-python-files`):** Rejects any `.py` files in the target repository.
2. **No Forbidden Runtimes (`no-forbidden-runtimes`):** Flags `python`, `python3`, `pnpm`, or `#!/usr/bin/env node` invocations in JS/TS scripts.
3. **Canonical Rules Present (`canonical-agents-rules`):** Verifies `.agents/rules/00-core.md` is present as the single source of truth.

## SystemOne Rubric (`x-omlx`)

When local oMLX (`127.0.0.1:8000`) is reachable, `scripts/ofs.js run-scorer core-rules` optionally evaluates sampled target files via `POST /v1/systemone` using the `follows_rule` `noul` question (`p_follows >= threshold`), mirroring `scripts/scan-rules.js` while keeping the rule content first for SSD prefix-cache reuse.
