---
schemaVersion: "0.1"
slug: security-hygiene
name: Security Hygiene Scorer
description: >-
  Fail-closed security hygiene scorer enforcing zero PII, secrets, hardcoded
  user paths, company-specific identifiers, and inline manifest secrets.
passingScore: 1.0
skills:
  - security-audit
x-checks:
  - id: pre-commit-hygiene
    kind: command
    command:
      - bun
      - scripts/pre-commit-check.js
      - --all
    weight: 0.6
    description: Repo-wide pre-commit-check.js --all passes with zero violations
  - id: no-inline-secrets-in-factory
    kind: no-inline-secrets
    paths:
      - factory.yaml
      - workers
      - stages
      - scorers
      - benchmarks
    weight: 0.4
    description: Zero inline secret values or credentials in OFS manifest files
---

# Security Hygiene Scorer

Enforces fail-closed public-template and secret hygiene across the repository and OFS manifests.

## Criteria

1. **Repo-Wide Hygiene (`pre-commit-hygiene`):** Runs `bun scripts/pre-commit-check.js --all` and requires zero violations (no PII, private keys, API tokens, hardcoded user paths, or company-specific identifiers).
2. **OFS Manifest Safety (`no-inline-secrets-in-factory`):** Verifies `factory.yaml`, `workers/`, `stages/`, `scorers/`, and `benchmarks/` declare secrets by name only and contain no embedded credentials.
3. **Adversarial Diff Gate:** Paired with Cloudflare's `security-audit` skill (`diff-review/gate.cjs --fail-on medium`) during `stages/review.md`.
