#!/usr/bin/env bun
/**
 * Core pre-commit hygiene & public-repo safety check (Bun + JS, typed NDJSON events).
 *
 * Ensures no tracked/staged file contains:
 *   - PII (personal emails, phone numbers)
 *   - Secrets (API tokens, private keys, secret filenames)
 *   - Hardcoded system-specific paths (/Users/<name>, /home/<name>, C:\Users\<name>)
 *   - Company/project-specific identifiers dynamically loaded from gitignored local
 *     configs (`config.local.toml`, `companies.local.json`) and `FORBIDDEN_TERMS` env var
 *
 * Usage:
 *   bun scripts/pre-commit-check.js --staged   # Check staged files (default in pre-commit hook)
 *   bun scripts/pre-commit-check.js --all      # Check all git-tracked files (CI / full audit)
 */

import { existsSync, readFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";

const REPO_ROOT = resolve(dirname(Bun.fileURLToPath(import.meta.url)), "..");

function emit(type, data = {}) {
  process.stdout.write(JSON.stringify({ type, ts: new Date().toISOString(), ...data }) + "\n");
}

function sh(cmd, cwd = REPO_ROOT) {
  const r = Bun.spawnSync(cmd, { cwd, stdout: "pipe", stderr: "pipe" });
  return {
    ok: r.exitCode === 0,
    stdout: new TextDecoder().decode(r.stdout || new Uint8Array()),
  };
}

const FORBIDDEN_FILENAMES = new Set([
  "config.local.toml",
  "companies.local.json",
  ".env",
  "tunnel.id",
  "tunnel.log",
]);

const FORBIDDEN_EXTS = [".pem", ".key", ".p12", ".token"];

const ALLOWED_EMAIL_DOMAINS = new Set([
  "example.com",
  "example.org",
  "acme.com",
  "acme.example",
  "beta.example",
  "company.example",
  "cloudflare.com",
]);

const PLACEHOLDER_TERMS = new Set([
  "acme",
  "acme.com",
  "acme.example",
  "beta",
  "beta.example",
  "example.com",
  "example.org",
  "company.example",
  "your-org",
  "your-company",
  "company-setup",
  "studio",
  "localhost",
  "cloudflare",
]);

function addTerm(set, raw) {
  const s = String(raw || "").trim();
  if (s.length < 4) return;
  const lower = s.toLowerCase();
  if (PLACEHOLDER_TERMS.has(lower)) return;
  set.add(s);
  // Also catch spaced form of hyphenated company slugs (e.g. "foo-bar" -> "foo bar")
  if (s.includes("-") && !s.includes(".") && !s.includes("@")) {
    const spaced = s.replace(/-/g, " ").trim();
    if (spaced.length >= 4 && !PLACEHOLDER_TERMS.has(spaced.toLowerCase())) {
      set.add(spaced);
    }
  }
}

function loadDynamicForbiddenTerms() {
  const terms = new Set();

  // 1. Optional FORBIDDEN_TERMS env var (comma-separated, useful in CI)
  for (const part of (process.env.FORBIDDEN_TERMS || "").split(",")) {
    addTerm(terms, part);
  }

  // 2. Gitignored config.local.toml (if present locally)
  const localTomlPath = join(REPO_ROOT, "config.local.toml");
  if (existsSync(localTomlPath)) {
    try {
      const parsed = Bun.TOML.parse(readFileSync(localTomlPath, "utf8"));
      const val = (sec, key) => {
        const node = parsed?.[sec]?.[key];
        return node && typeof node === "object" && "value" in node ? node.value : node;
      };
      for (const k of ["slug", "apex", "team", "account_id", "allowed_email_domain"]) {
        addTerm(terms, val("company", k));
      }
      const emails = val("company", "allowed_emails");
      if (Array.isArray(emails)) {
        for (const email of emails) {
          const domain = String(email).split("@")[1]?.toLowerCase() || "";
          if (domain && !ALLOWED_EMAIL_DOMAINS.has(domain)) addTerm(terms, email);
        }
      }
    } catch {}
  }

  // 3. Gitignored companies.local.json (if present locally)
  const localCompaniesPath = join(REPO_ROOT, "companies.local.json");
  if (existsSync(localCompaniesPath)) {
    try {
      const parsed = JSON.parse(readFileSync(localCompaniesPath, "utf8"));
      for (const c of parsed?.companies || []) {
        for (const k of ["slug", "apex", "team", "account_id", "keychain_service"]) {
          addTerm(terms, c?.[k]);
        }
      }
    } catch {}
  }

  return [...terms];
}

function buildRules(dynamicTerms) {
  const rules = [
    {
      id: "secret-private-key",
      category: "secret",
      regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
      message: "Private key material detected",
    },
    {
      id: "secret-api-token",
      category: "secret",
      regex: /\b(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{16,}|sk_test_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-ant-[A-Za-z0-9-]{16,})\b/,
      message: "Hardcoded API token / credential detected",
    },
    {
      id: "hardcoded-user-path",
      category: "system-path",
      regex: /(\/Users\/(?!\{user\}|<user>|\$USER)[A-Za-z0-9._-]+|\/home\/(?!\{user\}|<user>|\$USER)[A-Za-z0-9._-]+|C:\\Users\\(?!\{user\}|<user>)[A-Za-z0-9._-]+)/,
      message: "Hardcoded system-specific user path detected (use __HOME__, $HOME, or {user})",
    },
    {
      id: "pii-phone",
      category: "pii",
      regex: /\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/,
      message: "Possible phone number (PII) detected",
    },
  ];

  if (dynamicTerms.length > 0) {
    const escaped = dynamicTerms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
    rules.push({
      id: "company-specific-term",
      category: "project-specific",
      regex: new RegExp(`(${escaped})`, "i"),
      message: "Company/project-specific identifier detected in public template repo",
    });
  }

  return rules;
}

function getFiles(mode, targetRoot) {
  const args =
    mode === "all"
      ? ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
      : ["git", "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"];
  const r = sh(args, targetRoot);
  if (!r.ok) {
    emit("error", { check: "pre-commit-hygiene", mode, message: `Git file enumeration failed: ${args.join(" ")}` });
    process.exit(1);
  }
  return r.stdout.split("\0").filter(Boolean);
}

function isGitSubmodule(file, targetRoot) {
  const r = sh(["git", "ls-files", "--stage", "-z", "--", file], targetRoot);
  return r.ok && r.stdout.startsWith("160000 ");
}

function parseRootArg(argv) {
  const idx = argv.indexOf("--root");
  if (idx !== -1 && argv[idx + 1]) {
    return resolve(argv[idx + 1]);
  }
  return REPO_ROOT;
}

function checkEmails(line) {
  const matches = line.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || [];
  const bad = [];
  for (const email of matches) {
    const domain = email.split("@")[1]?.toLowerCase() || "";
    if (!ALLOWED_EMAIL_DOMAINS.has(domain)) bad.push(email);
  }
  return bad;
}

function main() {
  const mode = process.argv.includes("--all") ? "all" : "staged";
  const targetRoot = parseRootArg(process.argv);
  const files = getFiles(mode, targetRoot);
  const dynamicTerms = loadDynamicForbiddenTerms();
  const rules = buildRules(dynamicTerms);

  emit("start", {
    check: "pre-commit-hygiene",
    mode,
    root: targetRoot,
    fileCount: files.length,
    dynamicTermCount: dynamicTerms.length,
  });

  const violations = [];

  for (const file of files) {
    const absPath = join(targetRoot, file);
    if (mode === "all" && !existsSync(absPath)) continue;
    const base = basename(file);
    if (FORBIDDEN_FILENAMES.has(base) || base.startsWith(".env.") || FORBIDDEN_EXTS.some((ext) => base.endsWith(ext))) {
      const v = { file, line: 0, rule: "forbidden-secret-file", category: "secret", message: `Forbidden local/secret file: ${file}` };
      violations.push(v);
      emit("violation", v);
      continue;
    }

    let text;
    try {
      if (mode === "staged") {
        if (isGitSubmodule(file, targetRoot)) continue;
        // Read directly from the Git index blob (never working tree) to prevent TOCTOU bypasses.
        const blob = sh(["git", "show", `:${file}`], targetRoot);
        if (!blob.ok) {
          const v = {
            file,
            line: 0,
            rule: "unreadable-staged-blob",
            category: "integrity",
            message: `Failed to read staged Git blob for: ${file} (fail-closed)`,
          };
          violations.push(v);
          emit("violation", v);
          continue;
        }
        text = blob.stdout;
      } else {
        text = readFileSync(absPath, "utf8");
      }
    } catch (err) {
      if (mode === "all" && err?.code === "EISDIR") continue;
      const v = {
        file,
        line: 0,
        rule: "unreadable-file",
        category: "integrity",
        message: `Failed to read file ${file}: ${err?.message || err} (fail-closed)`,
      };
      violations.push(v);
      emit("violation", v);
      continue;
    }
    if (text.includes("\0")) {
      const v = {
        file,
        line: 0,
        rule: "nul-binary",
        category: "integrity",
        message: `NUL/binary content in ${file} (fail closed)`,
      };
      violations.push(v);
      emit("violation", v);
      continue;
    }

    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      for (const rule of rules) {
        const m = line.match(rule.regex);
        if (m) {
          const v = { file, line: i + 1, rule: rule.id, category: rule.category, match: m[0], message: rule.message };
          violations.push(v);
          emit("violation", v);
        }
      }
      const badEmails = checkEmails(line);
      for (const email of badEmails) {
        const v = { file, line: i + 1, rule: "pii-email", category: "pii", match: email, message: "Non-example email address (PII) detected" };
        violations.push(v);
        emit("violation", v);
      }
    }
  }

  emit("done", { mode, scanned: files.length, violations: violations.length, passed: violations.length === 0 });
  if (violations.length > 0) process.exit(1);
}

main();
