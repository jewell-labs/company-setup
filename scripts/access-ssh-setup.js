#!/usr/bin/env bun
/**
 * Standalone CLI for Cloudflare Access SSH (+ optional oMLX) provisioning and verification.
 *
 * Emits typed NDJSON events (`start`, `step`, `check`, `error`, `done`) per `.agents/rules/00-core.md`
 * by default (pass `--format text` for human-readable output).
 *
 * All core Cloudflare control-plane logic lives in `scripts/lib/cloudflare-access.js`.
 */

import { userInfo } from "node:os";
import {
  CF_SLUG_RE,
  DEFAULT_CLIENT_ALIVE_COUNT_MAX,
  DEFAULT_CLIENT_ALIVE_INTERVAL,
  DEFAULT_TUNNEL_PROTOCOL,
  HEX_OR_ID_RE,
  PORT_RE,
  formatProvisionSummaryText,
  keychainToken,
  normalizeKeepaliveInt,
  normalizeTunnelProtocol,
  provisionCloudflareAccess,
  verifyCloudflareAccess,
} from "./lib/cloudflare-access.js";

let OUTPUT_FORMAT = "ndjson";

function emit(type, data = {}) {
  if (OUTPUT_FORMAT === "ndjson") {
    process.stdout.write(JSON.stringify({ type, ts: new Date().toISOString(), ...data }) + "\n");
  }
}

function failExit(msg) {
  emit("error", { message: msg });
  if (OUTPUT_FORMAT !== "ndjson") console.error(msg);
  process.exit(1);
}

function need(name) {
  const value = (process.env[name] || "").trim();
  if (!value) failExit(`missing environment variable ${name}`);
  return value;
}

function validatePattern(name, value, pattern, desc) {
  if (!pattern.test(value)) failExit(`invalid ${name} '${value}': expected ${desc}`);
  return value;
}

function validatePort(portStr) {
  validatePattern("OMLX_PORT", portStr, PORT_RE, "integer port 1-65535");
  const port = Number(portStr);
  if (!(port >= 1 && port <= 65535)) failExit(`invalid OMLX_PORT '${portStr}': out of range 1-65535`);
  return String(port);
}

function parseCliArgs(argv = process.argv.slice(2)) {
  const opts = { verifyOnly: false, format: "ndjson" };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--verify-only") opts.verifyOnly = true;
    else if (a === "--format") opts.format = argv[++i] || "ndjson";
    else if (a === "--text" || a === "--human") opts.format = "text";
    else if (a === "--help" || a === "-h") {
      console.log("Usage: bun scripts/access-ssh-setup.js [--verify-only] [--format ndjson|text]");
      process.exit(0);
    }
  }
  return opts;
}

async function main() {
  const args = parseCliArgs();
  OUTPUT_FORMAT = args.format === "text" ? "text" : "ndjson";
  const verifyOnly = args.verifyOnly || (process.env.VERIFY_ONLY || "").trim() === "1";

  const company = validatePattern("COMPANY", need("COMPANY"), CF_SLUG_RE, "alphanumeric/._- slug");
  const apex = validatePattern("APEX", need("APEX"), CF_SLUG_RE, "domain name");
  const account = validatePattern("ACCOUNT_ID", need("ACCOUNT_ID"), HEX_OR_ID_RE, "Cloudflare account ID");
  const host = validatePattern("HOST", need("HOST"), CF_SLUG_RE, "hostname label");
  const omlxHost = (process.env.OMLX_HOST || "").trim();
  if (omlxHost) validatePattern("OMLX_HOST", omlxHost, CF_SLUG_RE, "subdomain label");
  const omlxPort = validatePort((process.env.OMLX_PORT || "8000").trim() || "8000");

  emit("start", {
    tool: "access-ssh-setup",
    mode: verifyOnly ? "verify" : "provision",
    company,
    apex,
    host,
    omlxHost: omlxHost || null,
    omlxPort: Number(omlxPort),
  });

  try {
    const sshUser = (process.env.SSH_USER || "").trim() || userInfo().username;
    const token = keychainToken(company, sshUser);

    if (verifyOnly) {
      const emailList = (process.env.EMAILS || "").split(",").map((p) => p.trim()).filter(Boolean);
      const failures = await verifyCloudflareAccess({
        token,
        account,
        apex,
        host,
        omlxHost,
        omlxPort,
        emails: emailList,
        onCheck(level, message) {
          emit("check", { level, message });
          if (OUTPUT_FORMAT !== "ndjson") console.log(`  [${level}] ${message}`);
        },
      });
      emit("done", { mode: "verify", ok: failures === 0, failures });
      process.exit(failures ? 1 : 0);
    }

    const team = validatePattern("TEAM", need("TEAM"), CF_SLUG_RE, "Zero Trust team slug");
    const emails = need("EMAILS").split(",").map((p) => p.trim()).filter(Boolean);
    if (emails.length === 0) failExit("EMAILS is empty");
    const emailDomain = (process.env.EMAIL_DOMAIN || "").trim();
    if (emailDomain) validatePattern("EMAIL_DOMAIN", emailDomain, CF_SLUG_RE, "email domain");
    validatePattern("SSH_USER", sshUser, CF_SLUG_RE, "username");
    const skipLaunchAgent = (process.env.SKIP_LAUNCHAGENT || "").trim() === "1";
    const tunnelProtocol = normalizeTunnelProtocol((process.env.TUNNEL_PROTOCOL || DEFAULT_TUNNEL_PROTOCOL).trim());
    const clientAliveInterval = normalizeKeepaliveInt("CLIENT_ALIVE_INTERVAL", (process.env.CLIENT_ALIVE_INTERVAL || "").trim(), DEFAULT_CLIENT_ALIVE_INTERVAL);
    const clientAliveCountMax = normalizeKeepaliveInt("CLIENT_ALIVE_COUNT_MAX", (process.env.CLIENT_ALIVE_COUNT_MAX || "").trim(), DEFAULT_CLIENT_ALIVE_COUNT_MAX);

    const result = await provisionCloudflareAccess({
      token,
      company,
      apex,
      account,
      host,
      team,
      emails,
      emailDomain,
      sshUser,
      omlxHost,
      omlxPort,
      tunnelProtocol,
      clientAliveInterval,
      clientAliveCountMax,
      skipLaunchAgent,
      onStep(step, data) {
        emit("step", { step, ...data });
      },
    });

    if (OUTPUT_FORMAT === "text") {
      console.log(formatProvisionSummaryText({ ...result, host, sshUser }));
    } else {
      emit("done", { mode: "provision", ok: true, summary: result.summary });
    }
  } catch (err) {
    failExit(err?.message || String(err));
  }
}

await main();
