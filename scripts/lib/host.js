/**
 * Always-on macOS host provisioning (`host` mode) and read-only verification (`verify --role host`).
 * Calls Cloudflare control-plane logic directly in-process via `scripts/lib/cloudflare-access.js`.
 */

import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { userInfo } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import {
  WORK_DIR,
  checkFail,
  checkPass,
  checkSkip,
  checkWarn,
  computeWiredMb,
  daemonState,
  defaultLocalHost,
  die,
  ensureBrewPkg,
  ensureValue,
  fetchAsset,
  reloadDaemonIfNeeded,
  resolveCfToken,
  say,
  section,
  sh,
  sha256Files,
  userHomeDir,
  userPrimaryGroup,
  validateSlug,
  validateUint,
  writeFileAtomic,
  writeIfChanged,
} from "./common.js";
import {
  assertNoSymlinkPath,
  ensureSafeDir,
  unlinkRegularFileNoFollow,
  writeFileAtomicNoFollow,
} from "./safe-fs.js";
import {
  DEFAULT_CLIENT_ALIVE_COUNT_MAX,
  DEFAULT_CLIENT_ALIVE_INTERVAL,
  DEFAULT_SERVER_ALIVE_COUNT_MAX,
  DEFAULT_SERVER_ALIVE_INTERVAL,
  DEFAULT_TUNNEL_PROTOCOL,
  checkEdgeAccess,
  formatProvisionSummaryText,
  keychainToken,
  normalizeKeepaliveInt,
  normalizeTunnelProtocol,
  provisionCloudflareAccess,
  verifyCloudflareAccess,
} from "./cloudflare-access.js";
import { installGrokConfig, verifyGrokConfig } from "./grok.js";
import { updateAllPinnedPackages } from "./versions.js";
import { configureSshClientPeer, installTmuxConfig } from "./client.js";

export async function verifyHost(cfg) {
  if (process.platform !== "darwin") die("host verification requires macOS.");
  const company = ensureValue(cfg.company, "Company slug", "", true, cfg.nonInteractive);
  const apex = ensureValue(cfg.apex, "Apex DNS zone", `${company}.com`, true, cfg.nonInteractive);
  const hostName = cfg.host || defaultLocalHost();
  const sshUser = cfg.user || userInfo().username;
  const wiredMb = cfg.wiredMb > 0 ? cfg.wiredMb : computeWiredMb();
  const home = userHomeDir(sshUser);
  const sshFqdn = `${hostName}.${apex}`;
  const omlxFqdn = `${cfg.omlxHost}.${apex}`;
  const omlxBinPresent = existsSync(join(home, ".omlx", "bin", "omlx"));

  section("1. Power, FileVault & GPU Wired Memory");
  const fv = sh(["fdesetup", "status"]);
  if (fv.stdout.includes("FileVault is Off")) checkPass("FileVault is Off (unattended reboot ready)");
  else checkWarn(`FileVault status: ${fv.stdout.trim()}`);

  const pm = sh(["pmset", "-g"]).stdout;
  for (const [k, want] of [["sleep", "0"], ["disksleep", "0"], ["standby", "0"], ["powernap", "0"], ["autorestart", "1"], ["womp", "1"], ["tcpkeepalive", "1"]]) {
    const m = pm.match(new RegExp(`^\\s*${k}\\s+([0-9]+)`, "m"));
    if (m && m[1] === want) checkPass(`pmset ${k}=${want}`);
    else checkFail(`pmset ${k}=${m?.[1] || "unset"} (expected ${want})`);
  }
  const sysctl = sh(["sysctl", "-n", "iogpu.wired_limit_mb"]).stdout.trim();
  if (sysctl === String(wiredMb)) checkPass(`sysctl iogpu.wired_limit_mb=${sysctl}`);
  else checkFail(`sysctl iogpu.wired_limit_mb=${sysctl || "unset"} (expected ${wiredMb})`);

  section("2. LaunchDaemons & LaunchAgents Hygiene");
  const ldFiles = readdirSync("/Library/LaunchDaemons");
  if (!ldFiles.some((f) => /\.bak/.test(f))) checkPass("No .bak* files in /Library/LaunchDaemons");
  else checkFail("Found .bak* files in /Library/LaunchDaemons");

  const oldAgent = join(home, "Library", "LaunchAgents", `com.${company}.${hostName}-ssh-tunnel.plist`);
  if (!existsSync(oldAgent)) checkPass("No duplicate per-user tunnel LaunchAgent");
  else checkFail(`Legacy per-user tunnel LaunchAgent still exists: ${oldAgent}`);

  const compPlists = ldFiles.filter((f) => f.startsWith(`com.${company}.`) && f.endsWith(".plist")).map((f) => `/Library/LaunchDaemons/${f}`);
  if (compPlists.length && sh(["plutil", "-lint", ...compPlists]).ok) checkPass(`plutil -lint passed on /Library/LaunchDaemons/com.${company}.*.plist`);
  else checkFail(`plutil -lint failed or no com.${company}.*.plist found`);

  const expectedDaemons = [`com.${company}.keepawake`, `com.${company}.iogpu-wired-limit`, "sh.portless.proxy", `com.${company}.${hostName}-tunnel`];
  if (cfg.omlxEnabled && omlxBinPresent) expectedDaemons.push(`com.${company}.omlx`);
  for (const label of expectedDaemons) {
    const info = daemonState(label);
    const state = (info.match(/state = ([^\n]+)/)?.[1] || "").trim();
    const exitCode = (info.match(/last exit code = ([^\n]+)/)?.[1] || "").trim();
    if (label.endsWith(".iogpu-wired-limit")) {
      if (exitCode === "0" || state === "running") checkPass(`LaunchDaemon ${label} loaded (oneshot exit=${exitCode || "0"})`);
      else checkFail(`LaunchDaemon ${label} not healthy (state=${state}, exit=${exitCode})`);
    } else if (state === "running") {
      checkPass(`LaunchDaemon ${label} running`);
    } else {
      checkFail(`LaunchDaemon ${label} not running (state=${state || "missing"})`);
    }
  }

  const wantProto = normalizeTunnelProtocol(cfg.tunnelProtocol ?? DEFAULT_TUNNEL_PROTOCOL);
  const tunnelRunnerPath = join(home, ".config", company, `${hostName}-ssh`, "run-tunnel.sh");
  if (existsSync(tunnelRunnerPath)) {
    const runnerBody = readFileSync(tunnelRunnerPath, "utf8");
    if (new RegExp(`--protocol\\s+['"]?${wantProto}['"]?(?:\\s|$)`).test(runnerBody)) {
      checkPass(`${tunnelRunnerPath} uses --protocol ${wantProto}`);
    } else {
      checkFail(`${tunnelRunnerPath} missing --protocol ${wantProto} (re-run host setup to update)`);
    }
  } else {
    checkFail(`${tunnelRunnerPath} missing`);
  }

  section("3. SSH Short-Lived Certificate Lockdown");
  const caPub = "/etc/ssh/cloudflare-access-ca.pub";
  const princ = `/etc/ssh/auth_principals/${sshUser}`;
  const dropin = "/etc/ssh/sshd_config.d/300-cloudflare-ssh-ca.conf";
  const wantAliveInt = normalizeKeepaliveInt("ClientAliveInterval", cfg.sshdClientAliveInterval, DEFAULT_CLIENT_ALIVE_INTERVAL);
  const wantAliveMax = normalizeKeepaliveInt("ClientAliveCountMax", cfg.sshdClientAliveCountMax, DEFAULT_CLIENT_ALIVE_COUNT_MAX);
  if (existsSync(caPub) && statSync(caPub).size > 0) checkPass(`${caPub} present`); else checkFail(`${caPub} missing`);
  if (existsSync(princ) && statSync(princ).size > 0) checkPass(`${princ} present`); else checkFail(`${princ} missing`);
  if (existsSync(dropin)) {
    const dt = readFileSync(dropin, "utf8");
    if (dt.includes("TrustedUserCAKeys /etc/ssh/cloudflare-access-ca.pub") && dt.includes("AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u") && dt.includes("AuthorizedKeysFile none")) {
      checkPass(`${dropin} enforces Cloudflare Access CA + AuthorizedKeysFile none`);
    } else {
      checkFail(`${dropin} missing required certs-only directives`);
    }
    if (
      new RegExp(`^\\s*ClientAliveInterval\\s+${wantAliveInt}\\s*$`, "m").test(dt) &&
      new RegExp(`^\\s*ClientAliveCountMax\\s+${wantAliveMax}\\s*$`, "m").test(dt)
    ) {
      checkPass(`${dropin} sets SSH keepalives (ClientAliveInterval ${wantAliveInt}, ClientAliveCountMax ${wantAliveMax})`);
    } else {
      checkFail(`${dropin} missing SSH keepalives (expected ClientAliveInterval ${wantAliveInt}, ClientAliveCountMax ${wantAliveMax})`);
    }
  } else checkFail(`${dropin} missing`);

  const authKeys = join(home, ".ssh", "authorized_keys");
  if (!existsSync(authKeys) || statSync(authKeys).size === 0) checkPass(`${authKeys} has no static keys`);
  else checkWarn(`${authKeys} still contains static keys`);

  if (cfg.withSudo || sh(["sudo", "-n", "true"]).ok) {
    // sshd -T keys are mixed-case on macOS (e.g. "TrustedUserCAKeys"); normalize once so every match is case-insensitive.
    const t = sh(["sudo", "sshd", "-T"]);
    const effective = t.stdout.toLowerCase();
    if (t.ok && effective.includes("trustedusercakeys /etc/ssh/cloudflare-access-ca.pub") && effective.includes("passwordauthentication no") && !effective.includes("authorizedkeysfile")) {
      checkPass("Live 'sudo sshd -T' confirms Cloudflare Access CA + PasswordAuthentication no + AuthorizedKeysFile none");
    } else {
      checkFail("Live 'sudo sshd -T' did not match expected certs-only config");
    }
    if (
      t.ok &&
      new RegExp(`^clientaliveinterval\\s+${wantAliveInt}\\s*$`, "m").test(effective) &&
      new RegExp(`^clientalivecountmax\\s+${wantAliveMax}\\s*$`, "m").test(effective)
    ) {
      checkPass(`Live 'sudo sshd -T' confirms ClientAliveInterval ${wantAliveInt} + ClientAliveCountMax ${wantAliveMax}`);
    } else {
      checkFail(`Live 'sudo sshd -T' missing expected keepalives (ClientAliveInterval ${wantAliveInt}, ClientAliveCountMax ${wantAliveMax})`);
    }
  } else {
    checkSkip("Live 'sudo sshd -T' check (pass --with-sudo or run with active sudo session to include)");
  }

  const tmuxConf = join(home, ".tmux.conf");
  const tmuxText = existsSync(tmuxConf) ? readFileSync(tmuxConf, "utf8") : "";
  if (tmuxText.includes("# >>> company-setup:tmux >>>") && tmuxText.includes("# <<< company-setup:tmux <<<")) {
    checkPass(`${tmuxConf} configured for persistent tmux SSH sessions`);
  } else {
    checkFail(`${tmuxConf} missing managed company-setup:tmux block (re-run host setup)`);
  }

  section("4. portless & oMLX Local Health");
  const doc = sh(["portless", "doctor"]);
  if (doc.ok && /0 failure/.test(doc.stdout + doc.stderr)) checkPass("portless doctor: 0 failures");
  else checkWarn("portless doctor reported issues or is not installed");

  if (cfg.omlxEnabled && omlxBinPresent) {
    try {
      const r = await fetch(`http://127.0.0.1:${cfg.omlxPort}/health`, { signal: AbortSignal.timeout(5000) });
      const txt = await r.text();
      if (r.ok && txt.includes("healthy")) checkPass(`oMLX loopback http://127.0.0.1:${cfg.omlxPort}/health healthy`);
      else checkFail(`oMLX loopback unhealthy (HTTP ${r.status})`);
    } catch (e) {
      checkFail(`oMLX loopback unreachable (${e.message})`);
    }

    const settingsPath = join(home, ".omlx", "settings.json");
    if (existsSync(settingsPath)) {
      const s = JSON.parse(readFileSync(settingsPath, "utf8"));
      if (s?.server?.host === "127.0.0.1" && s?.server?.port === cfg.omlxPort && s?.auth?.allow_unauthenticated_inference === true && s?.auth?.api_key) {
        checkPass("~/.omlx/settings.json enforces loopback bind + Cloudflare Access auth front");
      } else {
        checkFail("~/.omlx/settings.json does not match loopback + CF Access settings");
      }
    } else checkFail("~/.omlx/settings.json missing");
  }

  section("5. Cloudflare DNS, Access Edge & Control Plane");
  await checkEdgeAccess(sshFqdn, "Edge");
  if (cfg.omlxEnabled) await checkEdgeAccess(omlxFqdn, "Edge");

  let cfToken = cfg.cfToken || (process.env.CF_API_TOKEN || "").trim();
  if (!cfToken) {
    try { cfToken = keychainToken(company, sshUser); } catch {}
  }

  if (cfg.accountId && cfToken) {
    const reporters = { PASS: checkPass, WARN: checkWarn, SKIP: checkSkip, FAIL: checkFail };
    await verifyCloudflareAccess({
      token: cfToken,
      account: cfg.accountId,
      apex,
      host: hostName,
      omlxHost: cfg.omlxEnabled ? cfg.omlxHost : "",
      omlxPort: String(cfg.omlxPort),
      emails: Array.isArray(cfg.emails) ? cfg.emails : String(cfg.emails || "").split(",").map((e) => e.trim()).filter(Boolean),
      onCheck(level, message) {
        (reporters[level] || checkFail)(message);
      },
    });
  } else {
    checkSkip(`Cloudflare API control-plane check (pass --account-id with unlocked Keychain '${company}-cf-admin' or CF_API_TOKEN to include)`);
  }

  section("6. Deterministic Grok Build & oMLX MCP");
  verifyGrokConfig(home, cfg.omlxPort);
}

export async function runHostSetup(cfg) {
  if (process.platform !== "darwin") die("host setup is designed for macOS (Darwin).");

  section("Collecting host configuration");
  const company = ensureValue(cfg.company, "Company slug (e.g. acme)", "", true, cfg.nonInteractive);
  const apex = ensureValue(cfg.apex, "Apex DNS zone (e.g. acme.com)", `${company}.com`, true, cfg.nonInteractive);
  const accountId = ensureValue(cfg.accountId, "Cloudflare account ID", "", true, cfg.nonInteractive);
  const hostName = ensureValue(cfg.host, "Host short name (used in ssh <host>)", defaultLocalHost(), true, cfg.nonInteractive);
  const sshUser = ensureValue(cfg.user, "Local macOS service user", userInfo().username, true, cfg.nonInteractive);
  const sshGroup = ensureValue(cfg.group, `Primary group for ${sshUser}`, userPrimaryGroup(sshUser), true, cfg.nonInteractive);
  const team = ensureValue(cfg.team, "Cloudflare Zero Trust team slug", company, true, cfg.nonInteractive);
  const emails = ensureValue(cfg.emails, "Allowed Access emails (comma-separated)", "", true, cfg.nonInteractive);
  const emailDomain = cfg.emailDomain || apex;
  const wiredMb = cfg.wiredMb > 0 ? cfg.wiredMb : computeWiredMb();

  validateSlug("company", company);
  validateSlug("apex", apex);
  validateSlug("account-id", accountId);
  validateSlug("host", hostName);
  validateSlug("user", sshUser);
  validateSlug("group", sshGroup);
  validateSlug("team", team);
  validateSlug("email-domain", emailDomain);
  validateUint("omlx-port", cfg.omlxPort);
  validateUint("wired-mb", wiredMb);
  if (cfg.omlxEnabled) validateSlug("omlx-host", cfg.omlxHost);

  const home = userHomeDir(sshUser);

  section("Checking prerequisites (Homebrew, cloudflared, portless, tmux)");
  ensureBrewPkg("cloudflared", "cloudflared");
  ensureBrewPkg("portless", "portless");
  ensureBrewPkg("tmux", "tmux");
  installTmuxConfig(home);

  section(`Checking Cloudflare API token in Keychain ('${company}-cf-admin')`);
  const token = resolveCfToken(company, cfg.nonInteractive);

  section("Provisioning Cloudflare Tunnel, DNS, Access apps, and SSH CA");
  const tunnelDir = join(home, ".config", company, `${hostName}-ssh`);
  const tunnelRunner = join(tunnelDir, "run-tunnel.sh");
  const tunnelHashBefore = sha256Files([tunnelRunner, join(tunnelDir, "tunnel.token")]);

  const sshCaStageDir = join(WORK_DIR, "ssh-ca");
  let caInstallerPath = "";
  try {
    const result = await provisionCloudflareAccess({
      token,
      company,
      apex,
      account: accountId,
      host: hostName,
      team,
      emails,
      emailDomain,
      sshUser,
      omlxHost: cfg.omlxEnabled ? cfg.omlxHost : "",
      omlxPort: String(cfg.omlxPort),
      tunnelProtocol: normalizeTunnelProtocol(cfg.tunnelProtocol ?? DEFAULT_TUNNEL_PROTOCOL),
      clientAliveInterval: normalizeKeepaliveInt("ClientAliveInterval", cfg.sshdClientAliveInterval, DEFAULT_CLIENT_ALIVE_INTERVAL),
      clientAliveCountMax: normalizeKeepaliveInt("ClientAliveCountMax", cfg.sshdClientAliveCountMax, DEFAULT_CLIENT_ALIVE_COUNT_MAX),
      skipLaunchAgent: true,
      stageDir: sshCaStageDir,
    });
    caInstallerPath = result.summary.ssh_ca.installer;
    say(formatProvisionSummaryText({
      ...result,
      host: hostName,
      sshUser,
      serverAliveInterval: cfg.serverAliveInterval ?? DEFAULT_SERVER_ALIVE_INTERVAL,
      serverAliveCountMax: cfg.serverAliveCountMax ?? DEFAULT_SERVER_ALIVE_COUNT_MAX,
    }));
  } catch (err) {
    die(`Cloudflare Tunnel / Access provisioning failed: ${err?.message || err}`);
  }

  const tunnelChanged = tunnelHashBefore !== sha256Files([tunnelRunner, join(tunnelDir, "tunnel.token")]);

  let omlxChanged = false;
  if (cfg.omlxEnabled) {
    section("Configuring local oMLX templates (~/.omlx)");
    for (const sub of ["bin", "models", "cache", "logs"]) {
      ensureSafeDir(home, join(home, ".omlx", sub));
    }

    const runTmpl = join(WORK_DIR, "run-omlx-serve.sh");
    if (!(await fetchAsset(".omlx/bin/run-omlx-serve.sh", runTmpl, cfg.repo, cfg.ref))) {
      die("Failed to fetch .omlx/bin/run-omlx-serve.sh");
    }
    const renderedRun = readFileSync(runTmpl, "utf8")
      .replaceAll("{user}", sshUser)
      .replaceAll("{omlx_host}", cfg.omlxHost)
      .replaceAll("{omlx_port}", String(cfg.omlxPort));
    const dstRun = join(home, ".omlx", "bin", "run-omlx-serve.sh");
    if (writeIfChanged(dstRun, renderedRun, 0o755, home)) {
      omlxChanged = true;
    }

    const dstSettings = join(home, ".omlx", "settings.json");
    if (!existsSync(dstSettings) || cfg.forceOmlxConfig) {
      const setTmpl = join(WORK_DIR, "settings.json");
      if (!(await fetchAsset(".omlx/settings.json", setTmpl, cfg.repo, cfg.ref))) {
        die("Failed to fetch .omlx/settings.json");
      }
      let existingSecret = "";
      if (existsSync(dstSettings)) {
        try { existingSecret = JSON.parse(readFileSync(dstSettings, "utf8"))?.auth?.secret_key || ""; } catch {}
      }
      const secretKey = existingSecret || randomBytes(32).toString("hex");
      const rawSettings = readFileSync(setTmpl, "utf8")
        .replaceAll("/Users/{user}", home)
        .replaceAll("{user}", sshUser)
        .replaceAll("{host}", hostName)
        .replaceAll("{apex}", apex)
        .replaceAll("{omlx_host}", cfg.omlxHost)
        .replaceAll("{random_64_hex}", secretKey);
      const parsed = JSON.parse(rawSettings);
      parsed.server = parsed.server || {};
      parsed.server.port = Number(cfg.omlxPort);
      writeFileAtomic(dstSettings, JSON.stringify(parsed, null, 2) + "\n", 0o600, home);
      omlxChanged = true;
      say(`Wrote ${dstSettings} (mode 600)`);
    } else {
      try {
        assertNoSymlinkPath(home, dstSettings);
        chmodSync(dstSettings, 0o600);
      } catch {}
      say(`Preserved existing ${dstSettings} (pass --force-omlx-config to overwrite).`);
    }

    const dstCatalog = join(home, ".omlx", "model-catalog.json");
    if (!existsSync(dstCatalog)) {
      const catTmpl = join(WORK_DIR, "model-catalog.json");
      if (!(await fetchAsset(".omlx/model-catalog.json", catTmpl, cfg.repo, cfg.ref))) {
        die("Failed to fetch .omlx/model-catalog.json");
      }
      const renderedCat = readFileSync(catTmpl, "utf8")
        .replaceAll("{apex}", apex)
        .replaceAll("{omlx_host}", cfg.omlxHost)
        .replaceAll("{omlx_port}", String(cfg.omlxPort));
      writeFileAtomicNoFollow(home, dstCatalog, Buffer.from(renderedCat, "utf8"), 0o644);
      say(`Installed ${dstCatalog}`);
    }
  }

  section("Staging system LaunchDaemons");
  const stage = join(WORK_DIR, "launchdaemons");
  mkdirSync(stage, { recursive: true });
  const stagedPlists = [];

  const stagePlist = (label, xmlBody, { force = false, oneshot = false } = {}) => {
    const path = join(stage, `${label}.plist`);
    writeFileSync(
      path,
      `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n<dict>\n  <key>Label</key><string>${label}</string>\n${xmlBody}\n</dict>\n</plist>\n`,
      "utf8"
    );
    stagedPlists.push({ path, label, force, oneshot });
  };

  stagePlist(
    `com.${company}.keepawake`,
    `  <key>ProgramArguments</key><array><string>/usr/bin/caffeinate</string><string>-dims</string></array>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><true/>`
  );

  if (process.arch === "arm64") {
    stagePlist(
      `com.${company}.iogpu-wired-limit`,
      `  <key>ProgramArguments</key><array><string>/usr/sbin/sysctl</string><string>-w</string><string>iogpu.wired_limit_mb=${wiredMb}</string></array>\n  <key>RunAtLoad</key><true/>`,
      { oneshot: true }
    );
  }

  stagePlist(
    `com.${company}.${hostName}-tunnel`,
    `  <key>UserName</key><string>${sshUser}</string>
  <key>GroupName</key><string>${sshGroup}</string>
  <key>ProgramArguments</key><array><string>${tunnelRunner}</string></array>
  <key>EnvironmentVariables</key><dict><key>HOME</key><string>${home}</string><key>PATH</key><string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>StandardOutPath</key><string>${join(tunnelDir, "tunnel.log")}</string>
  <key>StandardErrorPath</key><string>${join(tunnelDir, "tunnel.log")}</string>`,
    { force: tunnelChanged }
  );

  let installOmlxDaemon = false;
  const omlxBin = join(home, ".omlx", "bin", "omlx");
  if (cfg.omlxEnabled && existsSync(omlxBin)) {
    installOmlxDaemon = true;
    stagePlist(
      `com.${company}.omlx`,
      `  <key>UserName</key><string>${sshUser}</string>
  <key>GroupName</key><string>${sshGroup}</string>
  <key>ProgramArguments</key><array><string>${join(home, ".omlx", "bin", "run-omlx-serve.sh")}</string></array>
  <key>EnvironmentVariables</key><dict><key>HOME</key><string>${home}</string><key>PATH</key><string>${join(home, ".omlx", "bin")}:${join(home, ".local", "bin")}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string><key>OMLX_SUPERVISED</key><string>launchd</string></dict>
  <key>WorkingDirectory</key><string>${join(home, ".omlx")}</string>
  <key>ProcessType</key><string>Interactive</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardOutPath</key><string>${join(home, ".omlx", "logs", "launchd.log")}</string>
  <key>StandardErrorPath</key><string>${join(home, ".omlx", "logs", "launchd.log")}</string>`,
      { force: omlxChanged }
    );
  } else if (cfg.omlxEnabled) {
    say(`NOTE: ${omlxBin} not found yet; skipping com.${company}.omlx LaunchDaemon until oMLX is installed.`);
  }

  const lint = sh(["plutil", "-lint", ...stagedPlists.map((p) => p.path)], { inherit: true });
  if (!lint.ok) die("plutil -lint failed on staged LaunchDaemons.");

  // Remove any superseded per-user tunnel LaunchAgent so two cloudflared instances never compete
  const oldAgent = join(home, "Library", "LaunchAgents", `com.${company}.${hostName}-ssh-tunnel.plist`);
  if (existsSync(oldAgent)) {
    const uid = typeof process.getuid === "function" ? process.getuid() : sh(["id", "-u"]).stdout.trim();
    sh(["launchctl", "bootout", `gui/${uid}/com.${company}.${hostName}-ssh-tunnel`]);
    unlinkRegularFileNoFollow(home, oldAgent);
    say(`Removed legacy user LaunchAgent ${oldAgent}`);
  }

  section("Applying system-level configuration (requires sudo once)");
  if (cfg.nonInteractive) {
    if (!sh(["sudo", "-n", "true"]).ok) die("Cached sudo credentials required in --non-interactive mode.");
  } else {
    if (!sh(["sudo", "-v"], { inherit: true }).ok) die("sudo authentication failed.");
  }

  const pm = sh([
    "sudo", "pmset", "-a",
    "sleep", "0", "disksleep", "0", "standby", "0", "powernap", "0", "displaysleep", "0",
    "autorestart", "1", "womp", "1", "tcpkeepalive", "1",
  ], { inherit: true });
  if (!pm.ok) die("pmset configuration failed.");

  const portlessPlist = "/Library/LaunchDaemons/sh.portless.proxy.plist";
  if (!existsSync(portlessPlist)) {
    sh(["sudo", "portless", "service", "install", "--https", "--port", "443"], { inherit: true });
    if (existsSync("/opt/homebrew/opt/node/bin/node") && existsSync(portlessPlist)) {
      const content = readFileSync(portlessPlist, "utf8");
      if (content.includes("/opt/homebrew/Cellar/node/")) {
        const patched = content.replace(/\/opt\/homebrew\/Cellar\/node\/[^/]+\/bin\/node/g, "/opt/homebrew/opt/node/bin/node");
        const tmpPortless = join(WORK_DIR, "sh.portless.proxy.plist");
        writeFileSync(tmpPortless, patched, "utf8");
        sh(["sudo", "install", "-o", "root", "-g", "wheel", "-m", "644", tmpPortless, portlessPlist], { inherit: true });
        sh(["sudo", "launchctl", "bootout", "system/sh.portless.proxy"]);
        await Bun.sleep(1000);
        sh(["sudo", "launchctl", "bootstrap", "system", portlessPlist], { inherit: true });
      }
    }
  }

  if (!sh(["sudo", caInstallerPath], { inherit: true }).ok) {
    die("install-ssh-ca.sh failed.");
  }

  for (const item of stagedPlists) {
    reloadDaemonIfNeeded(item.path, item.label, item.force, item.oneshot);
  }

  const authKeys = join(home, ".ssh", "authorized_keys");
  if (!cfg.keepAuthorizedKeys && existsSync(authKeys) && statSync(authKeys).size > 0) {
    unlinkRegularFileNoFollow(home, authKeys);
    writeFileAtomicNoFollow(home, authKeys, Buffer.alloc(0), 0o600);
    say(`Cleared static keys from ${authKeys} (short-lived Access certs only).`);
  }

  if (installOmlxDaemon) {
    sh(["portless", "alias", cfg.omlxHost, String(cfg.omlxPort), "--force"]);
    for (let i = 0; i < 15; i++) {
      try {
        const resp = await fetch(`http://127.0.0.1:${cfg.omlxPort}/health`, { signal: AbortSignal.timeout(3000) });
        if (resp.ok && (await resp.text()).includes('"healthy"')) break;
      } catch {}
      await Bun.sleep(1000);
    }
  }

  updateAllPinnedPackages(home, "host", false);
  await installGrokConfig(home, { ...cfg, company, apex, team, host: hostName, user: sshUser });

  for (const p of cfg.peers) {
    const [pHost, pUser] = p.includes(":") ? p.split(":", 2) : [p, p];
    validateSlug("peer host", pHost);
    validateSlug("peer user", pUser);
    configureSshClientPeer(pHost, apex, pUser, team, false, cfg.omlxPort, cfg.controlPersist, {
      home,
      serverAliveInterval: cfg.serverAliveInterval,
      serverAliveCountMax: cfg.serverAliveCountMax,
      lanFallback: cfg.lanFallback,
      shellAlias: cfg.shellAlias,
      tmuxSession: cfg.tmuxSession,
    });
  }

  section("Running post-setup host verification");
  await verifyHost({
    ...cfg,
    company,
    apex,
    accountId,
    cfToken: token,
    host: hostName,
    user: sshUser,
    group: sshGroup,
    team,
    emails,
    emailDomain,
    wiredMb,
    withSudo: true,
  });
}
