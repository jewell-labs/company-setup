/**
 * `McpfsAccount` SQLite Durable Object — authoritative state & Hibernatable WS hub.
 *
 * Schema invariants (from spikes + 05-mcpfs.md + THREAT-MODEL.md):
 *   - `call_log`: standard ROWID (23.9% leaner than WITHOUT ROWID with secondary indexes),
 *     strictly metadata-only (zero payload or free-text error columns), 30-day DO Alarm prune.
 *   - `call_stats_hourly`: WITHOUT ROWID, inline-upserted on every call with 5 latency
 *     histogram buckets (`<=10`, `<=50`, `<=200`, `<=1000`, `>1000` ms) for sub-3ms queries.
 *   - `tool_catalog` & `app_registry`: atomic per-app staging with flat `<app>.<tool>` collision
 *     rejection and ANSI/control/bidi sanitization (`I12`).
 *   - `machine_sessions` & `oauth_codes`: SHA-256 token hashes only, strict refresh-token
 *     rotation revoking the entire machine family on reuse, 1-click revoke closing WS (`4401`).
 *   - `vault_credentials`: AES-GCM encrypted upstream tokens (`MCPFS_MASTER_KEY`).
 */

import { DurableObject } from "cloudflare:workers";
import {
  buildRedactionPatterns,
  decryptSecret,
  encryptSecret,
  generatePrefixedId,
  normalizeErrorClass,
  randomToken,
  resolveSafeEndpoint,
  sanitizeUntrustedText,
  scoreLinearQuery,
  sha256Hex,
  timingSafeEqualStr,
} from "./security.js";

const APP_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,47}$/;
const TOOL_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/;
const RETENTION_RAW_MS = 30 * 24 * 60 * 60 * 1000;
const RETENTION_HOURLY_MS = 365 * 24 * 60 * 60 * 1000;
const ALARM_INTERVAL_MS = 24 * 60 * 60 * 1000;

export class McpfsAccount extends DurableObject {
  #initialized = false;

  constructor(ctx, env) {
    super(ctx, env);
    this.#ensureSchema();
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  #ensureSchema() {
    if (this.#initialized) return;
    const sql = this.ctx.storage.sql;

    sql.exec(`
      CREATE TABLE IF NOT EXISTS meta (
        k TEXT PRIMARY KEY,
        v TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS app_registry (
        app TEXT PRIMARY KEY,
        manifest_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS tool_catalog (
        full_name TEXT PRIMARY KEY,
        app TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        mode TEXT NOT NULL,
        endpoint_url TEXT,
        bundled_source TEXT,
        description TEXT NOT NULL,
        input_schema_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_tool_catalog_app ON tool_catalog(app);

      CREATE TABLE IF NOT EXISTS machine_sessions (
        machine_id TEXT PRIMARY KEY,
        machine_name TEXT NOT NULL,
        email TEXT NOT NULL,
        access_hash TEXT NOT NULL,
        access_expires_at INTEGER NOT NULL,
        refresh_hash TEXT NOT NULL,
        prev_refresh_hash TEXT,
        refresh_expires_at INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        last_used_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_sessions_access ON machine_sessions(access_hash);
      CREATE INDEX IF NOT EXISTS idx_sessions_refresh ON machine_sessions(refresh_hash);

      CREATE TABLE IF NOT EXISTS refresh_token_history (
        token_hash TEXT PRIMARY KEY,
        machine_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS oauth_csrf (
        token_hash TEXT PRIMARY KEY,
        email TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS oauth_codes (
        code_hash TEXT PRIMARY KEY,
        email TEXT NOT NULL,
        client_id TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        machine_name TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        used INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS vault_credentials (
        app TEXT PRIMARY KEY,
        ciphertext TEXT NOT NULL,
        allowed_hosts_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS call_log (
        id TEXT PRIMARY KEY,
        request_id TEXT NOT NULL,
        ts INTEGER NOT NULL,
        machine_id TEXT NOT NULL,
        worker_id TEXT NOT NULL,
        repo TEXT NOT NULL,
        app TEXT NOT NULL,
        tool TEXT NOT NULL,
        source TEXT NOT NULL,
        status TEXT NOT NULL,
        error_class TEXT,
        duration_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_call_log_ts ON call_log(ts DESC);
      CREATE INDEX IF NOT EXISTS idx_call_log_machine_ts ON call_log(machine_id, ts DESC);
      CREATE INDEX IF NOT EXISTS idx_call_log_app_ts ON call_log(app, ts DESC);
      CREATE INDEX IF NOT EXISTS idx_call_log_status_ts ON call_log(status, ts DESC);

      CREATE TABLE IF NOT EXISTS call_stats_hourly (
        hour_bucket INTEGER NOT NULL,
        machine_id TEXT NOT NULL,
        app TEXT NOT NULL,
        tool TEXT NOT NULL,
        source TEXT NOT NULL,
        calls INTEGER NOT NULL DEFAULT 0,
        errors INTEGER NOT NULL DEFAULT 0,
        duration_sum INTEGER NOT NULL DEFAULT 0,
        b_le10 INTEGER NOT NULL DEFAULT 0,
        b_le50 INTEGER NOT NULL DEFAULT 0,
        b_le200 INTEGER NOT NULL DEFAULT 0,
        b_le1000 INTEGER NOT NULL DEFAULT 0,
        b_gt1000 INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (hour_bucket, machine_id, app, tool, source)
      ) WITHOUT ROWID;
    `);

    const ver = sql.exec("SELECT v FROM meta WHERE k = 'catalog_version'").toArray();
    if (ver.length === 0) {
      sql.exec("INSERT INTO meta (k, v) VALUES ('catalog_version', '1')");
    }
    this.#initialized = true;
    this.#ensureAlarmScheduled();
  }

  async #ensureAlarmScheduled() {
    try {
      const current = await this.ctx.storage.getAlarm();
      if (!current) {
        await this.ctx.storage.setAlarm(Date.now() + ALARM_INTERVAL_MS);
      }
    } catch {}
  }

  async alarm() {
    const sql = this.ctx.storage.sql;
    const now = Date.now();
    sql.exec("DELETE FROM call_log WHERE ts < ?", now - RETENTION_RAW_MS);
    sql.exec("DELETE FROM call_stats_hourly WHERE hour_bucket < ?", now - RETENTION_HOURLY_MS);
    sql.exec("DELETE FROM oauth_csrf WHERE expires_at < ?", now);
    sql.exec("DELETE FROM oauth_codes WHERE expires_at < ?", now);
    sql.exec("DELETE FROM refresh_token_history WHERE expires_at < ?", now);
    await this.ctx.storage.setAlarm(now + ALARM_INTERVAL_MS);
  }

  #bumpCatalogVersion() {
    const sql = this.ctx.storage.sql;
    const row = sql.exec("SELECT v FROM meta WHERE k = 'catalog_version'").one();
    const next = (Number(row?.v) || 1) + 1;
    sql.exec("INSERT OR REPLACE INTO meta (k, v) VALUES ('catalog_version', ?)", String(next));
    return next;
  }

  getCatalogVersion() {
    const row = this.ctx.storage.sql.exec("SELECT v FROM meta WHERE k = 'catalog_version'").one();
    return Number(row?.v) || 1;
  }

  // ---------------------------------------------------------------------------
  // OAuth 2.1 State & Machine Sessions
  // ---------------------------------------------------------------------------

  async createConsentCsrf(email) {
    const raw = randomToken(24);
    const hash = await sha256Hex(raw);
    this.ctx.storage.sql.exec(
      "INSERT INTO oauth_csrf (token_hash, email, expires_at) VALUES (?, ?, ?)",
      hash,
      String(email).toLowerCase(),
      Date.now() + 10 * 60 * 1000
    );
    return raw;
  }

  async issueAuthCode({ email, csrfToken, clientId, redirectUri, codeChallenge, machineName }) {
    const sql = this.ctx.storage.sql;
    const csrfHash = await sha256Hex(csrfToken);
    const rows = sql
      .exec("SELECT email, expires_at FROM oauth_csrf WHERE token_hash = ?", csrfHash)
      .toArray();
    if (rows.length === 0) return { ok: false, error: "Invalid or expired CSRF token" };
    sql.exec("DELETE FROM oauth_csrf WHERE token_hash = ?", csrfHash);
    if (rows[0].expires_at < Date.now() || !timingSafeEqualStr(rows[0].email, String(email).toLowerCase())) {
      return { ok: false, error: "CSRF token expired or email mismatch" };
    }

    const code = randomToken(32);
    const codeHash = await sha256Hex(code);
    sql.exec(
      `INSERT INTO oauth_codes (code_hash, email, client_id, redirect_uri, code_challenge, machine_name, expires_at, used)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
      codeHash,
      String(email).toLowerCase(),
      sanitizeUntrustedText(clientId, 64),
      String(redirectUri),
      String(codeChallenge),
      sanitizeUntrustedText(machineName, 64),
      Date.now() + 5 * 60 * 1000
    );
    return { ok: true, code };
  }

  async exchangeAuthCode({ code, redirectUri, computedChallenge, accessTtlSecs, refreshTtlSecs }) {
    const sql = this.ctx.storage.sql;
    const codeHash = await sha256Hex(code);
    const rows = sql.exec("SELECT * FROM oauth_codes WHERE code_hash = ?", codeHash).toArray();
    if (rows.length === 0) return { ok: false, error: "Unknown authorization code" };
    const row = rows[0];

    // Single-use code: mark used immediately
    sql.exec("DELETE FROM oauth_codes WHERE code_hash = ?", codeHash);

    if (row.used || row.expires_at < Date.now()) {
      return { ok: false, error: "Authorization code expired or already used" };
    }
    if (!timingSafeEqualStr(row.redirect_uri, redirectUri)) {
      return { ok: false, error: "redirect_uri mismatch" };
    }
    if (!timingSafeEqualStr(row.code_challenge, computedChallenge)) {
      return { ok: false, error: "PKCE code_verifier mismatch" };
    }

    const now = Date.now();
    const machineId = generatePrefixedId("mch", 16);
    const accessToken = `mcpfs_at_${randomToken(32)}`;
    const refreshToken = `mcpfs_rt_${randomToken(32)}`;
    const accessHash = await sha256Hex(accessToken);
    const refreshHash = await sha256Hex(refreshToken);

    sql.exec(
      `INSERT INTO machine_sessions
       (machine_id, machine_name, email, access_hash, access_expires_at, refresh_hash, prev_refresh_hash, refresh_expires_at, revoked, created_at, last_used_at)
       VALUES (?, ?, ?, ?, ?, ?, NULL, ?, 0, ?, ?)`,
      machineId,
      row.machine_name,
      row.email,
      accessHash,
      now + accessTtlSecs * 1000,
      refreshHash,
      now + refreshTtlSecs * 1000,
      now,
      now
    );

    this.#broadcastEvent({ type: "session.created", machine_id: machineId, machine_name: row.machine_name, ts: now }, ["all"]);
    return { ok: true, machine_id: machineId, access_token: accessToken, refresh_token: refreshToken };
  }

  #isEmailAllowed(email) {
    const allowed = String(this.env?.ALLOWED_EMAILS || "")
      .split(",")
      .map((e) => e.trim().toLowerCase())
      .filter(Boolean);
    if (allowed.length === 0) return false;
    const clean = String(email || "").trim().toLowerCase();
    return Boolean(clean) && allowed.some((a) => timingSafeEqualStr(a, clean));
  }

  async rotateRefreshToken({ refreshToken, accessTtlSecs, refreshTtlSecs }) {
    const sql = this.ctx.storage.sql;
    // Compute all hashes BEFORE touching SQLite so the read + reuse check + CAS update
    // execute synchronously inside transactionSync with ZERO intervening awaits (prevents TOCTOU race).
    const hash = await sha256Hex(refreshToken);
    const newAccess = `mcpfs_at_${randomToken(32)}`;
    const newRefresh = `mcpfs_rt_${randomToken(32)}`;
    const newAccessHash = await sha256Hex(newAccess);
    const newRefreshHash = await sha256Hex(newRefresh);
    const now = Date.now();

    let revokedMachineId = null;
    let outcome = null;

    this.ctx.storage.transactionSync(() => {
      // Check reuse against BOTH historical rotated tokens AND prev_refresh_hash -> revoke ENTIRE family!
      const histReuse = sql
        .exec("SELECT machine_id FROM refresh_token_history WHERE token_hash = ?", hash)
        .toArray();
      const prevReuse =
        histReuse.length > 0
          ? histReuse
          : sql.exec("SELECT machine_id FROM machine_sessions WHERE prev_refresh_hash = ?", hash).toArray();
      if (prevReuse.length > 0) {
        revokedMachineId = prevReuse[0].machine_id;
        sql.exec("UPDATE machine_sessions SET revoked = 1 WHERE machine_id = ?", revokedMachineId);
        outcome = { ok: false, error: "Refresh token reuse detected; machine session family revoked" };
        return;
      }

      const rows = sql.exec("SELECT * FROM machine_sessions WHERE refresh_hash = ?", hash).toArray();
      if (rows.length === 0) {
        outcome = { ok: false, error: "Unknown refresh token" };
        return;
      }
      const session = rows[0];
      if (session.revoked || session.refresh_expires_at < now) {
        outcome = { ok: false, error: "Machine session revoked or refresh token expired" };
        return;
      }
      if (!this.#isEmailAllowed(session.email)) {
        revokedMachineId = session.machine_id;
        sql.exec("UPDATE machine_sessions SET revoked = 1 WHERE machine_id = ?", revokedMachineId);
        outcome = { ok: false, error: "Operator email is no longer in ALLOWED_EMAILS" };
        return;
      }

      const updated = sql
        .exec(
          `UPDATE machine_sessions
           SET access_hash = ?, access_expires_at = ?, prev_refresh_hash = refresh_hash,
               refresh_hash = ?, refresh_expires_at = ?, last_used_at = ?
           WHERE machine_id = ? AND refresh_hash = ? AND revoked = 0
           RETURNING machine_id`,
          newAccessHash,
          now + accessTtlSecs * 1000,
          newRefreshHash,
          now + refreshTtlSecs * 1000,
          now,
          session.machine_id,
          hash
        )
        .toArray();
      if (updated.length !== 1) {
        outcome = { ok: false, error: "Concurrent refresh conflict" };
        return;
      }

      sql.exec(
        "INSERT OR REPLACE INTO refresh_token_history (token_hash, machine_id, expires_at) VALUES (?, ?, ?)",
        hash,
        session.machine_id,
        Math.max(Number(session.refresh_expires_at) || 0, now + refreshTtlSecs * 1000)
      );

      outcome = { ok: true, machine_id: session.machine_id, access_token: newAccess, refresh_token: newRefresh };
    });

    if (revokedMachineId) {
      this.revokeMachine(revokedMachineId);
    }
    return outcome;
  }

  async verifyAccessToken(rawToken) {
    const tok = String(rawToken || "").trim();
    if (!tok.startsWith("mcpfs_at_")) return null;
    const hash = await sha256Hex(tok);
    const sql = this.ctx.storage.sql;
    const rows = sql.exec("SELECT * FROM machine_sessions WHERE access_hash = ?", hash).toArray();
    if (rows.length === 0) return null;
    const session = rows[0];
    const now = Date.now();
    if (session.revoked || session.access_expires_at < now) return null;
    if (!this.#isEmailAllowed(session.email)) {
      this.revokeMachine(session.machine_id);
      return null;
    }
    sql.exec("UPDATE machine_sessions SET last_used_at = ? WHERE machine_id = ?", now, session.machine_id);
    return {
      machine_id: session.machine_id,
      machine_name: session.machine_name,
      email: session.email,
    };
  }

  async revokeToken(rawToken) {
    const hash = await sha256Hex(String(rawToken || ""));
    const rows = this.ctx.storage.sql
      .exec(
        "SELECT machine_id FROM machine_sessions WHERE access_hash = ? OR refresh_hash = ? OR prev_refresh_hash = ?",
        hash,
        hash,
        hash
      )
      .toArray();
    for (const r of rows) this.revokeMachine(r.machine_id);
    return { ok: true, revoked: rows.length };
  }

  revokeMachine(machineId) {
    const mid = sanitizeUntrustedText(machineId, 64);
    this.ctx.storage.sql.exec("UPDATE machine_sessions SET revoked = 1 WHERE machine_id = ?", mid);
    // Immediately close any Hibernatable WebSockets belonging to this machine
    for (const ws of this.ctx.getWebSockets(`session:${mid}`)) {
      try { ws.close(4401, "Machine session revoked"); } catch {}
    }
    this.#broadcastEvent({ type: "session.revoked", machine_id: mid, ts: Date.now() }, ["all"]);
    return { ok: true, machine_id: mid };
  }

  listMachines() {
    return this.ctx.storage.sql
      .exec(
        `SELECT machine_id, machine_name, email, revoked, created_at, last_used_at, access_expires_at, refresh_expires_at
         FROM machine_sessions ORDER BY last_used_at DESC LIMIT 200`
      )
      .toArray();
  }

  // ---------------------------------------------------------------------------
  // Vault Credentials (AES-GCM encrypted upstream tokens)
  // ---------------------------------------------------------------------------

  async setAppCredential(app, secretValue, allowedHosts = []) {
    if (!APP_SLUG_RE.test(String(app || ""))) throw new Error("Invalid app slug");
    const hosts = Array.isArray(allowedHosts)
      ? allowedHosts.map((h) => String(h || "").trim().toLowerCase()).filter(Boolean)
      : [];
    if (hosts.length === 0) {
      throw new Error("allowedHosts must be a non-empty array of public hostnames");
    }
    const ciphertext = await encryptSecret(secretValue, this.env.MCPFS_MASTER_KEY);
    this.ctx.storage.sql.exec(
      `INSERT OR REPLACE INTO vault_credentials (app, ciphertext, allowed_hosts_json, updated_at)
       VALUES (?, ?, ?, ?)`,
      app,
      ciphertext,
      JSON.stringify(hosts),
      Date.now()
    );
    return { ok: true, app, allowed_hosts: hosts };
  }

  async getAppCredential(app) {
    const rows = this.ctx.storage.sql
      .exec("SELECT ciphertext, allowed_hosts_json FROM vault_credentials WHERE app = ?", app)
      .toArray();
    if (rows.length === 0) return null;
    const token = await decryptSecret(rows[0].ciphertext, this.env.MCPFS_MASTER_KEY);
    return {
      token,
      allowedHosts: JSON.parse(rows[0].allowed_hosts_json || "[]"),
    };
  }

  async getRedactionPatterns() {
    const rows = this.ctx.storage.sql.exec("SELECT ciphertext FROM vault_credentials").toArray();
    const secrets = [];
    if (this.env?.MCPFS_MASTER_KEY) {
      for (const r of rows) {
        try {
          secrets.push(await decryptSecret(r.ciphertext, this.env.MCPFS_MASTER_KEY));
        } catch {}
      }
    }
    return buildRedactionPatterns(secrets);
  }

  // ---------------------------------------------------------------------------
  // Child App Registry & Atomic Tool Catalog (`<app>.<tool>`)
  // ---------------------------------------------------------------------------

  syncApp({ app, manifest = {}, tools = [] }) {
    const cleanApp = String(app || "").trim().toLowerCase();
    if (!APP_SLUG_RE.test(cleanApp)) {
      return { ok: false, error: `Invalid app slug: '${cleanApp}' (expected /^[a-z0-9][a-z0-9-]{0,47}$/)` };
    }
    if (!Array.isArray(tools)) {
      return { ok: false, error: "tools must be an array" };
    }

    // Stage atomically before writing anything to SQLite
    const staged = [];
    const seen = new Set();
    for (const rawTool of tools) {
      const toolName = String(rawTool?.name || rawTool?.tool_name || "").trim();
      if (!TOOL_NAME_RE.test(toolName)) {
        return { ok: false, error: `Invalid tool name '${toolName}' in app '${cleanApp}'` };
      }
      const fullName = `${cleanApp}.${toolName}`;
      if (seen.has(fullName)) {
        return { ok: false, error: `Intra-app tool collision detected: '${fullName}'` };
      }
      seen.add(fullName);

      const mode = rawTool?.mode === "bundled-ts" ? "bundled-ts" : "remote-http";
      let endpointUrl = null;
      let bundledSource = null;

      if (mode === "remote-http") {
        try {
          endpointUrl = resolveSafeEndpoint(rawTool.endpoint_url || rawTool.url).href;
        } catch (err) {
          return { ok: false, error: `Tool '${fullName}' invalid remote-http URL: ${err.message}` };
        }
      } else {
        bundledSource = String(rawTool?.bundled_source || "");
        if (!bundledSource.trim() || new TextEncoder().encode(bundledSource).byteLength > 64 * 1024) {
          return { ok: false, error: `Tool '${fullName}' bundled-ts source missing or >64 KiB` };
        }
      }

      staged.push({
        full_name: fullName,
        app: cleanApp,
        tool_name: toolName,
        mode,
        endpoint_url: endpointUrl,
        bundled_source: bundledSource,
        description: sanitizeUntrustedText(rawTool?.description || "", 300),
        input_schema_json: JSON.stringify(rawTool?.inputSchema || rawTool?.input_schema || { type: "object", properties: {} }),
      });
    }

    const now = Date.now();
    const sql = this.ctx.storage.sql;
    this.ctx.storage.transactionSync(() => {
      sql.exec(
        "INSERT OR REPLACE INTO app_registry (app, manifest_json, updated_at) VALUES (?, ?, ?)",
        cleanApp,
        JSON.stringify(manifest),
        now
      );
      sql.exec("DELETE FROM tool_catalog WHERE app = ?", cleanApp);
      for (const item of staged) {
        sql.exec(
          `INSERT INTO tool_catalog
           (full_name, app, tool_name, mode, endpoint_url, bundled_source, description, input_schema_json, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          item.full_name,
          item.app,
          item.tool_name,
          item.mode,
          item.endpoint_url,
          item.bundled_source,
          item.description,
          item.input_schema_json,
          now
        );
      }
    });

    const catalogVersion = this.#bumpCatalogVersion();
    this.#broadcastEvent(
      { type: "catalog.changed", app: cleanApp, tool_count: staged.length, catalog_version: catalogVersion, ts: now },
      ["all", `app:${cleanApp}`]
    );
    return { ok: true, app: cleanApp, tool_count: staged.length, catalog_version: catalogVersion };
  }

  deleteApp(app) {
    const cleanApp = String(app || "").trim().toLowerCase();
    if (!APP_SLUG_RE.test(cleanApp)) {
      return { ok: false, error: `Invalid app slug: '${cleanApp}'` };
    }
    const now = Date.now();
    const sql = this.ctx.storage.sql;
    this.ctx.storage.transactionSync(() => {
      sql.exec("DELETE FROM tool_catalog WHERE app = ?", cleanApp);
      sql.exec("DELETE FROM app_registry WHERE app = ?", cleanApp);
      sql.exec("DELETE FROM vault_credentials WHERE app = ?", cleanApp);
    });
    const catalogVersion = this.#bumpCatalogVersion();
    this.#broadcastEvent(
      { type: "catalog.changed", app: cleanApp, deleted: true, tool_count: 0, catalog_version: catalogVersion, ts: now },
      ["all", `app:${cleanApp}`]
    );
    return { ok: true, app: cleanApp, deleted: true, catalog_version: catalogVersion };
  }

  listApps() {
    const apps = this.ctx.storage.sql
      .exec(
        `SELECT a.app, a.updated_at, COUNT(t.full_name) AS tool_count
         FROM app_registry a
         LEFT JOIN tool_catalog t ON t.app = a.app
         GROUP BY a.app
         ORDER BY a.app ASC`
      )
      .toArray();
    return { catalog_version: this.getCatalogVersion(), apps };
  }

  listAllToolsCompact() {
    return this.ctx.storage.sql
      .exec("SELECT full_name, app, tool_name, mode, description FROM tool_catalog ORDER BY full_name ASC")
      .toArray();
  }

  searchTools({ query = "", app = "", limit = 25 } = {}) {
    const cleanApp = String(app || "").trim().toLowerCase();
    const maxLimit = Math.max(1, Math.min(100, Number(limit) || 25));
    const rows = cleanApp
      ? this.ctx.storage.sql
          .exec("SELECT full_name, app, tool_name, mode, description FROM tool_catalog WHERE app = ?", cleanApp)
          .toArray()
      : this.ctx.storage.sql
          .exec("SELECT full_name, app, tool_name, mode, description FROM tool_catalog")
          .toArray();

    const scored = [];
    for (const r of rows) {
      const score = scoreLinearQuery(query, [r.full_name, r.description, r.app]);
      if (score > 0) scored.push({ ...r, _score: score });
    }
    scored.sort((a, b) => b._score - a._score || a.full_name.localeCompare(b.full_name));
    return {
      catalog_version: this.getCatalogVersion(),
      total: scored.length,
      tools: scored.slice(0, maxLimit).map(({ _score, ...rest }) => rest),
    };
  }

  describeTool(fullName) {
    const rows = this.ctx.storage.sql
      .exec(
        "SELECT full_name, app, tool_name, mode, endpoint_url, bundled_source, description, input_schema_json, updated_at FROM tool_catalog WHERE full_name = ?",
        String(fullName || "").trim()
      )
      .toArray();
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      full_name: r.full_name,
      app: r.app,
      tool_name: r.tool_name,
      mode: r.mode,
      endpoint_url: r.endpoint_url,
      bundled_source: r.bundled_source,
      description: r.description,
      input_schema: JSON.parse(r.input_schema_json || "{}"),
      updated_at: r.updated_at,
    };
  }

  // ---------------------------------------------------------------------------
  // Metadata-Only Call Log, Inline Hourly Rollups & Live WS Fan-Out
  // ---------------------------------------------------------------------------

  recordCallsBatch(events = []) {
    if (!Array.isArray(events) || events.length === 0) return { ok: true, inserted: 0 };
    const capped = events.slice(0, 100);
    const sql = this.ctx.storage.sql;
    const written = [];

    const now = Date.now();
    const minTs = now - 24 * 3_600_000;
    const maxTs = now + 5 * 60_000;

    this.ctx.storage.transactionSync(() => {
      for (const ev of capped) {
        const id = generatePrefixedId("act", 22);
        const rawTs = Number(ev.ts);
        const ts = Number.isFinite(rawTs) && rawTs >= minTs && rawTs <= maxTs ? Math.round(rawTs) : now;
        const requestId = sanitizeUntrustedText(ev.request_id || "SYSTEM", 80);
        const machineId = sanitizeUntrustedText(ev.machine_id || "unknown", 64);
        const workerId = sanitizeUntrustedText(ev.worker_id || "main", 64);
        const repo = sanitizeUntrustedText(ev.repo || "unknown", 128);
        const app = sanitizeUntrustedText(ev.app || "mcpfs", 64);
        const tool = sanitizeUntrustedText(ev.tool || "unknown", 64);
        const source = ev.source === "local" ? "local" : "remote";
        const status = ev.status === "error" ? "error" : "ok";
        const errorClass = status === "error" ? normalizeErrorClass(ev.error_class) : null;
        const durationMs = Math.max(0, Math.min(3_600_000, Math.round(Number(ev.duration_ms) || 0)));

        sql.exec(
          `INSERT INTO call_log
           (id, request_id, ts, machine_id, worker_id, repo, app, tool, source, status, error_class, duration_ms)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          id,
          requestId,
          ts,
          machineId,
          workerId,
          repo,
          app,
          tool,
          source,
          status,
          errorClass,
          durationMs
        );

        const hourBucket = Math.floor(ts / 3_600_000) * 3_600_000;
        const isErr = status === "error" ? 1 : 0;
        const le10 = durationMs <= 10 ? 1 : 0;
        const le50 = durationMs > 10 && durationMs <= 50 ? 1 : 0;
        const le200 = durationMs > 50 && durationMs <= 200 ? 1 : 0;
        const le1000 = durationMs > 200 && durationMs <= 1000 ? 1 : 0;
        const gt1000 = durationMs > 1000 ? 1 : 0;

        sql.exec(
          `INSERT INTO call_stats_hourly
           (hour_bucket, machine_id, app, tool, source, calls, errors, duration_sum, b_le10, b_le50, b_le200, b_le1000, b_gt1000)
           VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT (hour_bucket, machine_id, app, tool, source) DO UPDATE SET
             calls = calls + 1,
             errors = errors + excluded.errors,
             duration_sum = duration_sum + excluded.duration_sum,
             b_le10 = b_le10 + excluded.b_le10,
             b_le50 = b_le50 + excluded.b_le50,
             b_le200 = b_le200 + excluded.b_le200,
             b_le1000 = b_le1000 + excluded.b_le1000,
             b_gt1000 = b_gt1000 + excluded.b_gt1000`,
          hourBucket,
          machineId,
          app,
          tool,
          source,
          isErr,
          durationMs,
          le10,
          le50,
          le200,
          le1000,
          gt1000
        );

        written.push({
          id,
          request_id: requestId,
          ts,
          machine_id: machineId,
          worker_id: workerId,
          repo,
          app,
          tool,
          source,
          status,
          error_class: errorClass,
          duration_ms: durationMs,
        });
      }
    });

    for (const row of written) {
      const tags = ["all", `app:${row.app}`, `machine:${row.machine_id}`];
      if (row.status === "error") tags.push("status:error");
      this.#broadcastEvent({ type: "call.recorded", call: row }, tags);
    }

    return { ok: true, inserted: written.length };
  }

  getActivity({ machine = "", app = "", status = "", limit = 100 } = {}) {
    const clauses = [];
    const params = [];
    if (machine) { clauses.push("machine_id = ?"); params.push(sanitizeUntrustedText(machine, 64)); }
    if (app) { clauses.push("app = ?"); params.push(sanitizeUntrustedText(app, 64)); }
    if (status === "ok" || status === "error") { clauses.push("status = ?"); params.push(status); }
    const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
    const cap = Math.max(1, Math.min(200, Number(limit) || 100));
    const rows = this.ctx.storage.sql
      .exec(`SELECT * FROM call_log ${where} ORDER BY ts DESC LIMIT ?`, ...params, cap)
      .toArray();
    return { calls: rows };
  }

  getStats({ windowHours = 24 } = {}) {
    const hours = Math.max(1, Math.min(24 * 365, Number(windowHours) || 24));
    const now = Date.now();
    const currentBucket = Math.floor(now / 3_600_000) * 3_600_000;
    const sinceBucket = Math.floor((now - hours * 3_600_000) / 3_600_000) * 3_600_000;
    const sql = this.ctx.storage.sql;

    const totals = sql
      .exec(
        `SELECT
           COALESCE(SUM(calls), 0) AS total_calls,
           COALESCE(SUM(errors), 0) AS total_errors,
           COALESCE(SUM(CASE WHEN source = 'local' THEN calls ELSE 0 END), 0) AS local_calls,
           COALESCE(SUM(CASE WHEN source = 'remote' THEN calls ELSE 0 END), 0) AS remote_calls,
           COALESCE(SUM(duration_sum), 0) AS duration_sum,
           COALESCE(SUM(b_le10), 0) AS b_le10,
           COALESCE(SUM(b_le50), 0) AS b_le50,
           COALESCE(SUM(b_le200), 0) AS b_le200,
           COALESCE(SUM(b_le1000), 0) AS b_le1000,
           COALESCE(SUM(b_gt1000), 0) AS b_gt1000
         FROM call_stats_hourly WHERE hour_bucket >= ? AND hour_bucket <= ?`,
        sinceBucket,
        currentBucket
      )
      .one();

    const byApp = sql
      .exec(
        `SELECT app, source, SUM(calls) AS calls, SUM(errors) AS errors, SUM(duration_sum) AS duration_sum
         FROM call_stats_hourly WHERE hour_bucket >= ? AND hour_bucket <= ?
         GROUP BY app, source ORDER BY calls DESC LIMIT 50`,
        sinceBucket,
        currentBucket
      )
      .toArray();

    const byMachine = sql
      .exec(
        `SELECT machine_id, SUM(calls) AS calls, SUM(errors) AS errors
         FROM call_stats_hourly WHERE hour_bucket >= ? AND hour_bucket <= ?
         GROUP BY machine_id ORDER BY calls DESC LIMIT 50`,
        sinceBucket,
        currentBucket
      )
      .toArray();

    const topTools = sql
      .exec(
        `SELECT app, tool, source, SUM(calls) AS calls, SUM(errors) AS errors, SUM(duration_sum) AS duration_sum
         FROM call_stats_hourly WHERE hour_bucket >= ? AND hour_bucket <= ?
         GROUP BY app, tool, source ORDER BY calls DESC LIMIT 25`,
        sinceBucket,
        currentBucket
      )
      .toArray();

    const estimatePercentile = (p) => {
      const total = Number(totals.total_calls) || 0;
      if (total === 0) return 0;
      const target = total * p;
      const buckets = [
        [totals.b_le10, 10],
        [totals.b_le50, 50],
        [totals.b_le200, 200],
        [totals.b_le1000, 1000],
        [totals.b_gt1000, 2000],
      ];
      let acc = 0;
      for (const [count, upper] of buckets) {
        acc += Number(count) || 0;
        if (acc >= target) return upper;
      }
      return 2000;
    };

    const totalCalls = Number(totals.total_calls) || 0;
    const totalErrors = Number(totals.total_errors) || 0;
    const localCalls = Number(totals.local_calls) || 0;

    return {
      window_hours: hours,
      total_calls: totalCalls,
      total_errors: totalErrors,
      error_rate: totalCalls > 0 ? Number((totalErrors / totalCalls).toFixed(4)) : 0,
      local_calls: localCalls,
      remote_calls: Number(totals.remote_calls) || 0,
      local_first_pct: totalCalls > 0 ? Number(((localCalls / totalCalls) * 100).toFixed(1)) : 0,
      avg_duration_ms: totalCalls > 0 ? Math.round((Number(totals.duration_sum) || 0) / totalCalls) : 0,
      p50_bucket_ms: estimatePercentile(0.5),
      p95_bucket_ms: estimatePercentile(0.95),
      buckets: {
        le10: Number(totals.b_le10) || 0,
        le50: Number(totals.b_le50) || 0,
        le200: Number(totals.b_le200) || 0,
        le1000: Number(totals.b_le1000) || 0,
        gt1000: Number(totals.b_gt1000) || 0,
      },
      by_app: byApp,
      by_machine: byMachine,
      top_tools: topTools,
    };
  }

  // ---------------------------------------------------------------------------
  // Hibernatable WebSocket Hub (Tagged Fan-Out)
  // ---------------------------------------------------------------------------

  async fetch(request) {
    const url = new URL(request.url);
    if (request.headers.get("upgrade")?.toLowerCase() === "websocket" && url.pathname === "/events") {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);

      const tags = [];
      const machineSessionId = request.headers.get("x-internal-session-id") || "";
      const principalKind = request.headers.get("x-internal-principal-kind") || "machine";
      if (machineSessionId) tags.push(`session:${sanitizeUntrustedText(machineSessionId, 64)}`);

      if (principalKind === "operator") {
        const appFilter = url.searchParams.get("app");
        const machineFilter = url.searchParams.get("machine");
        const statusFilter = url.searchParams.get("status");
        if (appFilter) tags.push(`app:${sanitizeUntrustedText(appFilter, 64)}`);
        if (machineFilter) tags.push(`machine:${sanitizeUntrustedText(machineFilter, 64)}`);
        if (statusFilter === "error") tags.push("status:error");
        if (!appFilter && !machineFilter && statusFilter !== "error") tags.push("all");
      } else if (machineSessionId) {
        // Machine Bearer tokens are strictly confined to their own machine's call events (never "all" or other machines)
        tags.push(`machine:${sanitizeUntrustedText(machineSessionId, 64)}`);
      }

      this.ctx.acceptWebSocket(server, tags.slice(0, 10));
      server.send(
        JSON.stringify({
          type: "hello",
          catalog_version: this.getCatalogVersion(),
          ts: Date.now(),
        })
      );
      return new Response(null, { status: 101, webSocket: client });
    }
    return new Response("Not Found", { status: 404 });
  }

  #broadcastEvent(payload, tags = ["all"]) {
    const msg = JSON.stringify(payload);
    const seen = new Set();
    for (const tag of tags) {
      for (const ws of this.ctx.getWebSockets(tag)) {
        if (seen.has(ws)) continue;
        seen.add(ws);
        try {
          ws.send(msg);
        } catch {}
      }
    }
  }

  webSocketMessage(_ws, _message) {
    // Auto-response handles "ping" -> "pong" without waking hibernation.
  }

  webSocketClose(ws) {
    try { ws.close(); } catch {}
  }
}
