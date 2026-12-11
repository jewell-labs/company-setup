/**
 * `McpfsAccount` SQLite Durable Object — authoritative state coordinator & Hibernatable WS hub.
 *
 * Delegates storage domain logic to focused modules under `./do/`:
 *   - `./do/schema.js`    — SQLite DDL, retention pruning, catalog version
 *   - `./do/sessions.js`  — OAuth 2.1 CSRF/PKCE/CAS refresh rotation & machine sessions
 *   - `./do/catalog.js`   — Child app registry, `<app>.<tool>` catalog, AES-GCM credential vault
 *   - `./do/telemetry.js` — Metadata-only call log & hourly latency histogram rollups
 */

import { DurableObject } from "cloudflare:workers";
import * as catalog from "./do/catalog.js";
import { ALARM_INTERVAL_MS, ensureAccountSchema, getCatalogVersion, pruneExpiredRows } from "./do/schema.js";
import * as sessions from "./do/sessions.js";
import * as telemetry from "./do/telemetry.js";
import { normalizeCallSource, sanitizeUntrustedText } from "./security.js";

export class McpfsAccount extends DurableObject {
  #redactionCache = null;

  constructor(ctx, env) {
    super(ctx, env);
    ensureAccountSchema(this.ctx.storage.sql);
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    this.#ensureAlarmScheduled();
  }

  async #ensureAlarmScheduled() {
    try {
      if (!(await this.ctx.storage.getAlarm())) {
        await this.ctx.storage.setAlarm(Date.now() + ALARM_INTERVAL_MS);
      }
    } catch {}
  }

  async alarm() {
    const now = Date.now();
    pruneExpiredRows(this.ctx.storage.sql, now);
    await this.ctx.storage.setAlarm(now + ALARM_INTERVAL_MS);
  }

  getCatalogVersion() {
    return getCatalogVersion(this.ctx.storage.sql);
  }

  // OAuth 2.1 & Machine Sessions
  createConsentCsrf(email, scopes = "") {
    return sessions.createConsentCsrf(this.ctx.storage.sql, email, scopes);
  }

  issueAuthCode(params) {
    return sessions.issueAuthCode(this.ctx.storage.sql, params);
  }

  exchangeAuthCode(params) {
    return sessions.exchangeAuthCode(this.ctx.storage.sql, params, (p, tags) => this.#broadcastEvent(p, tags));
  }

  rotateRefreshToken(params) {
    return sessions.rotateRefreshToken(this.ctx.storage, this.env, params, (id) => this.revokeMachine(id));
  }

  verifyAccessToken(rawToken) {
    return sessions.verifyAccessToken(this.ctx.storage.sql, this.env, rawToken, (id) => this.revokeMachine(id));
  }

  revokeToken(rawToken) {
    return sessions.revokeToken(this.ctx.storage.sql, rawToken, (id) => this.revokeMachine(id));
  }

  revokeMachine(machineId) {
    const mid = sanitizeUntrustedText(machineId, 64);
    this.ctx.storage.sql.exec("UPDATE machine_sessions SET revoked = 1 WHERE machine_id = ?", mid);
    for (const ws of this.ctx.getWebSockets(`session:${mid}`)) {
      try { ws.close(4401, "Machine session revoked"); } catch {}
    }
    this.#broadcastEvent({ type: "session.revoked", machine_id: mid, ts: Date.now() }, ["all"]);
    return { ok: true, machine_id: mid };
  }

  listMachines() {
    return sessions.listMachines(this.ctx.storage.sql);
  }

  // Vault Credentials
  async setAppCredential(app, secretValue, allowedHosts = []) {
    const res = await catalog.setAppCredential(this.ctx.storage.sql, this.env.MCPFS_MASTER_KEY, app, secretValue, allowedHosts);
    this.#redactionCache = null;
    return res;
  }

  getAppCredential(app) {
    return catalog.getAppCredential(this.ctx.storage.sql, this.env.MCPFS_MASTER_KEY, app);
  }

  async getRedactionPatterns() {
    if (!this.#redactionCache) {
      this.#redactionCache = await catalog.computeRedactionPatterns(this.ctx.storage.sql, this.env?.MCPFS_MASTER_KEY);
    }
    return this.#redactionCache;
  }

  // Child App Registry & Atomic Tool Catalog
  syncApp(payload) {
    return catalog.syncApp(this.ctx.storage, payload, (p, tags) => this.#broadcastEvent(p, tags), this.env?.COMPANY_DOMAIN);
  }

  deleteApp(app) {
    const res = catalog.deleteApp(this.ctx.storage, app, (p, tags) => this.#broadcastEvent(p, tags));
    this.#redactionCache = null;
    return res;
  }

  listApps() {
    return catalog.listApps(this.ctx.storage.sql);
  }

  listAllToolsCompact() {
    return catalog.listAllToolsCompact(this.ctx.storage.sql);
  }

  searchTools(opts) {
    return catalog.searchTools(this.ctx.storage.sql, opts);
  }

  describeTool(fullName) {
    return catalog.describeTool(this.ctx.storage.sql, fullName);
  }

  // Metadata-Only Telemetry & Stats
  recordCallsBatch(events) {
    return telemetry.recordCallsBatch(this.ctx.storage, events, (p, tags) => this.#broadcastEvent(p, tags));
  }

  getActivity(opts) {
    return telemetry.getActivity(this.ctx.storage.sql, opts);
  }

  getStats(opts) {
    return telemetry.getStats(this.ctx.storage.sql, opts);
  }

  // Hibernatable WebSocket Hub (Tagged Fan-Out)
  async fetch(request) {
    const url = new URL(request.url);
    if (request.headers.get("upgrade")?.toLowerCase() !== "websocket" || url.pathname !== "/events") {
      return new Response("Not Found", { status: 404 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    const tags = [];
    const machineSessionId = request.headers.get("x-internal-session-id") || "";
    const principalKind = request.headers.get("x-internal-principal-kind") || "machine";
    if (machineSessionId) tags.push(`session:${sanitizeUntrustedText(machineSessionId, 64)}`);

    if (principalKind === "operator") {
      const appFilter = url.searchParams.get("app");
      const machineFilter = url.searchParams.get("machine");
      const sourceFilter = url.searchParams.get("source");
      const statusFilter = url.searchParams.get("status");
      if (appFilter) tags.push(`app:${sanitizeUntrustedText(appFilter, 64)}`);
      if (machineFilter) tags.push(`machine:${sanitizeUntrustedText(machineFilter, 64)}`);
      if (sourceFilter) {
        const normSource = normalizeCallSource(sourceFilter, "");
        if (normSource) tags.push(`source:${normSource}`);
      }
      if (statusFilter === "error") tags.push("status:error");
      if (!appFilter && !machineFilter && !sourceFilter && statusFilter !== "error") tags.push("all");
    } else if (machineSessionId) {
      tags.push(`machine:${sanitizeUntrustedText(machineSessionId, 64)}`);
    }

    this.ctx.acceptWebSocket(server, tags.slice(0, 10));
    server.send(JSON.stringify({ type: "hello", catalog_version: this.getCatalogVersion(), ts: Date.now() }));
    return new Response(null, { status: 101, webSocket: client });
  }

  #broadcastEvent(payload, tags = ["all"]) {
    const msg = JSON.stringify(payload);
    const seen = new Set();
    for (const tag of tags) {
      for (const ws of this.ctx.getWebSockets(tag)) {
        if (seen.has(ws)) continue;
        seen.add(ws);
        try { ws.send(msg); } catch {}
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
