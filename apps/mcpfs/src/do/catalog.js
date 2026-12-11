/**
 * Child app registry, atomic `<app>.<tool>` catalog, and AES-GCM credential vault
 * operations for `McpfsAccount` Durable Object.
 */

import {
  APP_SLUG_RE,
  MAX_BUNDLED_TOOL_BYTES,
  TOOL_NAME_RE,
  buildRedactionPatterns,
  decryptSecret,
  encryptSecret,
  resolveSafeEndpoint,
  sanitizeUntrustedText,
  scoreLinearQuery,
} from "../security.js";
import { bumpCatalogVersion, getCatalogVersion } from "./schema.js";

const TEXT_ENC = new TextEncoder();

export async function setAppCredential(sql, masterKey, app, secretValue, allowedHosts = []) {
  if (!APP_SLUG_RE.test(String(app || ""))) throw new Error("Invalid app slug");
  const hosts = Array.isArray(allowedHosts)
    ? allowedHosts.map((h) => String(h || "").trim().toLowerCase()).filter(Boolean)
    : [];
  if (hosts.length === 0) {
    throw new Error("allowedHosts must be a non-empty array of public hostnames");
  }
  const ciphertext = await encryptSecret(secretValue, masterKey);
  sql.exec(
    `INSERT OR REPLACE INTO vault_credentials (app, ciphertext, allowed_hosts_json, updated_at)
     VALUES (?, ?, ?, ?)`,
    app,
    ciphertext,
    JSON.stringify(hosts),
    Date.now()
  );
  return { ok: true, app, allowed_hosts: hosts };
}

export async function getAppCredential(sql, masterKey, app) {
  const rows = sql
    .exec("SELECT ciphertext, allowed_hosts_json FROM vault_credentials WHERE app = ?", app)
    .toArray();
  if (rows.length === 0) return null;
  const token = await decryptSecret(rows[0].ciphertext, masterKey);
  return {
    token,
    allowedHosts: JSON.parse(rows[0].allowed_hosts_json || "[]"),
  };
}

export async function computeRedactionPatterns(sql, masterKey) {
  const rows = sql.exec("SELECT ciphertext FROM vault_credentials").toArray();
  const secrets = [];
  if (masterKey) {
    for (const r of rows) {
      try {
        secrets.push(await decryptSecret(r.ciphertext, masterKey));
      } catch {}
    }
  }
  return buildRedactionPatterns(secrets);
}

export function syncApp(storage, { app, manifest = {}, tools = [] }, broadcast, companyDomain = "") {
  const cleanApp = String(app || "").trim().toLowerCase();
  if (!APP_SLUG_RE.test(cleanApp)) {
    return { ok: false, error: `Invalid app slug: '${cleanApp}' (expected /^[a-z0-9][a-z0-9-]{0,47}$/)` };
  }
  if (!Array.isArray(tools)) {
    return { ok: false, error: "tools must be an array" };
  }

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
      let rawEndpoint = String(rawTool.endpoint_url || rawTool.url || "");
      if (rawEndpoint.includes("__APEX__")) {
        const apex = String(companyDomain || "").trim();
        if (apex) {
          rawEndpoint = rawEndpoint.replaceAll("__APEX__", apex);
        }
      }
      if (rawEndpoint.includes("__APEX__")) {
        return { ok: false, error: `Tool '${fullName}' contains unresolved __APEX__ placeholder` };
      }
      try {
        endpointUrl = resolveSafeEndpoint(rawEndpoint).href;
      } catch (err) {
        return { ok: false, error: `Tool '${fullName}' invalid remote-http URL: ${err.message}` };
      }
    } else {
      bundledSource = String(rawTool?.bundled_source || "");
      if (!bundledSource.trim() || TEXT_ENC.encode(bundledSource).byteLength > MAX_BUNDLED_TOOL_BYTES) {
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
  const sql = storage.sql;
  storage.transactionSync(() => {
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

  const catalogVersion = bumpCatalogVersion(sql);
  broadcast(
    { type: "catalog.changed", app: cleanApp, tool_count: staged.length, catalog_version: catalogVersion, ts: now },
    ["all", `app:${cleanApp}`]
  );
  return { ok: true, app: cleanApp, tool_count: staged.length, catalog_version: catalogVersion };
}

export function deleteApp(storage, app, broadcast) {
  const cleanApp = String(app || "").trim().toLowerCase();
  if (!APP_SLUG_RE.test(cleanApp)) {
    return { ok: false, error: `Invalid app slug: '${cleanApp}'` };
  }
  const now = Date.now();
  const sql = storage.sql;
  storage.transactionSync(() => {
    sql.exec("DELETE FROM tool_catalog WHERE app = ?", cleanApp);
    sql.exec("DELETE FROM app_registry WHERE app = ?", cleanApp);
    sql.exec("DELETE FROM vault_credentials WHERE app = ?", cleanApp);
  });
  const catalogVersion = bumpCatalogVersion(sql);
  broadcast(
    { type: "catalog.changed", app: cleanApp, deleted: true, tool_count: 0, catalog_version: catalogVersion, ts: now },
    ["all", `app:${cleanApp}`]
  );
  return { ok: true, app: cleanApp, deleted: true, catalog_version: catalogVersion };
}

export function listApps(sql) {
  const apps = sql
    .exec(
      `SELECT a.app, a.updated_at, COUNT(t.full_name) AS tool_count
       FROM app_registry a
       LEFT JOIN tool_catalog t ON t.app = a.app
       GROUP BY a.app
       ORDER BY a.app ASC`
    )
    .toArray();
  return { catalog_version: getCatalogVersion(sql), apps };
}

export function listAllToolsCompact(sql) {
  return sql
    .exec("SELECT full_name, app, tool_name, mode, description FROM tool_catalog ORDER BY full_name ASC")
    .toArray();
}

export function searchTools(sql, { query = "", app = "", limit = 25 } = {}) {
  const cleanApp = String(app || "").trim().toLowerCase();
  const maxLimit = Math.max(1, Math.min(100, Number(limit) || 25));
  const rows = cleanApp
    ? sql.exec("SELECT full_name, app, tool_name, mode, description FROM tool_catalog WHERE app = ?", cleanApp).toArray()
    : sql.exec("SELECT full_name, app, tool_name, mode, description FROM tool_catalog").toArray();

  const scored = [];
  for (const r of rows) {
    const score = scoreLinearQuery(query, [r.full_name, r.description, r.app]);
    if (score > 0) scored.push({ ...r, _score: score });
  }
  scored.sort((a, b) => b._score - a._score || a.full_name.localeCompare(b.full_name));
  return {
    catalog_version: getCatalogVersion(sql),
    total: scored.length,
    tools: scored.slice(0, maxLimit).map(({ _score, ...rest }) => rest),
  };
}

export function describeTool(sql, fullName) {
  const rows = sql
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
