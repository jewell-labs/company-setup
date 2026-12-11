/**
 * SQLite schema & retention constants for `McpfsAccount` Durable Object.
 */

export const RETENTION_RAW_MS = 30 * 24 * 60 * 60 * 1000;
export const RETENTION_HOURLY_MS = 365 * 24 * 60 * 60 * 1000;
export const ALARM_INTERVAL_MS = 24 * 60 * 60 * 1000;

function ensureColumn(sql, table, column, definition) {
  const cols = sql.exec(`PRAGMA table_info(${table})`).toArray();
  if (!cols.some((c) => c.name === column)) {
    sql.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
}

export function ensureAccountSchema(sql) {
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
      scopes TEXT NOT NULL DEFAULT '',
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
      scopes TEXT NOT NULL DEFAULT '',
      expires_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS oauth_codes (
      code_hash TEXT PRIMARY KEY,
      email TEXT NOT NULL,
      client_id TEXT NOT NULL,
      redirect_uri TEXT NOT NULL,
      code_challenge TEXT NOT NULL,
      machine_name TEXT NOT NULL,
      scopes TEXT NOT NULL DEFAULT '',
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

  ensureColumn(sql, "machine_sessions", "scopes", "TEXT NOT NULL DEFAULT ''");
  ensureColumn(sql, "oauth_codes", "scopes", "TEXT NOT NULL DEFAULT ''");
  ensureColumn(sql, "oauth_csrf", "scopes", "TEXT NOT NULL DEFAULT ''");

  const ver = sql.exec("SELECT v FROM meta WHERE k = 'catalog_version'").toArray();
  if (ver.length === 0) {
    sql.exec("INSERT INTO meta (k, v) VALUES ('catalog_version', '1')");
  }
}

export function pruneExpiredRows(sql, now = Date.now()) {
  sql.exec("DELETE FROM call_log WHERE ts < ?", now - RETENTION_RAW_MS);
  sql.exec("DELETE FROM call_stats_hourly WHERE hour_bucket < ?", now - RETENTION_HOURLY_MS);
  sql.exec("DELETE FROM oauth_csrf WHERE expires_at < ?", now);
  sql.exec("DELETE FROM oauth_codes WHERE expires_at < ?", now);
  sql.exec("DELETE FROM refresh_token_history WHERE expires_at < ?", now);
}

export function getCatalogVersion(sql) {
  const row = sql.exec("SELECT v FROM meta WHERE k = 'catalog_version'").one();
  return Number(row?.v) || 1;
}

export function bumpCatalogVersion(sql) {
  const next = getCatalogVersion(sql) + 1;
  sql.exec("INSERT OR REPLACE INTO meta (k, v) VALUES ('catalog_version', ?)", String(next));
  return next;
}
