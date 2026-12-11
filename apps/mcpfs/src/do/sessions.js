/**
 * OAuth 2.1 CSRF, PKCE auth-code exchange, synchronous CAS refresh-token rotation
 * with full `refresh_token_history` family revocation, and machine session store.
 */

import {
  generatePrefixedId,
  isEmailAllowlisted,
  randomToken,
  sanitizeUntrustedText,
  sha256Hex,
  timingSafeEqualStr,
} from "../security.js";

export async function createConsentCsrf(sql, email, scopes = "") {
  const raw = randomToken(24);
  const hash = await sha256Hex(raw);
  sql.exec(
    "INSERT INTO oauth_csrf (token_hash, email, scopes, expires_at) VALUES (?, ?, ?, ?)",
    hash,
    String(email).toLowerCase(),
    String(scopes || ""),
    Date.now() + 10 * 60 * 1000
  );
  return raw;
}

export async function issueAuthCode(sql, { email, csrfToken, clientId, redirectUri, codeChallenge, machineName, scopes = "" }) {
  const csrfHash = await sha256Hex(csrfToken);
  const rows = sql.exec("SELECT email, scopes, expires_at FROM oauth_csrf WHERE token_hash = ?", csrfHash).toArray();
  if (rows.length === 0) return { ok: false, error: "Invalid or expired CSRF token" };
  sql.exec("DELETE FROM oauth_csrf WHERE token_hash = ?", csrfHash);
  if (rows[0].expires_at < Date.now() || !timingSafeEqualStr(rows[0].email, String(email).toLowerCase())) {
    return { ok: false, error: "CSRF token expired or email mismatch" };
  }
  const boundScopes = String(rows[0].scopes || "");
  if (!timingSafeEqualStr(boundScopes, String(scopes || ""))) {
    return { ok: false, error: "CSRF scope mismatch" };
  }

  const code = randomToken(32);
  const codeHash = await sha256Hex(code);
  sql.exec(
    `INSERT INTO oauth_codes (code_hash, email, client_id, redirect_uri, code_challenge, machine_name, scopes, expires_at, used)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)`,
    codeHash,
    String(email).toLowerCase(),
    sanitizeUntrustedText(clientId, 64),
    String(redirectUri),
    String(codeChallenge),
    sanitizeUntrustedText(machineName, 64),
    String(scopes || ""),
    Date.now() + 5 * 60 * 1000
  );
  return { ok: true, code };
}

export async function exchangeAuthCode(
  sql,
  { code, redirectUri, computedChallenge, accessTtlSecs, refreshTtlSecs },
  broadcast
) {
  const codeHash = await sha256Hex(code);
  const rows = sql.exec("SELECT * FROM oauth_codes WHERE code_hash = ?", codeHash).toArray();
  if (rows.length === 0) return { ok: false, error: "Unknown authorization code" };
  const row = rows[0];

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

  const scopeStr = String(row.scopes || "");
  sql.exec(
    `INSERT INTO machine_sessions
     (machine_id, machine_name, email, access_hash, access_expires_at, refresh_hash, prev_refresh_hash, refresh_expires_at, revoked, scopes, created_at, last_used_at)
     VALUES (?, ?, ?, ?, ?, ?, NULL, ?, 0, ?, ?, ?)`,
    machineId,
    row.machine_name,
    row.email,
    accessHash,
    now + accessTtlSecs * 1000,
    refreshHash,
    now + refreshTtlSecs * 1000,
    scopeStr,
    now,
    now
  );

  broadcast({ type: "session.created", machine_id: machineId, machine_name: row.machine_name, ts: now }, ["all"]);
  return { ok: true, machine_id: machineId, access_token: accessToken, refresh_token: refreshToken, scope: scopeStr };
}

export async function rotateRefreshToken(
  storage,
  env,
  { refreshToken, accessTtlSecs, refreshTtlSecs },
  onRevokeMachine
) {
  const sql = storage.sql;
  // Pre-compute all hashes BEFORE transactionSync so read + reuse check + CAS update run with zero intervening awaits.
  const hash = await sha256Hex(refreshToken);
  const newAccess = `mcpfs_at_${randomToken(32)}`;
  const newRefresh = `mcpfs_rt_${randomToken(32)}`;
  const newAccessHash = await sha256Hex(newAccess);
  const newRefreshHash = await sha256Hex(newRefresh);
  const now = Date.now();

  let revokedMachineId = null;
  let outcome = null;

  storage.transactionSync(() => {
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
    if (!isEmailAllowlisted(session.email, env)) {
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

    outcome = {
      ok: true,
      machine_id: session.machine_id,
      access_token: newAccess,
      refresh_token: newRefresh,
      scope: String(session.scopes || ""),
    };
  });

  if (revokedMachineId) onRevokeMachine(revokedMachineId);
  return outcome;
}

export async function verifyAccessToken(sql, env, rawToken, onRevokeMachine) {
  const tok = String(rawToken || "").trim();
  if (!tok.startsWith("mcpfs_at_")) return null;
  const hash = await sha256Hex(tok);
  const rows = sql.exec("SELECT * FROM machine_sessions WHERE access_hash = ?", hash).toArray();
  if (rows.length === 0) return null;
  const session = rows[0];
  const now = Date.now();
  if (session.revoked || session.access_expires_at < now) return null;
  if (!isEmailAllowlisted(session.email, env)) {
    onRevokeMachine(session.machine_id);
    return null;
  }
  sql.exec("UPDATE machine_sessions SET last_used_at = ? WHERE machine_id = ?", now, session.machine_id);
  const scopes = String(session.scopes || "").trim().split(/\s+/).filter(Boolean);
  return {
    machine_id: session.machine_id,
    machine_name: session.machine_name,
    email: session.email,
    scopes,
  };
}

export async function revokeToken(sql, rawToken, onRevokeMachine) {
  const hash = await sha256Hex(String(rawToken || ""));
  const direct = sql
    .exec(
      "SELECT machine_id FROM machine_sessions WHERE access_hash = ? OR refresh_hash = ? OR prev_refresh_hash = ?",
      hash,
      hash,
      hash
    )
    .toArray();
  const historic = sql
    .exec("SELECT machine_id FROM refresh_token_history WHERE token_hash = ?", hash)
    .toArray();
  const ids = new Set([...direct, ...historic].map((r) => r.machine_id));
  for (const id of ids) onRevokeMachine(id);
  return { ok: true, revoked: ids.size };
}

export function listMachines(sql) {
  return sql
    .exec(
      `SELECT machine_id, machine_name, email, revoked, created_at, last_used_at, access_expires_at, refresh_expires_at
       FROM machine_sessions ORDER BY last_used_at DESC LIMIT 200`
    )
    .toArray();
}
