/**
 * Cloudflare Artifacts `mcpfs-catalog` snapshot parser & live reconciler.
 *
 * Expected repository layout inside `mcpfs-catalog`:
 *   apps/<app>/manifest.json
 *   apps/<app>/tools/<tool>.js
 */

import {
  APP_SLUG_RE,
  MAX_BUNDLED_TOOL_BYTES,
  TOOL_NAME_RE,
  sanitizeUntrustedText,
  validateApexTemplateUrl,
} from "./security.js";

const TEXT_ENC = new TextEncoder();
const SECRET_PATTERN =
  /(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\b(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{16,}|sk_test_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-ant-[A-Za-z0-9-]{16,}|mcpfs_(?:at|rt|dev)_[A-Za-z0-9._-]{12,})\b)/;

export function extractToolMetaFromSource(name, source) {
  const src = String(source || "");
  const descMatch = src.match(/^\s*(?:\/\/|\*)\s*@description\s+(.+)$/m);
  const schemaMatch = src.match(/^\s*(?:\/\/|\*)\s*@schema\s+(\{.+\})$/m);
  let inputSchema = { type: "object", properties: {} };
  if (schemaMatch) {
    try { inputSchema = JSON.parse(schemaMatch[1]); } catch {}
  }
  return {
    name,
    description: sanitizeUntrustedText(descMatch ? descMatch[1].trim() : `Bundled tool ${name}`, 300),
    inputSchema,
  };
}

function validateAppEntry(appSlug, rawManifest, bundledMap) {
  if (!APP_SLUG_RE.test(appSlug)) return { error: "Invalid app slug" };
  if (SECRET_PATTERN.test(rawManifest)) return { error: "Secret pattern detected in manifest.json" };

  let manifest;
  try { manifest = JSON.parse(rawManifest); } catch { return { error: "Invalid JSON in manifest.json" }; }

  if (manifest?.$schema_version !== "2.0") return { error: `Unsupported $schema_version '${manifest?.$schema_version}'` };
  if (String(manifest.app || "").trim().toLowerCase() !== appSlug) {
    return { error: `Manifest app '${manifest.app}' does not match directory '${appSlug}'` };
  }
  if (!manifest.servers || typeof manifest.servers !== "object") return { error: "Missing servers object" };

  const stagedTools = [];
  const seenNames = new Set();

  for (const [serverKey, srv] of Object.entries(manifest.servers)) {
    if (!srv || typeof srv !== "object") continue;
    if (srv.token || srv.api_key || srv.secret || srv.authorization) {
      return { error: `Inline credential field prohibited in server '${serverKey}'` };
    }
    if (srv.mode === "local-stdio" || srv.scope === "local-only") continue;

    if (srv.mode === "remote-http") {
      let validated;
      try { validated = validateApexTemplateUrl(srv.url); } catch (err) {
        return { error: `Invalid remote-http URL in server '${serverKey}': ${err.message}` };
      }
      for (const t of Array.isArray(srv.tools) ? srv.tools : []) {
        const name = String(t?.name || "").trim();
        if (!TOOL_NAME_RE.test(name)) return { error: `Invalid tool name '${name}' in server '${serverKey}'` };
        if (seenNames.has(name)) return { error: `Intra-app tool collision detected: '${appSlug}.${name}'` };
        seenNames.add(name);
        stagedTools.push({
          name,
          mode: "remote-http",
          endpoint_url: validated.url,
          description: sanitizeUntrustedText(t?.description || "", 300),
          inputSchema: t?.inputSchema || { type: "object", properties: {} },
        });
      }
      continue;
    }

    if (srv.mode === "bundled-ts") {
      for (const [toolName, source] of [...(bundledMap || new Map()).entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
        if (SECRET_PATTERN.test(source)) return { error: `Secret pattern detected in bundled tool '${toolName}.js'` };
        if (TEXT_ENC.encode(source).byteLength > MAX_BUNDLED_TOOL_BYTES) {
          return { error: `Bundled tool '${toolName}.js' exceeds 64 KiB limit` };
        }
        if (seenNames.has(toolName)) return { error: `Intra-app tool collision detected: '${appSlug}.${toolName}'` };
        seenNames.add(toolName);
        const meta = extractToolMetaFromSource(toolName, source);
        stagedTools.push({
          name: toolName,
          mode: "bundled-ts",
          description: meta.description,
          inputSchema: meta.inputSchema,
          bundled_source: source,
        });
      }
      continue;
    }

    return { error: `Unsupported server mode '${srv.mode}'` };
  }

  return { app: appSlug, manifest, tools: stagedTools };
}

/**
 * Parse a flat file map (`{ "apps/<app>/manifest.json": "...", "apps/<app>/tools/<tool>.js": "..." }`)
 * into validated per-app sync payloads.
 */
export function parseCatalogSnapshot(filesMap = {}) {
  const manifestsByApp = new Map();
  const bundledFilesByApp = new Map();
  const errors = [];

  for (const [rawPath, rawContent] of Object.entries(filesMap || {})) {
    const cleanPath = String(rawPath || "").replace(/^\/+/, "");
    if (cleanPath.includes("..")) {
      errors.push({ path: cleanPath, error: "Path traversal segment disallowed" });
      continue;
    }
    const manifestMatch = cleanPath.match(/^apps\/([a-z0-9][a-z0-9-]{0,47})\/manifest\.json$/);
    if (manifestMatch) {
      manifestsByApp.set(manifestMatch[1], String(rawContent ?? ""));
      continue;
    }
    const toolMatch = cleanPath.match(/^apps\/([a-z0-9][a-z0-9-]{0,47})\/tools\/([a-zA-Z0-9][a-zA-Z0-9_-]{0,63})\.js$/);
    if (toolMatch) {
      if (!bundledFilesByApp.has(toolMatch[1])) bundledFilesByApp.set(toolMatch[1], new Map());
      bundledFilesByApp.get(toolMatch[1]).set(toolMatch[2], String(rawContent ?? ""));
    }
  }

  const apps = [];
  for (const [appSlug, rawManifest] of manifestsByApp.entries()) {
    const res = validateAppEntry(appSlug, rawManifest, bundledFilesByApp.get(appSlug));
    if (res.error) errors.push({ app: appSlug, error: res.error });
    else apps.push(res);
  }
  return { apps, errors };
}

/**
 * Load `apps/` snapshot files in parallel from a Cloudflare `ARTIFACTS` binding.
 * Returns `{ filesMap, complete, errors }` — `complete` is false if any listed path failed to load.
 */
export async function loadSnapshotFromBinding(artifactsBinding, repoName = "mcpfs-catalog", ref = "main") {
  if (!artifactsBinding) return null;
  const repo = typeof artifactsBinding.getRepo === "function" ? await artifactsBinding.getRepo(repoName) : artifactsBinding;
  if (!repo || typeof repo.listFiles !== "function" || typeof repo.readFile !== "function") return null;

  const paths = (await repo.listFiles({ prefix: "apps/", ref })) || [];
  const relevant = paths
    .map((p) => (typeof p === "string" ? p : p?.path))
    .filter((p) => p && (p.endsWith("/manifest.json") || p.endsWith(".js")));

  const filesMap = {};
  const errors = [];
  await Promise.all(
    relevant.map(async (filePath) => {
      try {
        const raw = await repo.readFile(filePath, { ref });
        if (typeof raw === "string") filesMap[filePath] = raw;
        else if (raw instanceof ArrayBuffer || ArrayBuffer.isView(raw)) filesMap[filePath] = new TextDecoder().decode(raw);
        else errors.push({ path: filePath, error: "unreadable_artifact_content" });
      } catch {
        errors.push({ path: filePath, error: "artifact_read_failed" });
      }
    })
  );
  return { filesMap, complete: errors.length === 0, errors };
}

export async function reconcileArtifactsCatalog({
  stub,
  snapshot,
  pruneMissing = false,
  snapshotComplete = true,
}) {
  const filesMap = snapshot && typeof snapshot === "object" && snapshot.filesMap && typeof snapshot.filesMap === "object"
    ? snapshot.filesMap
    : snapshot;
  const complete = snapshot && typeof snapshot === "object" && typeof snapshot.complete === "boolean"
    ? snapshot.complete
    : snapshotComplete;

  const { apps, errors } = parseCatalogSnapshot(filesMap);
  const synced = [];
  const deleted = [];

  for (const appPayload of apps) {
    const res = await stub.syncApp(appPayload);
    if (res.ok) synced.push({ app: res.app, tool_count: res.tool_count, catalog_version: res.catalog_version });
    else errors.push({ app: appPayload.app, error: res.error || "syncApp rejected" });
  }

  if (pruneMissing) {
    const entryCount = Object.keys(filesMap || {}).length;
    if (!complete || entryCount === 0) {
      errors.push({ error: "Refusing prune_missing on incomplete or empty catalog snapshot" });
    } else if (errors.length === 0) {
      const activeSet = new Set(apps.map((a) => a.app));
      const current = await stub.listApps();
      for (const existing of current?.apps || []) {
        if (!activeSet.has(existing.app)) {
          await stub.deleteApp(existing.app);
          deleted.push(existing.app);
        }
      }
    }
  }

  return { ok: errors.length === 0, synced, deleted, errors };
}

export function parseArtifactsPushEvent(
  ev,
  {
    pinnedRepo = "mcpfs-catalog",
    pinnedNamespace = "mcpfs",
    pinnedRef = "refs/heads/main",
  } = {},
) {
  const body = ev && typeof ev === "object" ? ev : {};
  const eventType = String(body.type || "").trim();
  const eventRepo = String(body.source?.repoName || body.payload?.repo || "").trim();
  const eventNamespace = String(body.source?.namespace || "").trim();
  const eventRef = String(body.payload?.ref || "").trim();
  const after = String(body.payload?.after || "").trim();

  const typeOk = eventType === "cf.artifacts.repo.pushed";
  const nsOk = eventNamespace === pinnedNamespace;
  const matched = typeOk && nsOk && eventRepo === pinnedRepo && eventRef === pinnedRef;

  return {
    matched,
    eventType,
    namespace: eventNamespace,
    repo: eventRepo,
    ref: eventRef,
    after,
  };
}
