/**
 * Cloudflare Artifacts `mcpfs-catalog` snapshot parser & live reconciler.
 *
 * Expected repository layout inside `mcpfs-catalog`:
 *   apps/<app>/manifest.json
 *   apps/<app>/tools/<tool>.js
 *
 * Enforces all THREAT-MODEL.md invariants before touching Durable Object state:
 *   - Strict `$schema_version === "2.0"` and app/tool naming regexes
 *   - Zero inline credential fields (`token`, `api_key`, `secret`, `authorization`)
 *   - Public HTTPS-only `remote-http` endpoints (`I3`)
 *   - <= 64 KiB `bundled-ts` JS sources
 *   - Atomic intra-app `<app>.<tool>` collision rejection
 */

import { resolveSafeEndpoint, sanitizeUntrustedText } from "./security.js";

const APP_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,47}$/;
const TOOL_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/;
const MAX_BUNDLED_TOOL_BYTES = 64 * 1024;
const SECRET_PATTERN =
  /(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\b(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{16,}|sk_test_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-ant-[A-Za-z0-9-]{16,}|mcpfs_(?:at|rt|dev)_[A-Za-z0-9._-]{12,})\b)/;

export function extractToolMetaFromSource(name, source) {
  const src = String(source || "");
  const descMatch = src.match(/^\s*(?:\/\/|\*)\s*@description\s+(.+)$/m);
  const schemaMatch = src.match(/^\s*(?:\/\/|\*)\s*@schema\s+(\{.+\})$/m);
  let inputSchema = { type: "object", properties: {} };
  if (schemaMatch) {
    try {
      inputSchema = JSON.parse(schemaMatch[1]);
    } catch {
      inputSchema = { type: "object", properties: {} };
    }
  }
  return {
    name,
    description: sanitizeUntrustedText(descMatch ? descMatch[1].trim() : `Bundled tool ${name}`, 300),
    inputSchema,
  };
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
      const appSlug = toolMatch[1];
      const toolName = toolMatch[2];
      if (!bundledFilesByApp.has(appSlug)) bundledFilesByApp.set(appSlug, new Map());
      bundledFilesByApp.get(appSlug).set(toolName, String(rawContent ?? ""));
    }
  }

  const apps = [];
  for (const [appSlug, rawManifest] of manifestsByApp.entries()) {
    if (!APP_SLUG_RE.test(appSlug)) {
      errors.push({ app: appSlug, error: "Invalid app slug" });
      continue;
    }
    if (SECRET_PATTERN.test(rawManifest)) {
      errors.push({ app: appSlug, error: "Secret pattern detected in manifest.json" });
      continue;
    }

    let manifest;
    try {
      manifest = JSON.parse(rawManifest);
    } catch {
      errors.push({ app: appSlug, error: "Invalid JSON in manifest.json" });
      continue;
    }

    if (manifest?.$schema_version !== "2.0") {
      errors.push({ app: appSlug, error: `Unsupported $schema_version '${manifest?.$schema_version}'` });
      continue;
    }
    if (String(manifest.app || "").trim().toLowerCase() !== appSlug) {
      errors.push({ app: appSlug, error: `Manifest app '${manifest.app}' does not match directory '${appSlug}'` });
      continue;
    }
    if (!manifest.servers || typeof manifest.servers !== "object") {
      errors.push({ app: appSlug, error: "Missing servers object" });
      continue;
    }

    const stagedTools = [];
    const seenNames = new Set();
    let appError = null;

    for (const [serverKey, srv] of Object.entries(manifest.servers)) {
      if (!srv || typeof srv !== "object") continue;
      if (srv.token || srv.api_key || srv.secret || srv.authorization) {
        appError = `Inline credential field prohibited in server '${serverKey}'`;
        break;
      }
      if (srv.mode === "local-stdio" || srv.scope === "local-only") continue;

      if (srv.mode === "remote-http") {
        let safeUrl;
        try {
          safeUrl = resolveSafeEndpoint(srv.url);
        } catch (err) {
          appError = `Invalid remote-http URL in server '${serverKey}': ${err.message}`;
          break;
        }
        const declared = Array.isArray(srv.tools) ? srv.tools : [];
        for (const t of declared) {
          const name = String(t?.name || "").trim();
          if (!TOOL_NAME_RE.test(name)) {
            appError = `Invalid tool name '${name}' in server '${serverKey}'`;
            break;
          }
          if (seenNames.has(name)) {
            appError = `Intra-app tool collision detected: '${appSlug}.${name}'`;
            break;
          }
          seenNames.add(name);
          stagedTools.push({
            name,
            mode: "remote-http",
            endpoint_url: safeUrl.href,
            description: sanitizeUntrustedText(t?.description || "", 300),
            inputSchema: t?.inputSchema || { type: "object", properties: {} },
          });
        }
        if (appError) break;
        continue;
      }

      if (srv.mode === "bundled-ts") {
        const bundledMap = bundledFilesByApp.get(appSlug) || new Map();
        for (const [toolName, source] of [...bundledMap.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
          if (SECRET_PATTERN.test(source)) {
            appError = `Secret pattern detected in bundled tool '${toolName}.js'`;
            break;
          }
          if (new TextEncoder().encode(source).byteLength > MAX_BUNDLED_TOOL_BYTES) {
            appError = `Bundled tool '${toolName}.js' exceeds 64 KiB limit`;
            break;
          }
          if (seenNames.has(toolName)) {
            appError = `Intra-app tool collision detected: '${appSlug}.${toolName}'`;
            break;
          }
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
        if (appError) break;
        continue;
      }

      appError = `Unsupported server mode '${srv.mode}'`;
      break;
    }

    if (appError) {
      errors.push({ app: appSlug, error: appError });
      continue;
    }

    apps.push({ app: appSlug, manifest, tools: stagedTools });
  }

  return { apps, errors };
}

/**
 * Attempt to load the `apps/` snapshot map from a Cloudflare `ARTIFACTS` binding.
 * Supports `env.ARTIFACTS.getRepo(name)` or direct `listFiles`/`readFile` adapters.
 */
export async function loadSnapshotFromBinding(artifactsBinding, repoName = "mcpfs-catalog", ref = "main") {
  if (!artifactsBinding) return null;
  const repo =
    typeof artifactsBinding.getRepo === "function"
      ? await artifactsBinding.getRepo(repoName)
      : artifactsBinding;

  if (!repo || typeof repo.listFiles !== "function" || typeof repo.readFile !== "function") {
    return null;
  }

  const paths = await repo.listFiles({ prefix: "apps/", ref });
  const filesMap = {};
  for (const p of Array.isArray(paths) ? paths : []) {
    const filePath = typeof p === "string" ? p : p?.path;
    if (!filePath || (!filePath.endsWith("/manifest.json") && !filePath.endsWith(".js"))) continue;
    const raw = await repo.readFile(filePath, { ref });
    if (typeof raw === "string") {
      filesMap[filePath] = raw;
    } else if (raw instanceof ArrayBuffer || ArrayBuffer.isView(raw)) {
      filesMap[filePath] = new TextDecoder().decode(raw);
    }
  }
  return filesMap;
}

/**
 * Reconcile a validated `mcpfs-catalog` snapshot into the `McpfsAccount` Durable Object.
 */
export async function reconcileArtifactsCatalog({ stub, snapshot, pruneMissing = false }) {
  const { apps, errors } = parseCatalogSnapshot(snapshot);
  const synced = [];
  const deleted = [];

  for (const appPayload of apps) {
    const res = await stub.syncApp(appPayload);
    if (res.ok) {
      synced.push({ app: res.app, tool_count: res.tool_count, catalog_version: res.catalog_version });
    } else {
      errors.push({ app: appPayload.app, error: res.error || "syncApp rejected" });
    }
  }

  if (pruneMissing && errors.length === 0) {
    const activeSet = new Set(apps.map((a) => a.app));
    const current = await stub.listApps();
    for (const existing of current?.apps || []) {
      if (!activeSet.has(existing.app)) {
        await stub.deleteApp(existing.app);
        deleted.push(existing.app);
      }
    }
  }

  return {
    ok: errors.length === 0,
    synced,
    deleted,
    errors,
  };
}
