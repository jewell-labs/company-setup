(function () {
  const state = {
    tab: "overview",
    windowHours: 24,
    authFailed: false,
    ws: null,
    wsGen: 0,
    wsPingTimer: null,
    wsReconnectTimer: null,
    statsDebounceTimer: null,
    reconnectDelay: 1000,
    activityRows: [],
    filters: { machine: "", app: "", source: "", status: "" },
  };

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = String(v ?? "");
        else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
        else if (v !== undefined && v !== null) node.setAttribute(k, String(v));
      }
    }
    if (Array.isArray(children)) {
      for (const c of children) {
        if (c === null || c === undefined) continue;
        node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
      }
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtTime(ts) {
    if (!ts) return "—";
    try { return new Date(Number(ts)).toLocaleTimeString(); } catch { return "—"; }
  }

  function fmtDateTime(ts) {
    if (!ts) return "—";
    try { return new Date(Number(ts)).toLocaleString(); } catch { return "—"; }
  }

  function authHeaders() {
    return { Accept: "application/json" };
  }

  function setLiveStatus(kind, label) {
    const pill = document.getElementById("live-pill");
    pill.className = "live-pill" + (kind === "ok" ? "" : " " + kind);
    document.getElementById("live-text").textContent = label;
  }

  function showAuthBanner(show, msg) {
    document.getElementById("auth-banner").classList.toggle("show", Boolean(show));
    if (msg) document.getElementById("auth-banner-msg").textContent = msg;
  }

  function disconnectWebSocket() {
    state.wsGen += 1;
    if (state.wsReconnectTimer) { clearTimeout(state.wsReconnectTimer); state.wsReconnectTimer = null; }
    if (state.wsPingTimer) { clearInterval(state.wsPingTimer); state.wsPingTimer = null; }
    if (state.ws) { try { state.ws.close(); } catch {} state.ws = null; }
  }

  async function apiFetch(path, opts) {
    const res = await fetch(path, Object.assign({ headers: authHeaders() }, opts || {}));
    if (res.status === 401 || res.status === 403) {
      state.authFailed = true;
      disconnectWebSocket();
      showAuthBanner(true);
      setLiveStatus("bad", "AUTH REQUIRED");
      throw new Error("HTTP " + res.status);
    }
    state.authFailed = false;
    showAuthBanner(false);
    if (!res.ok) throw new Error("HTTP " + res.status);
    return await res.json();
  }

  async function loadHealth() {
    try {
      const h = await fetch("/health").then((r) => r.json());
      document.getElementById("health-version").textContent = "v" + (h.version || "0.1.0");
      document.getElementById("footer-health").textContent =
        (h.name || "mcpfs") + " · v" + (h.version || "0.1.0") + " (" + (h.commit || "dev") + ")";
    } catch {
      document.getElementById("footer-health").textContent = "Health probe unavailable";
    }
  }

  function renderRollupTable(tbodyId, rows, labelFn, emptyMsg) {
    const tbody = document.getElementById(tbodyId);
    clearNode(tbody);
    if (!rows.length) {
      tbody.appendChild(el("tr", {}, [el("td", { colspan: 5, class: "empty", text: emptyMsg })]));
      return;
    }
    for (const row of rows) {
      const avg = row.calls ? Math.round((Number(row.duration_sum) || 0) / Number(row.calls)) : 0;
      tbody.appendChild(
        el("tr", {}, [
          el("td", { class: "mono", text: labelFn(row) }),
          el("td", {}, [el("span", { class: "pill " + (String(row.source || "").startsWith("local") ? "local" : "remote"), text: row.source })]),
          el("td", { class: "mono", text: Number(row.calls).toLocaleString() }),
          el("td", { class: "mono", text: Number(row.errors).toLocaleString() }),
          el("td", { class: "mono", text: avg + " ms" }),
        ])
      );
    }
  }

  function renderStats(stats) {
    const total = Number(stats.total_calls) || 0;
    const local = Number(stats.local_calls) || 0;
    const remote = Number(stats.remote_calls) || 0;
    const errs = Number(stats.total_errors) || 0;

    document.getElementById("kpi-total").textContent = total.toLocaleString();
    document.getElementById("kpi-split").textContent = local.toLocaleString() + " local · " + remote.toLocaleString() + " remote";
    document.getElementById("kpi-local-pct").textContent = (Number(stats.local_first_pct) || 0).toFixed(1) + "%";
    const errEl = document.getElementById("kpi-err-rate");
    errEl.textContent = ((Number(stats.error_rate) || 0) * 100).toFixed(2) + "%";
    errEl.className = "kpi-val " + (errs === 0 ? "good" : Number(stats.error_rate) > 0.05 ? "bad" : "warn");
    document.getElementById("kpi-err-count").textContent = errs.toLocaleString() + " errors in " + stats.window_hours + "h window";
    document.getElementById("kpi-latency").textContent = (Number(stats.avg_duration_ms) || 0) + " ms";
    document.getElementById("kpi-percentiles").textContent =
      "p50 <=" + (stats.p50_bucket_ms || 0) + "ms · p95 <=" + (stats.p95_bucket_ms || 0) + "ms";

    const b = stats.buckets || { le10: 0, le50: 0, le200: 0, le1000: 0, gt1000: 0 };
    const defs = [
      ["<=10ms", Number(b.le10) || 0],
      ["<=50ms", Number(b.le50) || 0],
      ["<=200ms", Number(b.le200) || 0],
      ["<=1000ms", Number(b.le1000) || 0],
      [">1000ms", Number(b.gt1000) || 0],
    ];
    const maxBucket = Math.max(1, ...defs.map((d) => d[1]));
    document.getElementById("hist-total").textContent = total.toLocaleString() + " calls";
    const histEl = document.getElementById("latency-hist");
    clearNode(histEl);
    for (const [label, count] of defs) {
      const pct = count === 0 ? 0 : Math.max(6, Math.round((count / maxBucket) * 100));
      const bar = el("div", { class: "hist-bar" });
      bar.style.height = pct + "%";
      histEl.appendChild(
        el("div", { class: "hist-col" }, [
          el("div", { class: "hist-count", text: count.toLocaleString() }),
          el("div", { class: "hist-bar-wrap" }, [bar]),
          el("div", { class: "hist-label", text: label }),
        ])
      );
    }

    renderRollupTable("by-app-body", stats.by_app || [], (r) => r.app, "No calls recorded yet in this window.");
    renderRollupTable("top-tools-body", stats.top_tools || [], (r) => r.app + "." + r.tool, "No tool invocations recorded yet.");
  }

  function renderActivity() {
    const body = document.getElementById("activity-body");
    clearNode(body);
    document.getElementById("activity-count").textContent = state.activityRows.length + " shown";
    if (!state.activityRows.length) {
      body.appendChild(el("tr", {}, [el("td", { colspan: 10, class: "empty", text: "Waiting for live MCP calls..." })]));
      return;
    }
    for (const r of state.activityRows.slice(0, 150)) {
      body.appendChild(
        el("tr", {}, [
          el("td", { class: "mono muted", text: fmtTime(r.ts) }),
          el("td", { class: "mono", text: r.id }),
          el("td", { class: "mono", text: r.machine_id }),
          el("td", { class: "mono muted", text: r.worker_id }),
          el("td", { class: "mono", text: r.repo }),
          el("td", { class: "mono", text: r.app + "." + r.tool }),
          el("td", {}, [el("span", { class: "pill " + (String(r.source || "").startsWith("local") ? "local" : "remote"), text: r.source })]),
          el("td", {}, [el("span", { class: "pill " + (r.status === "error" ? "error" : "ok"), text: r.status === "error" ? (r.error_class || "error") : "ok" })]),
          el("td", { class: "mono", text: (Number(r.duration_ms) || 0) + " ms" }),
          el("td", { class: "mono muted", text: String(r.request_id || "").slice(0, 24) }),
        ])
      );
    }
  }

  function renderAppsAndTools(appsData, toolsData) {
    if (appsData?.catalog_version) {
      document.getElementById("catalog-version").textContent = "catalog v" + appsData.catalog_version;
    }
    const apps = appsData?.apps || [];
    document.getElementById("apps-count").textContent = apps.length + " apps";
    const appsBody = document.getElementById("apps-body");
    clearNode(appsBody);
    if (!apps.length) {
      appsBody.appendChild(el("tr", {}, [el("td", { colspan: 3, class: "empty", text: "No child apps synced yet. Run `mcpfs-cli.js sync-app`." })]));
    } else {
      for (const a of apps) {
        appsBody.appendChild(
          el("tr", {}, [
            el("td", { class: "mono", text: a.app }),
            el("td", { class: "mono", text: a.tool_count }),
            el("td", { class: "mono muted", text: fmtDateTime(a.updated_at) }),
          ])
        );
      }
    }

    const tools = toolsData?.tools || [];
    document.getElementById("tools-count").textContent = tools.length + " tools";
    const toolsBody = document.getElementById("tools-body");
    clearNode(toolsBody);
    if (!tools.length) {
      toolsBody.appendChild(el("tr", {}, [el("td", { colspan: 3, class: "empty", text: "No matching tools found." })]));
    } else {
      for (const t of tools) {
        toolsBody.appendChild(
          el("tr", {}, [
            el("td", { class: "mono", text: t.full_name }),
            el("td", {}, [el("span", { class: "pill " + (t.mode === "bundled-ts" ? "bundled" : "http"), text: t.mode })]),
            el("td", { text: t.description || "—" }),
          ])
        );
      }
    }
  }

  function renderMachines(machines) {
    const list = machines || [];
    document.getElementById("machines-count").textContent = list.length + " machines";
    const body = document.getElementById("machines-body");
    clearNode(body);
    if (!list.length) {
      body.appendChild(el("tr", {}, [el("td", { colspan: 6, class: "empty", text: "No machines authorized yet. Run `mcpfs-cli.js login`." })]));
      return;
    }
    for (const m of list) {
      const isRevoked = Boolean(m.revoked);
      const btn = el("button", {
        class: "btn btn-danger",
        text: isRevoked ? "Revoked" : "Revoke",
        disabled: isRevoked ? "disabled" : null,
        onclick: async () => {
          if (isRevoked || !window.confirm("Revoke machine " + m.machine_name + " (" + m.machine_id + ") immediately?")) return;
          try {
            await apiFetch("/api/machines/" + encodeURIComponent(m.machine_id) + "/revoke", {
              method: "POST",
              headers: Object.assign({ "Content-Type": "application/json" }, authHeaders()),
              body: "{}",
            });
            await refreshAll();
          } catch (err) {
            window.alert("Failed to revoke machine: " + err.message);
          }
        },
      });
      body.appendChild(
        el("tr", {}, [
          el("td", { text: m.machine_name }),
          el("td", { class: "mono", text: m.machine_id }),
          el("td", { class: "mono muted", text: m.email }),
          el("td", {}, [el("span", { class: "pill " + (isRevoked ? "revoked" : "active"), text: isRevoked ? "revoked" : "active" })]),
          el("td", { class: "mono muted", text: fmtDateTime(m.last_used_at) }),
          el("td", {}, [btn]),
        ])
      );
    }
  }

  async function loadStats() {
    renderStats(await apiFetch("/api/stats?window_hours=" + encodeURIComponent(state.windowHours)));
  }

  function scheduleStatsRefresh() {
    if (state.statsDebounceTimer) return;
    state.statsDebounceTimer = setTimeout(() => {
      state.statsDebounceTimer = null;
      loadStats().catch(() => {});
    }, 500);
  }

  async function loadActivity() {
    const qs = new URLSearchParams({ limit: "100" });
    if (state.filters.machine) qs.set("machine", state.filters.machine);
    if (state.filters.app) qs.set("app", state.filters.app);
    if (state.filters.source) qs.set("source", state.filters.source);
    if (state.filters.status) qs.set("status", state.filters.status);
    const data = await apiFetch("/api/activity?" + qs.toString());
    state.activityRows = Array.isArray(data.calls) ? data.calls : [];
    renderActivity();
  }

  async function loadCatalog() {
    const q = document.getElementById("catalog-search").value.trim();
    const [appsData, toolsData] = await Promise.all([
      apiFetch("/api/apps"),
      apiFetch("/api/tools?limit=100&q=" + encodeURIComponent(q)),
    ]);
    renderAppsAndTools(appsData, toolsData);
  }

  async function loadMachines() {
    const data = await apiFetch("/api/machines");
    renderMachines(data.machines || []);
  }

  async function refreshAll() {
    try {
      await Promise.all([loadStats(), loadActivity(), loadCatalog(), loadMachines()]);
      if (!state.authFailed && !state.ws) connectWebSocket();
    } catch {}
  }

  function connectWebSocket() {
    if (state.authFailed) return;
    disconnectWebSocket();
    const gen = state.wsGen;

    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const qs = new URLSearchParams();
    if (state.filters.machine) qs.set("machine", state.filters.machine);
    if (state.filters.app) qs.set("app", state.filters.app);
    if (state.filters.source) qs.set("source", state.filters.source);
    if (state.filters.status === "error") qs.set("status", "error");
    const wsUrl = proto + "//" + location.host + "/api/events" + (qs.toString() ? "?" + qs.toString() : "");

    try {
      const ws = new WebSocket(wsUrl);
      state.ws = ws;
      ws.addEventListener("open", () => {
        if (state.wsGen !== gen) return;
        state.reconnectDelay = 1000;
        setLiveStatus("ok", "LIVE");
        state.wsPingTimer = setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) ws.send("ping");
        }, 25000);
      });
      ws.addEventListener("message", (ev) => {
        if (state.wsGen !== gen || ev.data === "pong") return;
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === "hello" && msg.catalog_version) {
            document.getElementById("catalog-version").textContent = "catalog v" + msg.catalog_version;
          } else if (msg.type === "call.recorded" && msg.call) {
            const c = msg.call;
            const matches =
              (!state.filters.machine || c.machine_id === state.filters.machine) &&
              (!state.filters.app || c.app === state.filters.app) &&
              (!state.filters.source || c.source === state.filters.source) &&
              (!state.filters.status || c.status === state.filters.status);
            if (matches) {
              state.activityRows.unshift(c);
              if (state.activityRows.length > 200) state.activityRows.length = 200;
              renderActivity();
            }
            scheduleStatsRefresh();
          } else if (msg.type === "catalog.changed") {
            if (msg.catalog_version) document.getElementById("catalog-version").textContent = "catalog v" + msg.catalog_version;
            loadCatalog().catch(() => {});
          } else if (msg.type === "session.created" || msg.type === "session.revoked") {
            loadMachines().catch(() => {});
          }
        } catch {}
      });
      ws.addEventListener("close", (ev) => {
        if (state.wsGen !== gen) return;
        if (state.wsPingTimer) { clearInterval(state.wsPingTimer); state.wsPingTimer = null; }
        state.ws = null;
        if (state.authFailed || ev.code === 4401 || ev.code === 4403) {
          state.authFailed = true;
          showAuthBanner(true);
          setLiveStatus("bad", "AUTH REQUIRED");
          return;
        }
        setLiveStatus("warn", "POLLING");
        state.wsReconnectTimer = setTimeout(connectWebSocket, Math.min(15000, state.reconnectDelay));
        state.reconnectDelay = Math.min(15000, state.reconnectDelay * 2);
      });
    } catch {
      setLiveStatus("warn", "POLLING");
    }
  }

  function selectTab(tab, pushHistory) {
    const valid = ["overview", "activity", "catalog", "machines"];
    const next = valid.includes(tab) ? tab : "overview";
    state.tab = next;
    for (const btn of document.querySelectorAll(".tab-btn")) btn.classList.toggle("active", btn.dataset.tab === next);
    for (const p of document.querySelectorAll(".panel")) p.classList.toggle("active", p.id === "panel-" + next);
    if (pushHistory && window.history?.pushState) {
      const targetPath = next === "overview" ? "/" : "/" + next;
      if (location.pathname !== targetPath) window.history.pushState({ tab: next }, "", targetPath);
    }
  }

  function tabFromPathname(pathname) {
    const seg = String(pathname || "/").replace(/^\/+/, "").split("/")[0];
    return seg === "activity" || seg === "catalog" || seg === "machines" ? seg : "overview";
  }

  document.getElementById("nav-tabs").addEventListener("click", (e) => {
    const btn = e.target.closest(".tab-btn");
    if (btn) selectTab(btn.dataset.tab, true);
  });
  document.getElementById("window-select").addEventListener("change", (e) => {
    state.windowHours = Number(e.target.value) || 24;
    loadStats().catch(() => {});
  });
  document.getElementById("refresh-btn").addEventListener("click", () => refreshAll());
  document.getElementById("apply-filters-btn").addEventListener("click", () => {
    state.filters.machine = document.getElementById("filter-machine").value.trim();
    state.filters.app = document.getElementById("filter-app").value.trim();
    state.filters.source = document.getElementById("filter-source").value;
    state.filters.status = document.getElementById("filter-status").value;
    loadActivity().catch(() => {});
    if (!state.authFailed) connectWebSocket();
  });
  document.getElementById("catalog-search-btn").addEventListener("click", () => loadCatalog().catch(() => {}));
  document.getElementById("catalog-search").addEventListener("keydown", (e) => {
    if (e.key === "Enter") loadCatalog().catch(() => {});
  });
  window.addEventListener("popstate", () => selectTab(tabFromPathname(location.pathname), false));

  selectTab(tabFromPathname(location.pathname), false);
  loadHealth();
  refreshAll();
})();
