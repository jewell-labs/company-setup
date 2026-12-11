/**
 * vercel-labs/json-render Catalog & Spec Builder for the Company Evals Dashboard.
 *
 * Follows the flat element-tree spec format defined by `@json-render/core`:
 *   { root: "<id>", elements: { "<id>": { type, props, children? } }, state: { ... } }
 *
 * Every visual component rendered on the dashboard is declared in `EVALS_CATALOG`
 * so both the Cloudflare Worker API (`/api/ui/dashboard`, `/api/stream`) and any
 * AI-generated UI views stay strictly type-safe and predictable.
 */

export const EVALS_CATALOG = {
  version: "1.0.0",
  framework: "vercel-labs/json-render",
  components: {
    DashboardShell: {
      description: "Top-level observability shell with live stream status badge and view tabs",
      slots: ["default"],
      props: ["title", "subtitle", "domain", "streamStatus", "lastUpdated", "activeTab"],
    },
    KpiGrid: {
      description: "Responsive grid of high-signal metric cards",
      slots: ["default"],
      props: ["columns"],
    },
    KpiCard: {
      description: "Single KPI metric card with trend/tone indicator",
      props: ["label", "value", "subtext", "tone"],
    },
    Section: {
      description: "Titled visual section container",
      slots: ["default"],
      props: ["title", "badge", "description"],
    },
    RoutingMatrix: {
      description: "Runtime model routing matrix by task_category (local vs cloud escalation)",
      props: ["decisions"],
    },
    CategoryBarChart: {
      description: "Rich SVG grouped bar chart comparing model pass rates & p50 latency per task category",
      props: ["categories", "models", "series"],
    },
    ModelLeaderboard: {
      description: "Ranked leaderboard table across models with inline pass-rate sparkbars and throughput",
      props: ["rows"],
    },
    LiveRunStream: {
      description: "Real-time streaming feed of recent eval runs with per-check inspection",
      props: ["runs", "maxRows"],
    },
    PlaygroundPanel: {
      description: "Interactive live eval runner streaming NDJSON events into D1 and the dashboard",
      props: ["defaultEndpoint", "suites", "models", "categories"],
    },
  },
};

/**
 * Build a complete `@json-render/core` UI spec from live D1 data.
 */
export function buildDashboardSpec({
  domain = "acme.example",
  recentRuns = [],
  aggregatedStats = [],
  routingDecisions = [],
  totalRuns = 0,
}) {
  const passedRuns = recentRuns.filter((r) => r.passed).length;
  const overallPassRate = recentRuns.length > 0 ? Math.round((passedRuns / recentRuns.length) * 100) : 0;
  const uniqueModels = [...new Set(aggregatedStats.map((s) => s.model))];
  const localQualified = routingDecisions.filter((d) => d.decision === "local").length;
  const avgDurationMs =
    recentRuns.length > 0
      ? Math.round(
          recentRuns.reduce((sum, r) => sum + (Number(r.duration_ms) || 0), 0) / recentRuns.length
        )
      : 0;

  // Build model leaderboard rows (collapsed across categories per model)
  const modelMap = new Map();
  for (const s of aggregatedStats) {
    let m = modelMap.get(s.model);
    if (!m) {
      m = {
        model: s.model,
        provider: s.provider,
        runs: 0,
        passed: 0,
        durations: [],
        tps: [],
        categories: 0,
      };
      modelMap.set(s.model, m);
    }
    m.runs += s.runs;
    m.passed += s.passed_raw;
    m.categories += 1;
    if (s.p50_duration_ms != null) m.durations.push(s.p50_duration_ms);
    if (s.p50_tps != null) m.tps.push(s.p50_tps);
  }

  const leaderboardRows = [...modelMap.values()]
    .map((m) => ({
      model: m.model,
      provider: m.provider,
      runs: m.runs,
      passRate: m.runs > 0 ? Math.round((m.passed / m.runs) * 100) : 0,
      p50DurationMs:
        m.durations.length > 0
          ? Math.round(m.durations.reduce((a, b) => a + b, 0) / m.durations.length)
          : null,
      avgTps:
        m.tps.length > 0
          ? Number((m.tps.reduce((a, b) => a + b, 0) / m.tps.length).toFixed(1))
          : null,
      categories: m.categories,
    }))
    .sort((a, b) => b.passRate - a.passRate || (a.p50DurationMs ?? 9e9) - (b.p50DurationMs ?? 9e9));

  // Build CategoryBarChart series
  const categories = [...new Set(aggregatedStats.map((s) => s.task_category))].sort();
  const series = categories.map((cat) => ({
    category: cat,
    bars: uniqueModels.map((model) => {
      const match = aggregatedStats.find((s) => s.task_category === cat && s.model === model);
      return {
        model,
        passRate: match ? Math.round(match.pass_rate * 100) : null,
        p50DurationMs: match ? match.p50_duration_ms : null,
        runs: match ? match.runs : 0,
      };
    }),
  }));

  return {
    catalogVersion: EVALS_CATALOG.version,
    framework: EVALS_CATALOG.framework,
    root: "shell",
    state: {
      totalRuns,
      overallPassRate,
      lastUpdated: new Date().toISOString(),
    },
    elements: {
      shell: {
        type: "DashboardShell",
        props: {
          title: "Company Evals & Model Routing",
          subtitle: "Cloudflare Workers + SQLite Durable Object + vercel-labs/json-render live telemetry",
          domain,
          streamStatus: "live",
          lastUpdated: new Date().toISOString(),
          activeTab: "dashboard",
        },
        children: ["kpis", "routing-sec", "chart-sec", "leaderboard-sec", "stream-sec", "playground-sec"],
      },
      kpis: {
        type: "KpiGrid",
        props: { columns: 4 },
        children: ["kpi-runs", "kpi-pass", "kpi-local", "kpi-latency"],
      },
      "kpi-runs": {
        type: "KpiCard",
        props: {
          label: "Total Eval Runs",
          value: String(totalRuns),
          subtext: `${uniqueModels.length} tracked model${uniqueModels.length === 1 ? "" : "s"}`,
          tone: "neutral",
        },
      },
      "kpi-pass": {
        type: "KpiCard",
        props: {
          label: "Recent Pass Rate",
          value: `${overallPassRate}%`,
          subtext: `${passedRuns}/${recentRuns.length} recent runs passed`,
          tone: overallPassRate >= 85 ? "good" : overallPassRate >= 60 ? "warn" : "bad",
        },
      },
      "kpi-local": {
        type: "KpiCard",
        props: {
          label: "Local-Qualified Tasks",
          value: `${localQualified}/${routingDecisions.length}`,
          subtext: "Pass >= 85% & N >= 3 (Wilson 90% LB >= 60%)",
          tone: localQualified > 0 ? "good" : "neutral",
        },
      },
      "kpi-latency": {
        type: "KpiCard",
        props: {
          label: "Avg E2E Duration",
          value: avgDurationMs > 0 ? `${(avgDurationMs / 1000).toFixed(1)}s` : "—",
          subtext: "Across recent eval runs",
          tone: "neutral",
        },
      },
      "routing-sec": {
        type: "Section",
        props: {
          title: "Runtime Model Routing Decisions",
          badge: "GET /api/recommend",
          description: "Live policy decisions per task_category (30d recency decay + Wilson lower bound)",
        },
        children: ["routing-matrix"],
      },
      "routing-matrix": {
        type: "RoutingMatrix",
        props: { decisions: routingDecisions },
      },
      "chart-sec": {
        type: "Section",
        props: {
          title: "Model Pass Rate by Task Category",
          badge: "json-render SVG",
          description: "Side-by-side accuracy comparison across cloud and local models",
        },
        children: ["cat-chart"],
      },
      "cat-chart": {
        type: "CategoryBarChart",
        props: { categories, models: uniqueModels, series },
      },
      "leaderboard-sec": {
        type: "Section",
        props: {
          title: "Model Leaderboard",
          badge: "SQLite Durable Object",
          description: "Aggregated pass rates, p50 latency, and decode throughput across all repos",
        },
        children: ["leaderboard"],
      },
      leaderboard: {
        type: "ModelLeaderboard",
        props: { rows: leaderboardRows },
      },
      "stream-sec": {
        type: "Section",
        props: {
          title: "Live Eval Stream",
          badge: "SSE /api/stream",
          description: "Incoming eval runs streamed in real time from CI, grok, pi, and playground",
        },
        children: ["run-stream"],
      },
      "run-stream": {
        type: "LiveRunStream",
        props: { runs: recentRuns.slice(0, 30), maxRows: 30 },
      },
      "playground-sec": {
        type: "Section",
        props: {
          title: "Live Eval Playground",
          badge: "POST /api/playground/run",
          description: "Execute live rule-compliance & NDJSON evals against any OpenAI-compatible endpoint and stream results into D1",
        },
        children: ["playground"],
      },
      playground: {
        type: "PlaygroundPanel",
        props: {
          defaultEndpoint: `https://omlx.${domain}/v1`,
          suites: [
            { id: "ndjson-script", label: "00-core: Bun + Typed NDJSON Script", task_category: "vague-script" },
            { id: "rule-mermaid", label: "00-core: Canonical Rule + Mermaid Diagram", task_category: "rule-edit" },
            { id: "secret-hygiene", label: "00-core: Secret Hygiene Check", task_category: "secret-hygiene" },
            { id: "custom", label: "Custom Prompt + Regex Assertion", task_category: "scoped-edit" },
          ],
          models: uniqueModels.length > 0
            ? uniqueModels
            : ["Qwen3.5-9B-4bit", "granite-4.0-h-micro-4bit", "Llama-3.2-3B-Instruct-4bit"],
          categories: ["vague-script", "rule-edit", "secret-hygiene", "semver-commit", "spa-scaffold", "scoped-edit", "unit-test"],
        },
      },
    },
  };
}
