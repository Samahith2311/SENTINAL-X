// Dashboard per SPEC §14: KPI strip, incident queue, charts, containment, top rules, live feed
import React from "react";
import { Link } from "react-router-dom";
import { ArrowRight } from "lucide-react";
import {
  ResponsiveContainer,
  Bar,
  ReferenceLine,
  ComposedChart,
  Area,
  Line,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  Legend,
} from "recharts";
import { useTimeRange } from "../context/TimeRangeContext";
import { useLive } from "../hooks/useLive";
import { api } from "../lib/api";
import { SeverityChip } from "../components/common/SeverityChip";
import { IpCell } from "../components/common/IpCell";
import { TimeCell } from "../components/common/TimeCell";
import { TableSkeleton, CardSkeleton } from "../components/common/Skeleton";
import { ErrorState } from "../components/common/ErrorState";

const DASHBOARD_EVENTS = ["event", "alert", "incident", "risk", "block", "response"];

const TOOLTIP_STYLE = {
  contentStyle: {
    backgroundColor: "var(--surface)",
    borderColor: "var(--border)",
    borderRadius: "8px",
    fontSize: "12px",
    color: "var(--text)",
  },
  itemStyle: { padding: "2px 0" },
};
const AXIS = { stroke: "var(--chart-axis)", fontSize: 11, tickLine: false, axisLine: false };

const riskTone = (r) => (r >= 75 ? "critical" : r >= 50 ? "high" : r >= 25 ? "medium" : "low");
const TONE_TEXT = { critical: "text-critical", high: "text-high", medium: "text-medium", low: "text-low" };
const TONE_BAR = { critical: "bg-critical", high: "bg-high", medium: "bg-medium", low: "bg-low" };
const TONE_BORDER = {
  critical: "border-l-critical",
  high: "border-l-high",
  medium: "border-l-medium",
  low: "border-l-low",
};
const ACTION_DOT = { blocked: "bg-critical", rate_limited: "bg-high" };

// Charts auto-refresh on this interval so decaying risk and the "now" bucket stay current
// even when no new SSE event arrives.
const LIVE_REFRESH_MS = 15000;

// Bucket timestamps arrive as UTC ISO strings; label them in the analyst's local time.
function fmtTick(ts, range) {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return "";
  if (range === "7d") {
    return `${d.toLocaleDateString([], { weekday: "short" })} ${d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })}`;
  }
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
}

function ChartTooltip({ active, payload, label, range, rows }) {
  if (!active || !payload?.length) return null;
  const p = payload[0].payload;
  return (
    <div className="rounded-lg border border-border bg-surface px-3 py-2 text-xs shadow-lg">
      <div className="font-mono text-muted mb-1">{fmtTick(p.ts, range)}</div>
      {rows(p).map(([name, value, color]) => (
        <div key={name} className="flex items-center justify-between gap-6 py-0.5">
          <span className="inline-flex items-center gap-2 text-muted">
            {color && <span className="w-2 h-2 rounded-sm" style={{ background: color }} />}
            {name}
          </span>
          <span className="font-mono tabular-nums text-text">{value}</span>
        </div>
      ))}
    </div>
  );
}

function Section({ title, hint, to, linkLabel, className = "", children }) {
  return (
    <section className={`bg-surface border border-border rounded-lg p-5 ${className}`}>
      <div className="flex items-start justify-between gap-4 mb-4">
        <div>
          <h2 className="text-sm font-medium text-text">{title}</h2>
          {hint && <p className="text-xs text-muted mt-1">{hint}</p>}
        </div>
        {to && (
          <Link to={to} className="text-xs text-accent hover:underline inline-flex items-center gap-1 shrink-0">
            <span>{linkLabel}</span>
            <ArrowRight className="w-3 h-3" aria-hidden="true" />
          </Link>
        )}
      </div>
      {children}
    </section>
  );
}

function Empty({ children }) {
  return <div className="py-8 text-center text-xs text-muted">{children}</div>;
}

const TH = "px-3 py-2 font-medium";

export function Dashboard() {
  const { timeRange } = useTimeRange();

  const { data, loading, error, reload } = useLive(
    () => api.getDashboard(timeRange),
    DASHBOARD_EVENTS,
    [timeRange]
  );

  React.useEffect(() => {
    const id = setInterval(() => {
      if (!document.hidden) reload();
    }, LIVE_REFRESH_MS);
    return () => clearInterval(id);
  }, [reload]);

  if (loading && !data) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
          {Array.from({ length: 6 }).map((_, i) => (
            <CardSkeleton key={i} />
          ))}
        </div>
        <TableSkeleton rows={6} cols={5} />
      </div>
    );
  }

  if (error && !data) {
    return <ErrorState title="Failed to load SOC dashboard" error={error} onRetry={reload} />;
  }

  const kpi = data?.kpi || {};
  const incidents = data?.incident_queue || [];
  const volume = data?.volume || [];
  const riskTrend = data?.risk_trend || [];
  const topRules = (data?.top_rules || []).slice(0, 5);
  const containment = data?.active_containment || [];
  const liveFeed = data?.live_feed || [];

  const hasVolume = volume.some((v) => (v.total || v.low + v.medium + v.high + v.critical) > 0);
  const hasRiskTrend = riskTrend.some((r) => r.max_risk > 0 || r.avg_risk > 0 || (r.incidents || 0) > 0 || (r.count || 0) > 0);
  const maxRuleCount = Math.max(1, ...topRules.map((r) => r.count));
  const latency = kpi.detection_latency;

  const tiles = [
    { label: "Occurrences", value: kpi.occurrences?.toLocaleString() ?? 0, note: `Raw hits, ${timeRange}` },
    { label: "Event groups", value: kpi.event_groups?.toLocaleString() ?? 0, note: "Fingerprinted clusters" },
    {
      label: "Open alerts",
      value: kpi.open_alerts?.total ?? 0,
      note: `${kpi.open_alerts?.critical ?? 0} critical, ${kpi.open_alerts?.high ?? 0} high`,
    },
    { label: "Open incidents", value: kpi.open_incidents ?? 0, note: `${incidents.length} in queue` },
    { label: "Active blocks", value: kpi.active_blocks ?? 0, note: "Enforced at app proxy" },
    {
      label: "Detection latency",
      value: latency?.sample_count > 0 ? `${latency.median_ms} ms` : "n = 0",
      note: latency?.sample_count > 0 ? `p95 ${latency.p95_ms} ms, n = ${latency.sample_count}` : "Unmeasured in window",
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2">
        <div>
          <h1 className="text-lg font-medium text-text">Overview</h1>
          <p className="text-xs text-muted mt-1">Correlation window: {timeRange}</p>
        </div>
        <div className="text-xs font-mono text-muted">
          Updated {new Date(data?.generated_at || Date.now()).toLocaleTimeString([], { hour12: false })}
        </div>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        {tiles.map((t) => (
          <div key={t.label} className="p-4 bg-surface border border-border rounded-lg">
            <div className="text-xs text-muted">{t.label}</div>
            <div className="mt-2 text-2xl font-mono font-medium text-text tabular-nums">{t.value}</div>
            <div className="text-xs text-muted mt-1">{t.note}</div>
          </div>
        ))}
      </div>

      <Section
        title="Incident queue"
        hint="Ordered by effective risk. Risk decays with a 30 minute half-life while the attacker is inactive."
        to="/incidents"
        linkLabel="View all"
      >
        {incidents.length === 0 ? (
          <Empty>No active incidents. Scenarios run from REDLAB appear here automatically.</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="text-muted border-b border-border">
                <tr>
                  <th className={TH}>Incident</th>
                  <th className={TH}>Source</th>
                  <th className={TH}>Severity</th>
                  <th className={TH}>Effective risk</th>
                  <th className={TH}>Categories</th>
                  <th className={TH}>Status</th>
                  <th className={TH}>Last seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {incidents.slice(0, 5).map((inc) => {
                  const tone = riskTone(inc.risk_effective);
                  return (
                    <tr
                      key={inc.incident_id}
                      className={`hover:bg-raised/60 transition-colors border-l-2 ${TONE_BORDER[inc.severity] || "border-l-low"}`}
                    >
                      <td className="px-3 py-3 font-mono">
                        <Link to={`/incidents/${inc.incident_id}`} className="text-accent hover:underline">
                          {inc.incident_id}
                        </Link>
                      </td>
                      <td className="px-3 py-3">
                        <IpCell ip={inc.source_ip} />
                      </td>
                      <td className="px-3 py-3">
                        <SeverityChip severity={inc.severity} />
                      </td>
                      <td className="px-3 py-3 font-mono tabular-nums">
                        <div className="flex items-center gap-3">
                          <span className={`w-8 font-medium ${TONE_TEXT[tone]}`}>{inc.risk_effective}</span>
                          <div className="w-20 h-1 bg-raised rounded-full overflow-hidden">
                            <div
                              className={`h-full rounded-full ${TONE_BAR[tone]}`}
                              style={{ width: `${Math.min(100, Math.max(0, inc.risk_effective))}%` }}
                            />
                          </div>
                          <span className="text-[11px] text-muted">{inc.risk_score} raw</span>
                        </div>
                      </td>
                      <td className="px-3 py-3 text-muted">{inc.categories?.join(", ") || "—"}</td>
                      <td className="px-3 py-3 font-mono text-muted">{inc.status}</td>
                      <td className="px-3 py-3">
                        <TimeCell timestamp={inc.last_seen} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Section
          title={`Event volume, ${timeRange}`}
          hint="Decoy-endpoint requests per bucket by severity, with alerts raised on the right axis. Refreshes live."
          className="lg:col-span-2"
        >
          {!hasVolume ? (
            <Empty>No telemetry recorded in this window.</Empty>
          ) : (
            <div className="h-[280px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <ComposedChart data={volume} margin={{ top: 8, right: 0, left: -16, bottom: 0 }}>
                  <CartesianGrid stroke="var(--chart-grid)" vertical={false} />
                  <XAxis
                    dataKey="ts"
                    {...AXIS}
                    tickFormatter={(ts) => fmtTick(ts, timeRange)}
                    interval="preserveStartEnd"
                    minTickGap={28}
                  />
                  <YAxis yAxisId="events" {...AXIS} allowDecimals={false} />
                  <YAxis yAxisId="alerts" orientation="right" {...AXIS} allowDecimals={false} width={28} />
                  <Tooltip
                    cursor={{ fill: "var(--raised)" }}
                    content={
                      <ChartTooltip
                        range={timeRange}
                        rows={(p) => [
                          ["Critical", p.critical, "var(--critical)"],
                          ["High", p.high, "var(--high)"],
                          ["Medium", p.medium, "var(--medium)"],
                          ["Low", p.low, "var(--low)"],
                          ["Total events", p.total],
                          ["Blocked at proxy", p.blocked],
                          ["Alerts raised", p.alerts],
                        ]}
                      />
                    }
                  />
                  <Legend wrapperStyle={{ fontSize: "12px", paddingTop: "8px" }} />
                  <Bar yAxisId="events" dataKey="low" name="Low" stackId="sev" fill="var(--low)" isAnimationActive animationDuration={400} />
                  <Bar yAxisId="events" dataKey="medium" name="Medium" stackId="sev" fill="var(--medium)" isAnimationActive animationDuration={400} />
                  <Bar yAxisId="events" dataKey="high" name="High" stackId="sev" fill="var(--high)" isAnimationActive animationDuration={400} />
                  <Bar yAxisId="events" dataKey="critical" name="Critical" stackId="sev" fill="var(--critical)" isAnimationActive animationDuration={400} />
                  <Line yAxisId="alerts" type="monotone" dataKey="alerts" name="Alerts raised (right axis)" stroke="var(--text)" strokeWidth={1.5} dot={{ r: 2 }} isAnimationActive animationDuration={400} />
                </ComposedChart>
              </ResponsiveContainer>
            </div>
          )}
        </Section>

        <Section
          title={`Campaign risk, ${timeRange}`}
          hint="Peak and average incident risk per bucket. After a campaign goes quiet its risk decays on a 30 minute half-life."
        >
          {!hasRiskTrend ? (
            <Empty>No incident risk recorded in this window.</Empty>
          ) : (
            <div className="h-[280px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <ComposedChart data={riskTrend} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                  <CartesianGrid stroke="var(--chart-grid)" vertical={false} />
                  <XAxis
                    dataKey="ts"
                    {...AXIS}
                    tickFormatter={(ts) => fmtTick(ts, timeRange)}
                    interval="preserveStartEnd"
                    minTickGap={28}
                  />
                  <YAxis {...AXIS} domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} />
                  <ReferenceLine y={75} stroke="var(--critical)" strokeDasharray="4 4" strokeOpacity={0.6} label={{ value: "Critical", position: "insideTopRight", fill: "var(--critical)", fontSize: 10 }} />
                  <ReferenceLine y={50} stroke="var(--high)" strokeDasharray="4 4" strokeOpacity={0.6} label={{ value: "High", position: "insideTopRight", fill: "var(--high)", fontSize: 10 }} />
                  <Tooltip
                    content={
                      <ChartTooltip
                        range={timeRange}
                        rows={(p) => [
                          ["Peak risk", p.max_risk],
                          ["Average risk", p.avg_risk],
                          ["Campaigns active", p.incidents],
                        ]}
                      />
                    }
                  />
                  <Legend wrapperStyle={{ fontSize: "12px", paddingTop: "8px" }} />
                  <Area type="monotone" dataKey="max_risk" name="Peak risk" stroke="var(--accent)" strokeWidth={2} fill="var(--accent)" fillOpacity={0.12} isAnimationActive animationDuration={400} />
                  <Line type="monotone" dataKey="avg_risk" name="Average risk" stroke="var(--muted)" strokeWidth={1.5} dot={false} isAnimationActive animationDuration={400} />
                </ComposedChart>
              </ResponsiveContainer>
            </div>
          )}
        </Section>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Section
          title="Active containment"
          hint="HTTP 403 blocks with time left before they expire."
          to="/response"
          linkLabel="Manage"
          className="lg:col-span-2"
        >
          {containment.length === 0 ? (
            <Empty>No active blocks. Review containment proposals in Response.</Empty>
          ) : (
            <ul className="divide-y divide-border">
              {containment.map((blk) => (
                <li key={blk.source_ip} className="py-3 flex items-center justify-between text-xs">
                  <div className="flex items-center gap-2">
                    <IpCell ip={blk.source_ip} />
                    <span className="text-[11px] text-muted">{blk.kind || "block"}</span>
                  </div>
                  <div className="flex items-center gap-4">
                    <span className="font-mono tabular-nums text-text">{blk.remaining_seconds}s left</span>
                    <TimeCell timestamp={blk.expires_at} />
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Section>

        <Section title={`Top rules, ${timeRange}`} hint="Alert firings per detection rule." to="/rules" linkLabel="All rules">
          {topRules.length === 0 ? (
            <Empty>No rules fired in this window.</Empty>
          ) : (
            <ul className="space-y-3">
              {topRules.map((r) => (
                <li key={r.rule_id}>
                  <div className="flex items-baseline justify-between text-xs">
                    <span className="font-mono text-text">{r.rule_id}</span>
                    <span className="font-mono tabular-nums text-muted">{r.count}</span>
                  </div>
                  <div className="mt-1 h-1 bg-raised rounded-full overflow-hidden">
                    <div className="h-full bg-accent rounded-full" style={{ width: `${(r.count / maxRuleCount) * 100}%` }} />
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Section>
      </div>

      <Section
        title="Live telemetry feed"
        hint="Latest 25 sanitized events from decoy sensors."
        to="/events"
        linkLabel="Explore telemetry"
      >
        {liveFeed.length === 0 ? (
          <Empty>Waiting for requests. Send traffic to /lab/* to see events arrive.</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="text-muted border-b border-border">
                <tr>
                  <th className={TH}>Time</th>
                  <th className={TH}>Source</th>
                  <th className={TH}>Method</th>
                  <th className={TH}>Endpoint</th>
                  <th className={TH}>Action</th>
                  <th className={TH}>Status</th>
                  <th className={TH}>Rules</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {liveFeed.map((ev, i) => (
                  <tr key={ev.fingerprint || i} className="hover:bg-raised/60 transition-colors">
                    <td className="px-3 py-2 whitespace-nowrap">
                      <TimeCell timestamp={ev.time} />
                    </td>
                    <td className="px-3 py-2">
                      <IpCell ip={ev.source_ip} />
                    </td>
                    <td className="px-3 py-2 font-mono text-text">{ev.method}</td>
                    <td className="px-3 py-2 font-mono text-muted">{ev.endpoint}</td>
                    <td className="px-3 py-2">
                      <span className="inline-flex items-center gap-2">
                        <span className={`w-2 h-2 rounded-full ${ACTION_DOT[ev.action] || "bg-success"}`} aria-hidden="true" />
                        <span>{ev.action?.replace("_", " ")}</span>
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono tabular-nums text-muted">{ev.status_code}</td>
                    <td className="px-3 py-2 font-mono text-muted">
                      {ev.rule_ids?.length > 0 ? ev.rule_ids.join(", ") : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>
    </div>
  );
}
