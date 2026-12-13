// Network Summary Page per SPEC §13 and §14: Aggregations over events collection
import React from "react";
import { useTimeRange } from "../context/TimeRangeContext";
import { useLive } from "../hooks/useLive";
import { api } from "../lib/api";
import { IpCell } from "../components/common/IpCell";
import { CardSkeleton, TableSkeleton } from "../components/common/Skeleton";
import { ErrorState } from "../components/common/ErrorState";

const NETWORK_EVENTS = ["event", "block"];

export function Network() {
  const { timeRange } = useTimeRange();

  const { data, loading, error, reload } = useLive(
    () => api.getNetworkSummary(timeRange),
    NETWORK_EVENTS,
    [timeRange]
  );

  if (loading && !data) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          {Array.from({ length: 4 }).map((_, i) => (
            <CardSkeleton key={i} />
          ))}
        </div>
        <TableSkeleton rows={6} cols={4} />
      </div>
    );
  }

  if (error && !data) {
    return <ErrorState title="Failed to load network summary" error={error} onRetry={reload} />;
  }

  const summary = data?.summary || {};
  const topSources = data?.top_sources || [];
  const topEndpoints = data?.top_endpoints || [];
  const methods = data?.methods || [];
  const statusCodes = data?.status_codes || [];

  return (
    <div className="space-y-6">
      {/* Title */}
      <div>
        <h1 className="text-lg font-medium text-text">Network</h1>
        <p className="text-xs text-muted mt-1">
          Traffic patterns aggregated from the events collection ({timeRange})
        </p>
      </div>

      {/* Summary KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="p-4 bg-surface border border-border rounded-lg flex flex-col justify-between">
          <div className="text-muted text-xs">Total occurrences</div>
          <div className="mt-2 text-2xl font-mono font-medium text-text tabular-nums">
            {summary.total_occurrences?.toLocaleString() ?? 0}
          </div>
          <div className="text-xs text-muted mt-1">Observed requests ({timeRange})</div>
        </div>

        <div className="p-4 bg-surface border border-border rounded-lg flex flex-col justify-between">
          <div className="text-muted text-xs">Distinct source IPs</div>
          <div className="mt-2 text-2xl font-mono font-medium text-text tabular-nums">
            {summary.distinct_sources ?? 0}
          </div>
          <div className="text-xs text-muted mt-1">Unique connecting client hosts</div>
        </div>

        <div className="p-4 bg-surface border border-border rounded-lg flex flex-col justify-between">
          <div className="text-muted text-xs">Target endpoints</div>
          <div className="mt-2 text-2xl font-mono font-medium text-text tabular-nums">
            {summary.distinct_endpoints ?? 0}
          </div>
          <div className="text-xs text-muted mt-1">Unique normalized paths probed</div>
        </div>

        <div className="p-4 bg-surface border border-border rounded-lg flex flex-col justify-between">
          <div className="text-muted text-xs">Fingerprint groups</div>
          <div className="mt-2 text-2xl font-mono font-medium text-text tabular-nums">
            {summary.total_groups ?? 0}
          </div>
          <div className="text-xs text-muted mt-1">Unique sha1 event clusters</div>
        </div>
      </div>

      {/* Top Sources & Top Endpoints */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Top Sources */}
        <div className="bg-surface border border-border rounded-lg p-5">
          <h2 className="text-sm font-medium text-text mb-4">
            Top connecting source IPs
          </h2>
          {topSources.length === 0 ? (
            <div className="text-center py-6 text-xs text-muted">No source IPs recorded in window</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead className="border-b border-border text-muted font-medium">
                  <tr>
                    <th className="px-3 py-2">Source IP</th>
                    <th className="px-3 py-2">Occurrences</th>
                    <th className="px-3 py-2">Clusters</th>
                    <th className="px-3 py-2">Blocked</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {topSources.map((s) => (
                    <tr key={s.source_ip} className="hover:bg-raised/50">
                      <td className="px-3 py-3">
                        <IpCell ip={s.source_ip} />
                      </td>
                      <td className="px-3 py-3 font-mono tabular-nums text-text">
                        {s.occurrences}
                      </td>
                      <td className="px-3 py-3 font-mono tabular-nums text-muted">{s.groups}</td>
                      <td className="px-3 py-3 font-mono tabular-nums text-critical">
                        {s.blocked > 0 ? s.blocked : "0"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Top Endpoints */}
        <div className="bg-surface border border-border rounded-lg p-5">
          <h2 className="text-sm font-medium text-text mb-4">
            Top targeted normalized endpoints
          </h2>
          {topEndpoints.length === 0 ? (
            <div className="text-center py-6 text-xs text-muted">No endpoints recorded in window</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead className="border-b border-border text-muted font-medium">
                  <tr>
                    <th className="px-3 py-2">Normalized path</th>
                    <th className="px-3 py-2">Occurrences</th>
                    <th className="px-3 py-2">Groups</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border font-mono text-xs">
                  {topEndpoints.map((ep) => (
                    <tr key={ep.endpoint} className="hover:bg-raised/50">
                      <td className="px-3 py-3 text-text">{ep.endpoint}</td>
                      <td className="px-3 py-3 text-text tabular-nums">
                        {ep.occurrences}
                      </td>
                      <td className="px-3 py-3 text-muted tabular-nums">{ep.groups}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Bottom Grid: HTTP Methods & Status Codes */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Methods */}
        <div className="bg-surface border border-border rounded-lg p-5">
          <h2 className="text-sm font-medium text-text mb-4">
            HTTP method distribution
          </h2>
          <div className="space-y-2">
            {methods.map((m) => (
              <div key={m.method} className="flex items-center justify-between text-xs font-mono">
                <span className="text-text">{m.method}</span>
                <span className="text-muted tabular-nums">{m.count} hits</span>
              </div>
            ))}
          </div>
        </div>

        {/* Status Codes */}
        <div className="bg-surface border border-border rounded-lg p-5">
          <h2 className="text-sm font-medium text-text mb-4">
            HTTP response status breakdown
          </h2>
          <div className="space-y-2">
            {statusCodes.map((sc) => (
              <div key={sc.status_code} className="flex items-center justify-between text-xs font-mono">
                <span className="inline-flex items-center gap-2 text-text">
                  <span
                    className={`w-1.5 h-1.5 rounded-full ${
                      sc.status_code < 300
                        ? "bg-success"
                        : sc.status_code === 403 || sc.status_code === 429
                        ? "bg-critical"
                        : "bg-muted"
                    }`}
                  />
                  HTTP {sc.status_code}
                </span>
                <span className="text-muted tabular-nums">{sc.count} responses</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
