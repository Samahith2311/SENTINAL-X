// Incidents List View per SPEC §9 and §14
import React, { useState } from "react";
import { Link } from "react-router-dom";
import { useLive } from "../hooks/useLive";
import { api } from "../lib/api";
import { DataTable } from "../components/common/DataTable";
import { SeverityChip } from "../components/common/SeverityChip";
import { IpCell } from "../components/common/IpCell";
import { TimeCell } from "../components/common/TimeCell";
import { TableSkeleton } from "../components/common/Skeleton";
import { ErrorState } from "../components/common/ErrorState";

const INCIDENTS_EVENTS = ["incident", "risk", "alert"];

export function Incidents() {
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");

  const queryParams = new URLSearchParams();
  if (statusFilter) queryParams.set("status", statusFilter);
  if (severityFilter) queryParams.set("severity", severityFilter);

  const { data, loading, error, reload } = useLive(
    () => api.getIncidents(queryParams.toString()),
    INCIDENTS_EVENTS,
    [statusFilter, severityFilter]
  );

  const incidents = data?.incidents || [];

  const columns = [
    {
      header: "Incident ID",
      field: "incident_id",
      className: "w-36",
      render: (val) => (
        <Link
          to={`/incidents/${val}`}
          className="font-mono text-accent hover:underline"
        >
          {val}
        </Link>
      ),
    },
    {
      header: "Attacker source",
      field: "source_ip",
      className: "w-40",
      render: (val) => <IpCell ip={val} />,
    },
    {
      header: "Severity",
      field: "severity",
      className: "w-28",
      render: (val) => <SeverityChip severity={val} />,
    },
    {
      header: "Effective risk",
      field: "risk_effective",
      className: "w-32",
      render: (val, row) => (
        <div className="font-mono tabular-nums inline-flex items-center gap-2">
          <span
            className={`font-medium ${
              val >= 75
                ? "text-critical"
                : val >= 50
                ? "text-high"
                : val >= 25
                ? "text-medium"
                : "text-low"
            }`}
          >
            {val}
          </span>
          <span className="text-xs text-muted font-normal">({row.risk_score} raw)</span>
        </div>
      ),
    },
    {
      header: "Categories",
      field: "categories",
      render: (val) => (
        <span className="text-muted text-xs truncate max-w-xs block">
          {val?.join(", ") || "—"}
        </span>
      ),
    },
    {
      header: "Status",
      field: "status",
      className: "w-28",
      render: (val) => (
        <span className="text-xs font-mono text-text">{val}</span>
      ),
    },
    {
      header: "Last seen",
      field: "last_seen",
      className: "w-32",
      render: (val) => <TimeCell timestamp={val} />,
    },
  ];

  return (
    <div className="space-y-6">
      {/* Title & Filter Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-medium text-text">Incidents</h1>
          <p className="text-xs text-muted mt-1">
            Campaign-level dossiers correlated by attacker source IP
          </p>
        </div>

        {/* Filter Controls */}
        <div className="flex items-center gap-2">
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="h-8 px-3 text-xs bg-surface border border-border rounded text-text focus:outline-none focus:ring-1 focus:ring-accent"
          >
            <option value="">All statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="contained">Contained</option>
            <option value="resolved">Resolved</option>
            <option value="closed">Closed</option>
          </select>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="h-8 px-3 text-xs bg-surface border border-border rounded text-text focus:outline-none focus:ring-1 focus:ring-accent"
          >
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
      </div>

      {/* Main Table */}
      {loading && !data ? (
        <TableSkeleton rows={8} cols={7} />
      ) : error && !data ? (
        <ErrorState title="Failed to load incidents" error={error} onRetry={reload} />
      ) : (
        <DataTable
          columns={columns}
          data={incidents}
          keyField="incident_id"
          emptyMessage="No incidents match the current filters. REDLAB campaigns create correlated records."
          pageSize={20}
        />
      )}
    </div>
  );
}
