// Alerts Management Page per SPEC §13 and §14
import React, { useState } from "react";
import { Link } from "react-router-dom";
import { Check, CheckCheck } from "lucide-react";
import { useLive } from "../hooks/useLive";
import { api } from "../lib/api";
import { DataTable } from "../components/common/DataTable";
import { SeverityChip } from "../components/common/SeverityChip";
import { IpCell } from "../components/common/IpCell";
import { TimeCell } from "../components/common/TimeCell";
import { TableSkeleton } from "../components/common/Skeleton";
import { ErrorState } from "../components/common/ErrorState";

const ALERTS_EVENTS = ["alert", "incident"];

export function Alerts() {
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [ruleFilter, setRuleFilter] = useState("");

  const queryParams = new URLSearchParams();
  if (statusFilter) queryParams.set("status", statusFilter);
  if (severityFilter) queryParams.set("severity", severityFilter);
  if (ruleFilter) queryParams.set("rule_id", ruleFilter);

  const { data, loading, error, reload } = useLive(
    () => api.getAlerts(queryParams.toString()),
    ALERTS_EVENTS,
    [statusFilter, severityFilter, ruleFilter]
  );

  const alerts = data?.alerts || [];

  const handleUpdateStatus = async (alertId, newStatus) => {
    try {
      await api.updateAlert(alertId, newStatus);
      reload();
    } catch (err) {
      alert(`Failed to update alert: ${err.message}`);
    }
  };

  const columns = [
    {
      header: "Alert ID",
      field: "alert_id",
      className: "w-36",
      render: (val) => <span className="font-mono font-medium text-accent">{val}</span>,
    },
    {
      header: "Rule ID",
      field: "rule_id",
      className: "w-32",
      render: (val) => <span className="font-mono font-medium text-text">{val}</span>,
    },
    {
      header: "Category",
      field: "category",
      className: "w-32",
      render: (val) => <span className="text-muted capitalize text-xs">{val}</span>,
    },
    {
      header: "Severity",
      field: "severity",
      className: "w-28",
      render: (val) => <SeverityChip severity={val} />,
    },
    {
      header: "Attacker source",
      field: "source_ip",
      className: "w-36",
      render: (val) => <IpCell ip={val} />,
    },
    {
      header: "Occurrences",
      field: "occurrence_count",
      className: "w-28",
      render: (val) => <span className="font-mono tabular-nums font-medium text-text">{val}</span>,
    },
    {
      header: "Detection latency",
      field: "detection_latency_ms",
      className: "w-36",
      render: (val) => (
        <span className="font-mono tabular-nums text-muted text-xs">{val} ms</span>
      ),
    },
    {
      header: "Incident",
      field: "incident_id",
      className: "w-32",
      render: (val) => (
        <Link to={`/incidents/${val}`} className="font-mono text-accent hover:underline">
          {val}
        </Link>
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
      header: "Actions",
      className: "w-36",
      sortable: false,
      render: (_, row) => (
        <div className="flex items-center gap-2">
          {row.status === "new" && (
            <button
              type="button"
              onClick={() => handleUpdateStatus(row.alert_id, "acknowledged")}
              className="p-1 text-muted hover:text-accent rounded hover:bg-raised transition-colors"
              title="Acknowledge alert"
            >
              <Check className="w-3.5 h-3.5" />
            </button>
          )}
          {row.status !== "closed" && (
            <button
              type="button"
              onClick={() => handleUpdateStatus(row.alert_id, "closed")}
              className="p-1 text-muted hover:text-text rounded hover:bg-raised transition-colors"
              title="Close alert"
            >
              <CheckCheck className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      {/* Title & Filter Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-medium text-text">Alerts</h1>
          <p className="text-xs text-muted mt-1">
            Rule evaluations deduplicated by incident_id and rule_id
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
            <option value="new">New</option>
            <option value="acknowledged">Acknowledged</option>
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

          <select
            value={ruleFilter}
            onChange={(e) => setRuleFilter(e.target.value)}
            className="h-8 px-3 text-xs bg-surface border border-border rounded text-text focus:outline-none focus:ring-1 focus:ring-accent font-mono"
          >
            <option value="">All rules</option>
            <option value="DET-AUTH">DET-AUTH</option>
            <option value="DET-RECON">DET-RECON</option>
            <option value="DET-INJ">DET-INJ</option>
            <option value="DET-RATE">DET-RATE</option>
            <option value="DET-UA">DET-UA</option>
            <option value="DET-API">DET-API</option>
            <option value="DET-MULTI">DET-MULTI</option>
          </select>
        </div>
      </div>

      {loading && !data ? (
        <TableSkeleton rows={8} cols={8} />
      ) : error && !data ? (
        <ErrorState title="Failed to load alerts" error={error} onRetry={reload} />
      ) : (
        <DataTable
          columns={columns}
          data={alerts}
          keyField="alert_id"
          emptyMessage="No alerts match the current filters"
          pageSize={20}
        />
      )}
    </div>
  );
}
