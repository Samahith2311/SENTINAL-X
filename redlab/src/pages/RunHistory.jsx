// Run History Page per SPEC §15: Real stage states, honest outcomes, and timestamps
import React, { useState, useEffect } from "react";
import { History, RefreshCw, CheckCircle2, XCircle, AlertCircle, Ban } from "lucide-react";
import { redlabApi } from "../lib/api";

export function RunHistory() {
  const [runs, setRuns] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchRuns = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await redlabApi.getRuns();
      setRuns(data.runs || []);
    } catch (err) {
      setError(err.message || "Failed to load run history");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchRuns();
  }, []);

  const formatOutcome = (run) => {
    const status = run.state || run.status || "unknown";
    if (status === "cancelled") {
      return (
        <span className="flex items-center gap-1 text-warm font-mono text-xs font-medium">
          <Ban className="w-4 h-4" /> Cancelled
        </span>
      );
    }
    if (status === "failed") {
      return (
        <span className="flex items-center gap-1 text-coral font-mono text-xs font-medium">
          <XCircle className="w-4 h-4" /> Failed
        </span>
      );
    }
    if (run.containment_applied || run.is_blocked) {
      return (
        <span className="flex items-center gap-1 text-critical font-mono text-xs font-medium">
          <AlertCircle className="w-4 h-4" /> Blocked (403)
        </span>
      );
    }
    if (run.is_control) {
      return (
        <span className="flex items-center gap-1 text-success font-mono text-xs font-medium">
          <CheckCircle2 className="w-4 h-4" /> Control pass
        </span>
      );
    }
    if ((run.rules_fired || []).length > 0) {
      return (
        <span className="flex items-center gap-1 text-success font-mono text-xs font-medium">
          <CheckCircle2 className="w-4 h-4" /> Detected
        </span>
      );
    }
    return (
      <span className="flex items-center gap-1 text-muted font-mono text-xs font-medium">
        Undetected
      </span>
    );
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-border pb-4">
        <div>
          <h1 className="text-xl font-medium text-text flex items-center gap-2">
            <History className="w-5 h-5 text-muted" />
            Simulation run history
          </h1>
          <p className="text-xs text-muted mt-1">
            Historical audit log of scenario executions, observed requests, and control plane detections
          </p>
        </div>
        <button
          onClick={fetchRuns}
          disabled={loading}
          className="flex items-center gap-2 h-8 px-3 bg-raised hover:bg-border border border-border text-xs text-text font-medium rounded-md transition-colors self-start sm:self-auto"
        >
          <RefreshCw className={`w-4 h-4 text-muted ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {/* Runs Table */}
      {loading ? (
        <div className="space-y-2">
          <div className="h-10 bg-surface rounded-md border border-border" />
          <div className="h-14 bg-surface rounded-md border border-border" />
          <div className="h-14 bg-surface rounded-md border border-border" />
        </div>
      ) : error ? (
        <div className="p-6 bg-surface border border-coral rounded-lg text-center text-xs text-coral">
          {error}
        </div>
      ) : runs.length === 0 ? (
        <div className="p-8 bg-surface border border-border rounded-lg text-center text-xs text-muted">
          No simulation runs recorded yet. Execute a scenario from the library or terminal to view records.
        </div>
      ) : (
        <div className="bg-surface border border-border rounded-lg overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse tabular-nums">
            <thead className="bg-raised border-b border-border text-muted font-medium">
              <tr>
                <th className="px-4 py-3">Run ID / scenario</th>
                <th className="px-4 py-3">Outcome</th>
                <th className="px-4 py-3">Sent / observed</th>
                <th className="px-4 py-3">Rules fired</th>
                <th className="px-4 py-3">Target / source IP</th>
                <th className="px-4 py-3">Started</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {runs.map((r) => (
                <tr key={r.run_id} className="hover:bg-raised transition-colors">
                  <td className="px-4 py-3">
                    <div className="font-mono text-text">{r.run_id}</div>
                    <div className="text-muted">{r.scenario_id}</div>
                  </td>
                  <td className="px-4 py-3">{formatOutcome(r)}</td>
                  <td className="px-4 py-3 font-mono">
                    <span className="text-text">{r.client_reported?.sent ?? r.sent_requests ?? r.plan?.length ?? 0}</span>
                    <span className="text-muted"> / </span>
                    <span className="text-text">{r.observed?.requests ?? r.observed_requests ?? 0}</span>
                  </td>
                  <td className="px-4 py-3 font-mono">
                    {r.rules_fired && r.rules_fired.length > 0 ? (
                      <span className="text-text font-medium">{r.rules_fired.join(", ")}</span>
                    ) : (
                      <span className="text-muted">None</span>
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono text-muted">
                    {r.source_ip || r.parameters?.target || "Unknown / Not resolved"}
                  </td>
                  <td className="px-4 py-3 text-muted text-xs font-mono">
                    {r.started_at ? new Date(r.started_at).toLocaleTimeString() : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
