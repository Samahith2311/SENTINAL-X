// Printable Incident Report Page per SPEC §17
import React, { useState, useEffect } from "react";
import { useParams, Link } from "react-router-dom";
import { api } from "../lib/api";
import { Skeleton } from "../components/common/Skeleton";
import { ErrorState } from "../components/common/ErrorState";

export default function IncidentReportView() {
  const { id } = useParams();
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    const fetchReport = async () => {
      setLoading(true);
      setError(null);
      try {
        const data = await api.getIncidentReport(id, "json");
        setReport(data);
      } catch (err) {
        setError(err.message || "Failed to load incident report");
      } finally {
        setLoading(false);
      }
    };
    fetchReport();
  }, [id]);

  if (loading) {
    return (
      <div className="max-w-4xl mx-auto p-8 space-y-4">
        <Skeleton className="h-8 w-64" />
        <Skeleton className="h-4 w-96" />
        <Skeleton className="h-48 w-full" />
      </div>
    );
  }

  if (error || !report) {
    return (
      <div className="max-w-4xl mx-auto p-8">
        <ErrorState error={error || "Report not found."} />
      </div>
    );
  }

  return (
    <div className="max-w-4xl mx-auto p-6 sm:p-8 space-y-8 print:p-0 print:max-w-none text-text">
      {/* Non-print controls */}
      <div className="flex items-center justify-between border-b border-border pb-4 print:hidden">
        <Link
          to={`/incidents/${id}`}
          className="text-xs text-muted hover:text-text transition-colors"
        >
          Back to incident
        </Link>
        <button
          onClick={() => window.print()}
          className="inline-flex items-center h-8 px-4 bg-accent hover:bg-accent/90 text-bg text-xs font-medium rounded transition-colors"
        >
          <span>Print / save as PDF</span>
        </button>
      </div>

      {/* Printable Report Header */}
      <div className="border-b border-border pb-6 space-y-3">
        <div className="flex items-center justify-between">
          <span className="font-mono text-xs text-muted">SENTINEL-X defense operations</span>
          <span className="text-xs font-mono text-muted">
            Report ref: {report.incident_id}
          </span>
        </div>

        <h1 className="text-lg font-medium text-text">
          Incident forensic report: {report.incident_id}
        </h1>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs bg-surface p-4 rounded-lg border border-border">
          <div>
            <span className="text-muted block text-xs">Status</span>
            <span className="font-mono text-text">{report.status}</span>
          </div>
          <div>
            <span className="text-muted block text-xs">Severity</span>
            <span className="font-mono text-critical">{report.severity}</span>
          </div>
          <div>
            <span className="text-muted block text-xs">Raw risk</span>
            <span className="font-mono text-text">{report.risk_score} / 100</span>
          </div>
          <div>
            <span className="text-muted block text-xs">Effective risk</span>
            <span className="font-mono text-accent">{report.risk_effective} / 100</span>
          </div>
        </div>
      </div>

      {/* 1. Executive Summary */}
      <div className="space-y-2">
        <h2 className="text-sm font-medium text-text border-b border-border pb-2">
          1. Executive summary
        </h2>
        <p className="text-xs text-text leading-relaxed bg-surface p-4 rounded-lg border border-border">
          {report.summary}
        </p>
      </div>

      {/* 2. Risk Evaluation & Factors */}
      <div className="space-y-3">
        <h2 className="text-sm font-medium text-text border-b border-border pb-2">
          2. Risk factor breakdown
        </h2>
        <div className="bg-surface border border-border rounded-lg overflow-hidden">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border text-muted font-medium">
              <tr>
                <th className="px-4 py-2">Factor</th>
                <th className="px-4 py-2">Points</th>
                <th className="px-4 py-2">Evaluation details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {(report.risk_factors || []).map((rf, idx) => (
                <tr key={idx}>
                  <td className="px-4 py-2 text-text">{rf.label}</td>
                  <td className="px-4 py-2 font-mono text-accent">+{rf.points}</td>
                  <td className="px-4 py-2 text-muted">{rf.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* 3. Telemetry & Activity Totals */}
      <div className="space-y-3">
        <h2 className="text-sm font-medium text-text border-b border-border pb-2">
          3. Telemetry totals
        </h2>
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
          <div className="bg-surface p-3 rounded-lg border border-border text-center">
            <div className="text-xs text-muted">Observed requests</div>
            <div className="text-lg font-medium font-mono text-text mt-1">{report.totals?.observed ?? 0}</div>
          </div>
          <div className="bg-surface p-3 rounded-lg border border-border text-center">
            <div className="text-xs text-muted">Event groups</div>
            <div className="text-lg font-medium font-mono text-text mt-1">{report.totals?.groups ?? 0}</div>
          </div>
          <div className="bg-surface p-3 rounded-lg border border-border text-center">
            <div className="text-xs text-muted">Correlated alerts</div>
            <div className="text-lg font-medium font-mono text-text mt-1">{report.totals?.alerts ?? 0}</div>
          </div>
          <div className="bg-surface p-3 rounded-lg border border-border text-center">
            <div className="text-xs text-muted">Rules fired</div>
            <div className="text-lg font-medium font-mono text-text mt-1">{report.rules_fired?.length ?? 0}</div>
          </div>
          <div className="bg-surface p-3 rounded-lg border border-border text-center">
            <div className="text-xs text-muted">Response actions</div>
            <div className="text-lg font-medium font-mono text-text mt-1">{report.totals?.actions ?? 0}</div>
          </div>
        </div>
      </div>

      {/* 4. MITRE ATT&CK Mappings */}
      {report.technique_ids && report.technique_ids.length > 0 && (
        <div className="space-y-2">
          <h2 className="text-sm font-medium text-text border-b border-border pb-2">
            4. Attributed MITRE ATT&CK techniques
          </h2>
          <div className="flex flex-wrap gap-2 pt-1">
            {report.technique_ids.map((tid) => (
              <span
                key={tid}
                className="font-mono text-xs text-accent"
              >
                {tid}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* 5. Containment Actions & Verification */}
      <div className="space-y-3">
        <h2 className="text-sm font-medium text-text border-b border-border pb-2">
          5. Response actions and containment verification
        </h2>
        {(report.response_actions || []).length === 0 ? (
          <p className="text-xs text-muted">No response actions recorded for this incident.</p>
        ) : (
          <div className="bg-surface border border-border rounded-lg overflow-hidden">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border text-muted font-medium">
                <tr>
                  <th className="px-4 py-2">Action ID</th>
                  <th className="px-4 py-2">Target</th>
                  <th className="px-4 py-2">State</th>
                  <th className="px-4 py-2">Created by</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {report.response_actions.map((act) => (
                  <tr key={act.action_id}>
                    <td className="px-4 py-2 font-mono text-accent">{act.action_id}</td>
                    <td className="px-4 py-2 font-mono text-text">{act.source_ip}</td>
                    <td className="px-4 py-2 font-mono text-critical">{act.state}</td>
                    <td className="px-4 py-2 text-muted">{act.actor || "system"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* 6. Forensic Limitations & Data Gaps */}
      <div className="space-y-2">
        <h2 className="text-sm font-medium text-text border-b border-border pb-2">
          6. Scope limitations and data gaps
        </h2>
        <ul className="list-disc pl-5 text-xs text-muted space-y-1">
          {(report.data_gaps || []).map((gap, idx) => (
            <li key={idx}>{gap}</li>
          ))}
        </ul>
      </div>

      {/* Footer */}
      <div className="pt-8 border-t border-border text-center text-xs text-muted font-mono">
        SENTINEL-X automated forensic report &bull; Generated on {report.generated_at}
      </div>
    </div>
  );
}
