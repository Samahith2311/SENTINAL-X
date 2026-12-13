// AI Analyst Investigation Workbench per SPEC §16
import React, { useState, useEffect } from "react";
import { api } from "../lib/api";
import { Skeleton } from "../components/common/Skeleton";
import { ErrorState } from "../components/common/ErrorState";

export default function AiAnalyst() {
  const [incidents, setIncidents] = useState([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState("");
  const [investigation, setInvestigation] = useState(null);
  const [loading, setLoading] = useState(false);
  const [loadingIncidents, setLoadingIncidents] = useState(true);
  const [error, setError] = useState(null);
  const [actionStatus, setActionStatus] = useState({});

  useEffect(() => {
    const fetchIncidents = async () => {
      try {
        const data = await api.getIncidents("limit=20");
        const list = data.incidents || [];
        setIncidents(list);
        if (list.length > 0) {
          setSelectedIncidentId(list[0].incident_id);
        }
      } catch (err) {
        setError("Failed to load incidents for investigation.");
      } finally {
        setLoadingIncidents(false);
      }
    };
    fetchIncidents();
  }, []);

  const handleInvestigate = async () => {
    if (!selectedIncidentId) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/analyst/investigate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ incident_id: selectedIncidentId }),
      });
      if (!res.ok) {
        const d = await res.json();
        throw new Error(d.detail || "Investigation failed");
      }
      const data = await res.json();
      setInvestigation(data);
    } catch (err) {
      setError(err.message || "Failed to run analyst investigation");
    } finally {
      setLoading(false);
    }
  };

  const handleApproveAction = async (targetIp, idx) => {
    try {
      // Create response action and approve it
      const created = await api.createResponseAction({
        incident_id: selectedIncidentId,
        source_ip: targetIp,
        type: "block_source",
        ttl_seconds: 300,
        reason: "Approved from AI Analyst investigation recommendations",
      });
      await api.approveResponseAction(created.action_id);
      setActionStatus((prev) => ({ ...prev, [idx]: "approved" }));
      alert(`Containment block approved for source IP ${targetIp}`);
    } catch (err) {
      alert("Failed to approve action: " + err.message);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-border pb-4">
        <div>
          <h1 className="text-lg font-medium text-text">Analyst workbench</h1>
          <p className="text-xs text-muted mt-1">
            Deterministic, citation-backed correlation and evidence synthesis. External LLM reasoning is not configured; running in local deterministic evidence mode.
          </p>
        </div>

        {/* Incident Selector */}
        <div className="flex items-center gap-2">
          <select
            value={selectedIncidentId}
            onChange={(e) => setSelectedIncidentId(e.target.value)}
            disabled={loadingIncidents || loading}
            className="h-8 bg-surface border border-border rounded px-3 text-xs text-text font-mono focus:outline-none focus:border-accent"
          >
            {incidents.map((inc) => (
              <option key={inc.incident_id} value={inc.incident_id}>
                {inc.incident_id} ({inc.severity}, score {inc.risk_score})
              </option>
            ))}
          </select>

          <button
            onClick={handleInvestigate}
            disabled={!selectedIncidentId || loading}
            className="inline-flex items-center h-8 px-4 bg-accent hover:bg-accent/90 text-bg text-xs font-medium rounded transition-colors disabled:opacity-50"
          >
            <span>{loading ? "Investigating" : "Investigate"}</span>
          </button>
        </div>
      </div>

      {error && <ErrorState error={error} onRetry={handleInvestigate} />}

      {loading ? (
        <div className="space-y-4">
          <Skeleton className="h-8 w-48" />
          <Skeleton className="h-32 w-full" />
          <Skeleton className="h-32 w-full" />
        </div>
      ) : !investigation ? (
        <div className="bg-surface border border-border rounded-lg p-12 text-center text-xs text-muted">
          <p>Select an incident and click Investigate to generate an evidence-backed analysis.</p>
        </div>
      ) : (
        <div className="space-y-6">
          {/* Section 1: Observed Evidence per SPEC §16 */}
          <div className="bg-surface border border-border rounded-lg p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-border pb-3">
              <h2 className="text-sm font-medium text-text">
                Observed evidence
                <span className="block text-xs text-muted font-normal mt-1">Factual ground truth from telemetry</span>
              </h2>
              <span className="font-mono text-xs text-muted">
                {investigation.valid_references_count} verified records
              </span>
            </div>

            <div className="space-y-3">
              {investigation.observed.map((obs, idx) => (
                <div key={idx} className="bg-raised p-4 rounded space-y-2">
                  <p className="text-xs text-text leading-relaxed font-sans">{obs.text}</p>
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <span className="text-xs text-muted mr-1">Citations</span>
                    {obs.refs.map((ref) => (
                      <span
                        key={ref}
                        className="font-mono text-xs text-accent"
                      >
                        {ref}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Section 2: Analytical Interpretation per SPEC §16 */}
          <div className="bg-surface border border-border rounded-lg p-5 space-y-4">
            <div className="border-b border-border pb-3">
              <h2 className="text-sm font-medium text-text">Interpretation and hypotheses</h2>
            </div>

            <div className="space-y-4">
              {investigation.interpretation.map((interp, idx) => (
                <div key={idx} className="bg-raised p-4 rounded space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-medium text-text">Confidence</span>
                      <span
                        className={`text-xs font-mono ${
                          interp.confidence === "high" ? "text-critical" : "text-warning"
                        }`}
                      >
                        {interp.confidence}
                      </span>
                    </div>
                  </div>

                  <p className="text-xs text-text leading-relaxed">{interp.text}</p>

                  {/* Basis Citations */}
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs text-muted mr-1">Basis</span>
                    {interp.basis_refs.map((ref) => (
                      <span
                        key={ref}
                        className="font-mono text-xs text-muted"
                      >
                        {ref}
                      </span>
                    ))}
                  </div>

                  {/* Explicit Data Gaps per SPEC §16 */}
                  {interp.gaps && interp.gaps.length > 0 && (
                    <div className="pt-2 border-t border-border text-xs text-muted">
                      <span>Data gaps: {interp.gaps.join("; ")}</span>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>

          {/* Section 3: Proposed Response Actions per SPEC §16 */}
          <div className="bg-surface border border-border rounded-lg p-5 space-y-4">
            <div className="border-b border-border pb-3">
              <h2 className="text-sm font-medium text-text">
                Proposed response actions
                <span className="block text-xs text-muted font-normal mt-1">Audited approval required</span>
              </h2>
            </div>

            {investigation.proposed_actions.length === 0 ? (
              <div className="text-xs text-muted p-4 bg-raised rounded text-center">
                No containment blocks are proposed for this incident level.
              </div>
            ) : (
              <div className="space-y-3">
                {investigation.proposed_actions.map((act, idx) => (
                  <div
                    key={idx}
                    className="p-4 bg-raised rounded flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                  >
                    <div>
                      <div className="flex items-center gap-2 mb-1">
                        <span className="font-mono text-xs text-critical">
                          {act.action_type}
                        </span>
                        <span className="font-mono text-xs text-text">
                          Target: {act.target}
                        </span>
                        <span className="font-mono text-xs text-muted">
                          TTL: {act.ttl_seconds}s
                        </span>
                      </div>
                      <p className="text-xs text-muted">{act.rationale}</p>
                    </div>

                    <div>
                      {actionStatus[idx] === "approved" ? (
                        <span className="text-xs text-success">Block approved</span>
                      ) : (
                        <button
                          onClick={() => handleApproveAction(act.target, idx)}
                          className="inline-flex items-center h-8 px-4 bg-critical hover:bg-critical/90 text-bg font-medium text-xs rounded transition-colors"
                        >
                          <span>Approve and enforce block</span>
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
