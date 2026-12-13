// Incident Detail Page per SPEC §14: Header, risk factor table, 5 totals, alerts, evidence, notes, printable report
import React, { useState, useEffect } from "react";
import { useParams, Link } from "react-router-dom";
import { api } from "../lib/api";
import { SeverityChip } from "../components/common/SeverityChip";
import { IpCell } from "../components/common/IpCell";
import { TimeCell } from "../components/common/TimeCell";
import { TableSkeleton, CardSkeleton } from "../components/common/Skeleton";
import { ErrorState } from "../components/common/ErrorState";

export function IncidentDetail() {
  const { id } = useParams();
  const [incident, setIncident] = useState(null);
  const [logDoc, setLogDoc] = useState(null);
  const [evidence, setEvidence] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Notes state
  const [newNote, setNewNote] = useState("");
  const [submittingNote, setSubmittingNote] = useState(false);

  // Status transition state
  const [statusUpdating, setStatusUpdating] = useState(false);

  const loadAll = async () => {
    try {
      setLoading(true);
      setError(null);

      const [incRes, logRes, evRes, alRes] = await Promise.all([
        api.getIncident(id),
        api.getIncidentLog(id).catch(() => null),
        api.getIncidentEvents(id, "limit=25"),
        api.getAlerts(`incident_id=${id}`),
      ]);

      setIncident(incRes);
      setLogDoc(logRes);
      setEvidence(evRes.events || []);
      setAlerts(alRes.alerts || []);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, [id]);

  const handleStatusChange = async (newStatus) => {
    try {
      setStatusUpdating(true);
      const updated = await api.updateIncident(id, {
        status: newStatus,
        detail: `Status changed to ${newStatus} by analyst`,
      });
      setIncident((prev) => ({ ...prev, ...updated }));
      // Reload log doc to capture transition
      const updatedLog = await api.getIncidentLog(id).catch(() => null);
      if (updatedLog) setLogDoc(updatedLog);
    } catch (err) {
      alert(`Failed to update status: ${err.message}`);
    } finally {
      setStatusUpdating(false);
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!newNote.trim()) return;

    try {
      setSubmittingNote(true);
      const res = await api.addIncidentNote(id, newNote.trim());
      setIncident((prev) => ({
        ...prev,
        notes: [...(prev.notes || []), res.note],
      }));
      setNewNote("");
    } catch (err) {
      alert(`Failed to add note: ${err.message}`);
    } finally {
      setSubmittingNote(false);
    }
  };

  if (loading && !incident) {
    return (
      <div className="space-y-6">
        <div className="h-6 w-32 bg-raised rounded" />
        <CardSkeleton />
        <TableSkeleton rows={4} cols={4} />
      </div>
    );
  }

  if (error && !incident) {
    return <ErrorState title="Failed to load incident detail" error={error} onRetry={loadAll} />;
  }

  const totals = logDoc?.totals || {};
  const riskFactors = incident?.risk_factors || [];
  const transitions = logDoc?.transitions || [];
  const notes = incident?.notes || [];

  return (
    <div className="space-y-6">
      {/* Top Back Link & Actions */}
      <div className="flex items-center justify-between">
        <Link
          to="/incidents"
          className="text-xs text-muted hover:text-text transition-colors"
        >
          <span>Back to incidents</span>
        </Link>

        <a
          href={`/api/incidents/${id}/report?format=md`}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center h-8 px-3 text-xs font-medium text-text bg-raised hover:bg-border border border-border rounded transition-colors"
        >
          <span>Export printable report</span>
        </a>
      </div>

      {/* Sticky Header Card */}
      <div id="summary" className="sticky top-0 z-10 bg-surface border border-border rounded-lg p-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-3 border-b border-border">
          <div className="flex items-center gap-3">
            <h1 className="text-lg font-medium font-mono text-accent">{incident.incident_id}</h1>
            <SeverityChip severity={incident.severity} />
            <div className="flex items-center gap-2 text-xs text-muted">
              <span>Source</span>
              <IpCell ip={incident.source_ip} />
            </div>
            <div className="hidden sm:flex items-center gap-2 text-xs text-muted pl-2 border-l border-border">
              <span>Risk</span>
              <span className="font-mono text-accent">{incident.risk_effective}/100</span>
            </div>
          </div>

          {/* Status Control */}
          <div className="flex items-center gap-2">
            <span className="text-xs text-muted">Status</span>
            <select
              value={incident.status}
              disabled={statusUpdating}
              onChange={(e) => handleStatusChange(e.target.value)}
              className="h-8 px-3 text-xs font-mono bg-bg border border-border rounded text-text focus:outline-none focus:ring-1 focus:ring-focus"
            >
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="contained">Contained</option>
              <option value="resolved">Resolved</option>
              <option value="closed">Closed</option>
            </select>
          </div>
        </div>

        {/* Section Anchors */}
        <div className="flex items-center gap-3 pt-2 text-xs text-muted overflow-x-auto">
          <span className="text-xs text-muted">Jump to</span>
          <a href="#summary" className="hover:text-accent transition-colors">Summary</a>
          <a href="#risk" className="hover:text-accent transition-colors">Risk breakdown</a>
          <a href="#alerts" className="hover:text-accent transition-colors">Alerts ({alerts.length})</a>
          <a href="#evidence" className="hover:text-accent transition-colors">Evidence</a>
          <a href="#timeline" className="hover:text-accent transition-colors">Timeline</a>
          <a href="#notes" className="hover:text-accent transition-colors">Notes</a>
        </div>

        {/* 5 Separate Totals per SPEC §9 & §14 */}
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 pt-3">
          <div className="p-3 bg-bg border border-border rounded text-center">
            <div className="text-xs text-muted">Observed requests</div>
            <div className="text-base font-mono font-medium text-text mt-0.5">{totals.observed ?? 0}</div>
          </div>
          <div className="p-3 bg-bg border border-border rounded text-center">
            <div className="text-xs text-muted">Stored groups</div>
            <div className="text-base font-mono font-medium text-text mt-0.5">{totals.groups ?? 0}</div>
          </div>
          <div className="p-3 bg-bg border border-border rounded text-center">
            <div className="text-xs text-muted">Samples</div>
            <div className="text-base font-mono font-medium text-text mt-0.5">{totals.samples ?? 0}</div>
          </div>
          <div className="p-3 bg-bg border border-border rounded text-center">
            <div className="text-xs text-muted">Alerts</div>
            <div className="text-base font-mono font-medium text-text mt-0.5">{totals.alerts ?? 0}</div>
          </div>
          <div className="p-3 bg-bg border border-border rounded text-center">
            <div className="text-xs text-muted">Rejected / over budget</div>
            <div className="text-base font-mono font-medium text-muted mt-0.5">{totals.rejected ?? 0}</div>
          </div>
        </div>
      </div>

      {/* Risk Engine Breakdown & Factor Table */}
      <div id="risk" className="bg-surface border border-border rounded-lg p-5">
        <div className="flex items-center justify-between mb-4 border-b border-border pb-3">
          <div>
            <h2 className="text-sm font-medium text-text">Risk breakdown</h2>
            <p className="text-xs text-muted mt-1">
              Deterministic additive scoring capped at 100, with idle exponential half-life decay (30 min)
            </p>
          </div>
          <div className="flex items-center gap-3">
            <div className="text-right">
              <div className="text-xs text-muted">Effective risk</div>
              <div className="text-lg font-mono font-medium text-accent">
                {incident.risk_effective} / 100
              </div>
            </div>
            <div className="text-right border-l border-border pl-3">
              <div className="text-xs text-muted">Raw score</div>
              <div className="text-lg font-mono font-medium text-text">
                {incident.risk_score} / 100
              </div>
            </div>
          </div>
        </div>

        {riskFactors.length === 0 ? (
          <div className="text-xs text-muted text-center py-4">No risk factors evaluated yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="border-b border-border text-muted font-medium">
                <tr>
                  <th className="px-3 py-2">Factor ID</th>
                  <th className="px-3 py-2">Factor label</th>
                  <th className="px-3 py-2">Points contributed</th>
                  <th className="px-3 py-2">Evidence detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border font-mono">
                {riskFactors.map((f, i) => (
                  <tr key={f.id || i} className="hover:bg-raised/50">
                    <td className="px-3 py-2 text-accent">{f.id}</td>
                    <td className="px-3 py-2 text-text font-sans">{f.label}</td>
                    <td className="px-3 py-2">
                      <div className="flex items-center gap-2">
                        <span className="text-text">+{f.points}</span>
                        <div className="w-16 bg-raised rounded-full h-1 overflow-hidden">
                          <div className="bg-muted h-full" style={{ width: `${Math.min(100, (f.points / 30) * 100)}%` }} />
                        </div>
                      </div>
                    </td>
                    <td className="px-3 py-2 text-muted font-sans text-xs">{f.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Linked Alerts Table */}
      <div className="bg-surface border border-border rounded-lg p-5">
        <h2 className="text-sm font-medium text-text mb-4">
          Linked alerts ({alerts.length})
        </h2>
        {alerts.length === 0 ? (
          <div className="text-xs text-muted text-center py-4">No alerts linked to this incident.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="border-b border-border text-muted font-medium">
                <tr>
                  <th className="px-3 py-2">Alert ID</th>
                  <th className="px-3 py-2">Rule ID</th>
                  <th className="px-3 py-2">Category</th>
                  <th className="px-3 py-2">Severity</th>
                  <th className="px-3 py-2">Occurrences</th>
                  <th className="px-3 py-2">Detection latency</th>
                  <th className="px-3 py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border font-mono">
                {alerts.map((al) => (
                  <tr key={al.alert_id} className="hover:bg-raised/50">
                    <td className="px-3 py-2 text-accent">{al.alert_id}</td>
                    <td className="px-3 py-2 text-text">{al.rule_id}</td>
                    <td className="px-3 py-2 text-muted font-sans capitalize">{al.category}</td>
                    <td className="px-3 py-2">
                      <SeverityChip severity={al.severity} />
                    </td>
                    <td className="px-3 py-2 tabular-nums text-text">{al.occurrence_count}</td>
                    <td className="px-3 py-2 tabular-nums text-muted">{al.detection_latency_ms} ms</td>
                    <td className="px-3 py-2 text-xs text-muted">{al.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Paginated Evidence Events (raw event groups) */}
      <div className="bg-surface border border-border rounded-lg p-5">
        <h2 className="text-sm font-medium text-text mb-4">
          Representative telemetry evidence ({evidence.length} groups)
        </h2>
        {evidence.length === 0 ? (
          <div className="text-xs text-muted text-center py-4">No event groups recorded for this incident.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="border-b border-border text-muted font-medium">
                <tr>
                  <th className="px-3 py-2">Fingerprint</th>
                  <th className="px-3 py-2">Method</th>
                  <th className="px-3 py-2">Endpoint</th>
                  <th className="px-3 py-2">Status</th>
                  <th className="px-3 py-2">Hits</th>
                  <th className="px-3 py-2">Matched marker / UA</th>
                  <th className="px-3 py-2">Last seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border font-mono text-xs">
                {evidence.map((ev) => {
                  const sample = ev.samples?.[ev.samples.length - 1] || {};
                  return (
                    <tr key={ev.fingerprint} className="hover:bg-raised/50">
                      <td className="px-3 py-2 text-accent truncate max-w-[100px]" title={ev.fingerprint}>
                        {ev.fingerprint?.slice(0, 8)}…
                      </td>
                      <td className="px-3 py-2 text-text">{ev.method}</td>
                      <td className="px-3 py-2 text-muted truncate max-w-[180px]">{ev.endpoint}</td>
                      <td className="px-3 py-2 tabular-nums text-text">{ev.status_code}</td>
                      <td className="px-3 py-2 tabular-nums text-text">{ev.occurrence_count}</td>
                      <td className="px-3 py-2 font-sans text-xs text-critical max-w-xs truncate" title={sample.matched_field}>
                        {/* Hostile string rendered safely as plain text */}
                        {sample.matched_field || "—"}
                      </td>
                      <td className="px-3 py-2">
                        <TimeCell timestamp={ev.last_seen} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Two Column Section: Lifecycle Transitions & Notes */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Timeline / Transitions */}
        <div className="bg-surface border border-border rounded-lg p-5">
          <h2 className="text-sm font-medium text-text mb-4">
            Lifecycle history
          </h2>
          {transitions.length === 0 ? (
            <div className="text-xs text-muted text-center py-4">No lifecycle transitions recorded.</div>
          ) : (
            <ul className="space-y-3">
              {transitions.map((t, idx) => (
                <li key={idx} className="flex items-start gap-3 text-xs border-l-2 border-border pl-3 py-0.5">
                  <div className="flex-1">
                    <div className="flex items-center justify-between text-muted">
                      <span className="font-medium text-text">{t.actor}</span>
                      <TimeCell timestamp={t.ts} />
                    </div>
                    <div className="text-muted mt-0.5">{t.detail}</div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* Analyst Notes Thread */}
        <div className="bg-surface border border-border rounded-lg p-5 flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-medium text-text mb-4">
              Investigation notes ({notes.length} / 50)
            </h2>

            <div className="space-y-3 max-h-60 overflow-y-auto mb-4">
              {notes.length === 0 ? (
                <div className="text-xs text-muted text-center py-4">No notes added by analysts yet.</div>
              ) : (
                notes.map((n, i) => (
                  <div key={i} className="p-3 rounded bg-bg border border-border text-xs space-y-1">
                    <div className="flex items-center justify-between text-xs text-muted">
                      <span className="text-text font-mono">{n.author}</span>
                      <TimeCell timestamp={n.ts} />
                    </div>
                    <p className="text-text whitespace-pre-wrap">{n.text}</p>
                  </div>
                ))
              )}
            </div>
          </div>

          <form onSubmit={handleAddNote} className="flex gap-2 pt-2 border-t border-border">
            <input
              type="text"
              value={newNote}
              onChange={(e) => setNewNote(e.target.value)}
              placeholder="Add an observation or rationale"
              maxLength={500}
              className="flex-1 h-8 px-3 text-xs bg-bg border border-border rounded text-text placeholder-muted focus:outline-none focus:ring-1 focus:ring-focus"
            />
            <button
              type="submit"
              disabled={submittingNote || !newNote.trim()}
              className="h-8 px-3 bg-accent text-bg font-medium text-xs rounded hover:bg-accent/90 transition-colors disabled:opacity-40 inline-flex items-center"
            >
              <span>Post</span>
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
