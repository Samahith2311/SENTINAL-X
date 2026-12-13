// Threat Intelligence Repository & Management per SPEC §16
import React, { useState, useEffect } from "react";
import { api } from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { Skeleton } from "../components/common/Skeleton";
import { ErrorState } from "../components/common/ErrorState";

export default function ThreatIntel() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";

  const [indicators, setIndicators] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [search, setSearch] = useState("");
  const [provenanceFilter, setProvenanceFilter] = useState("all");

  // Create modal state
  const [createModalOpen, setCreateModalOpen] = useState(false);
  const [formData, setFormData] = useState({
    indicator: "",
    type: "ip",
    confidence: "high",
    description: "",
    tags: "",
  });
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState(null);

  const fetchIndicators = async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      if (search) params.append("q", search);
      if (provenanceFilter !== "all") params.append("provenance", provenanceFilter);

      const endpoint = `/api/threat-intel${params.toString() ? "?" + params.toString() : ""}`;
      const res = await (api.getThreatIndicators ? api.getThreatIndicators(params.toString()) : fetch(endpoint).then((r) => r.json()));
      setIndicators(res.indicators || []);
    } catch (err) {
      setError(err.message || "Failed to load threat indicators");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchIndicators();
  }, [search, provenanceFilter]);

  const handleCreate = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setFormError(null);
    try {
      const payload = {
        indicator: formData.indicator.trim(),
        type: formData.type,
        confidence: formData.confidence,
        description: formData.description,
        tags: formData.tags.split(",").map((t) => t.trim()).filter(Boolean),
      };

      if (api.createThreatIndicator) {
        await api.createThreatIndicator(payload);
      } else {
        const csrf = localStorage.getItem("sx_csrf_token") || "";
        const res = await fetch("/api/threat-intel", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify(payload),
        });
        if (!res.ok) {
          const errData = await res.json();
          throw new Error(errData.detail || "Failed to create indicator");
        }
      }

      setCreateModalOpen(false);
      setFormData({ indicator: "", type: "ip", confidence: "high", description: "", tags: "" });
      await fetchIndicators();
    } catch (err) {
      setFormError(err.message || "Failed to save indicator");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-border pb-4">
        <div>
          <h1 className="text-lg font-medium text-text">Threat intelligence</h1>
          <p className="text-xs text-muted mt-1">
            Local repository of attack markers, tool signatures and operator-attributed indicators. Offline only, with no external lookups.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={fetchIndicators}
            disabled={loading}
            className="inline-flex items-center h-8 px-3 bg-raised hover:bg-border border border-border text-xs text-text font-medium rounded transition-colors"
          >
            {loading ? "Refreshing" : "Refresh"}
          </button>
          {isAdmin && (
            <button
              onClick={() => {
                setFormError(null);
                setCreateModalOpen(true);
              }}
              className="inline-flex items-center h-8 px-3 bg-accent hover:bg-accent/90 text-bg text-xs font-medium rounded transition-colors"
            >
              Add indicator
            </button>
          )}
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row items-center gap-4">
        <div className="relative flex-1 w-full">
          <input
            type="text"
            placeholder="Search indicators, tags or descriptions"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full h-10 bg-surface border border-border rounded px-3 text-xs text-text placeholder-muted focus:outline-none focus:border-accent"
          />
        </div>

        <div className="flex items-center gap-2 w-full sm:w-auto">
          <span className="text-xs text-muted shrink-0">Provenance</span>
          <select
            value={provenanceFilter}
            onChange={(e) => setProvenanceFilter(e.target.value)}
            className="h-10 bg-surface border border-border rounded px-3 text-xs text-text focus:outline-none focus:border-accent"
          >
            <option value="all">All indicators</option>
            <option value="lab-authored">Lab-authored</option>
            <option value="operator-added">Operator-added</option>
          </select>
        </div>
      </div>

      {/* Table */}
      {loading ? (
        <div className="space-y-2">
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-14 w-full" />
          <Skeleton className="h-14 w-full" />
        </div>
      ) : error ? (
        <ErrorState error={error} onRetry={fetchIndicators} />
      ) : indicators.length === 0 ? (
        <div className="p-8 text-center bg-surface border border-border rounded-lg text-xs text-muted">
          No threat indicators match the filters
        </div>
      ) : (
        <div className="bg-surface border border-border rounded-lg overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse">
            <thead className="border-b border-border text-muted font-medium">
              <tr>
                <th className="px-4 py-2">Indicator ID</th>
                <th className="px-4 py-2">Indicator pattern / target</th>
                <th className="px-4 py-2">Type</th>
                <th className="px-4 py-2">Confidence</th>
                <th className="px-4 py-2">Provenance</th>
                <th className="px-4 py-2">Tags</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {indicators.map((ind) => (
                <tr key={ind.indicator_id} className="hover:bg-raised/50 transition-colors">
                  <td className="px-4 py-3 font-mono text-accent">
                    {ind.indicator_id}
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-mono text-xs text-text">{ind.indicator}</div>
                    <div className="text-xs text-muted max-w-md">{ind.description}</div>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-muted">
                    {ind.type}
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`text-xs font-mono ${
                        ind.confidence === "high"
                          ? "text-critical"
                          : ind.confidence === "medium"
                          ? "text-warning"
                          : "text-muted"
                      }`}
                    >
                      {ind.confidence}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-muted">
                    {ind.provenance}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1">
                      {(ind.tags || []).map((t) => (
                        <span
                          key={t}
                          className="font-mono text-xs text-muted"
                        >
                          {t}
                        </span>
                      ))}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Add Indicator Modal */}
      {createModalOpen && (
        <div className="fixed inset-0 bg-bg/80 z-50 flex items-center justify-center p-4">
          <div className="bg-surface border border-border rounded-lg max-w-md w-full p-5 space-y-4">
            <h2 className="text-sm font-medium text-text">Add threat indicator</h2>

            {formError && (
              <div className="p-3 bg-critical/10 border border-critical/30 rounded text-xs text-critical">
                {formError}
              </div>
            )}

            <form onSubmit={handleCreate} className="space-y-3">
              <div>
                <label className="block text-xs font-medium text-muted mb-1">
                  Indicator pattern / value
                </label>
                <input
                  type="text"
                  required
                  placeholder="e.g. 198.51.100.42 or bad-scanner-v1"
                  value={formData.indicator}
                  onChange={(e) => setFormData({ ...formData, indicator: e.target.value })}
                  className="w-full bg-raised border border-border rounded px-3 py-2 text-xs text-text font-mono focus:outline-none focus:border-accent"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-muted mb-1">Type</label>
                  <select
                    value={formData.type}
                    onChange={(e) => setFormData({ ...formData, type: e.target.value })}
                    className="w-full bg-raised border border-border rounded px-3 py-2 text-xs text-text focus:outline-none focus:border-accent"
                  >
                    <option value="ip">Source IP</option>
                    <option value="user_agent_substring">User-Agent substring</option>
                    <option value="regex">Payload regex</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-muted mb-1">Confidence</label>
                  <select
                    value={formData.confidence}
                    onChange={(e) => setFormData({ ...formData, confidence: e.target.value })}
                    className="w-full bg-raised border border-border rounded px-3 py-2 text-xs text-text focus:outline-none focus:border-accent"
                  >
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-muted mb-1">Description / context</label>
                <input
                  type="text"
                  required
                  placeholder="Rationale and contextual evidence"
                  value={formData.description}
                  onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                  className="w-full bg-raised border border-border rounded px-3 py-2 text-xs text-text focus:outline-none focus:border-accent"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-muted mb-1">
                  Tags (comma-separated)
                </label>
                <input
                  type="text"
                  placeholder="e.g. scanner, c2, suspicious"
                  value={formData.tags}
                  onChange={(e) => setFormData({ ...formData, tags: e.target.value })}
                  className="w-full bg-raised border border-border rounded px-3 py-2 text-xs text-text font-mono focus:outline-none focus:border-accent"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-3 border-t border-border">
                <button
                  type="button"
                  onClick={() => setCreateModalOpen(false)}
                  disabled={submitting}
                  className="px-3 py-2 rounded text-xs text-muted hover:text-text hover:bg-raised transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="px-3 py-2 rounded text-xs bg-accent hover:bg-accent/90 text-bg font-medium transition-colors disabled:opacity-50"
                >
                  {submitting ? "Saving" : "Save indicator"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
