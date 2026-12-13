// Detection Rules Page per SPEC §14: Read-only catalog of 7 detection rules with 24h trigger counts
import React, { useState, useEffect } from "react";
import { api } from "../lib/api";
import { SeverityChip } from "../components/common/SeverityChip";
import { Skeleton } from "../components/common/Skeleton";
import { ErrorState } from "../components/common/ErrorState";
import { EmptyState } from "../components/common/EmptyState";

export default function Rules() {
  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [filterQuery, setFilterQuery] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("all");

  const fetchRules = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getRules();
      setRules(data.rules || []);
    } catch (err) {
      setError(err.message || "Failed to load detection rules");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchRules();
  }, []);

  const categories = ["all", ...new Set(rules.map((r) => r.category))];

  const filteredRules = rules.filter((r) => {
    const matchesCat = categoryFilter === "all" || r.category === categoryFilter;
    const query = filterQuery.toLowerCase();
    const matchesQuery =
      !filterQuery ||
      r.id.toLowerCase().includes(query) ||
      r.name.toLowerCase().includes(query) ||
      r.description?.toLowerCase().includes(query) ||
      (r.techniques || []).some((t) => t.toLowerCase().includes(query));
    return matchesCat && matchesQuery;
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-border pb-4">
        <div>
          <h1 className="text-lg font-medium text-text">Detection rules</h1>
          <p className="text-xs text-muted mt-1">
            Correlation and threshold rules running on the Sentinel-X control plane
          </p>
        </div>
        <button
          onClick={fetchRules}
          disabled={loading}
          className="inline-flex items-center h-8 px-3 bg-raised hover:bg-border border border-border text-xs text-text font-medium rounded transition-colors self-start sm:self-auto"
        >
          {loading ? "Refreshing" : "Refresh"}
        </button>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-col sm:flex-row items-center gap-4">
        <div className="relative flex-1 w-full">
          <input
            type="text"
            placeholder="Search by rule ID, name, technique or description"
            value={filterQuery}
            onChange={(e) => setFilterQuery(e.target.value)}
            className="w-full h-10 bg-surface border border-border rounded px-3 text-xs text-text placeholder-muted focus:outline-none focus:border-accent"
          />
        </div>
        <div className="flex items-center gap-2 w-full sm:w-auto">
          <span className="text-xs text-muted shrink-0">Category</span>
          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="h-10 bg-surface border border-border rounded px-3 text-xs text-text focus:outline-none focus:border-accent capitalize"
          >
            {categories.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Rules List / Table */}
      {loading ? (
        <div className="space-y-3">
          <Skeleton className="h-12 w-full" />
          <Skeleton className="h-24 w-full" />
          <Skeleton className="h-24 w-full" />
          <Skeleton className="h-24 w-full" />
        </div>
      ) : error ? (
        <ErrorState error={error} onRetry={fetchRules} />
      ) : filteredRules.length === 0 ? (
        <EmptyState
          title="No detection rules match the filters"
          message="Adjust the search query or category filter."
        />
      ) : (
        <div className="grid grid-cols-1 gap-4">
          {filteredRules.map((rule) => (
            <div
              key={rule.id}
              className="bg-surface border border-border rounded-lg p-5 hover:bg-raised/30 transition-colors"
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-border pb-3 mb-3">
                <div className="flex items-center gap-3">
                  <span className="font-mono text-xs text-accent">
                    {rule.id}
                  </span>
                  <h2 className="text-sm font-medium text-text">{rule.name}</h2>
                  <SeverityChip severity={rule.severity} />
                </div>
                <div className="flex items-center gap-4 text-xs font-mono">
                  <span className="text-muted">
                    Category <span className="text-text font-sans capitalize">{rule.category}</span>
                  </span>
                  <div className="flex items-center gap-2">
                    <span className="text-muted">24h triggers</span>
                    <span className={`font-medium ${rule.trigger_count_24h > 0 ? "text-critical" : "text-text"}`}>
                      {rule.trigger_count_24h}
                    </span>
                  </div>
                </div>
              </div>

              <p className="text-xs text-text mb-3 leading-relaxed">{rule.description}</p>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs bg-raised p-3 rounded">
                {/* Active Parameters */}
                <div>
                  <div className="text-xs font-medium text-muted mb-1">
                    Active parameters
                  </div>
                  <pre className="font-mono text-xs text-text whitespace-pre-wrap overflow-x-auto">
                    {JSON.stringify(rule.parameters, null, 2)}
                  </pre>
                </div>

                {/* MITRE ATT&CK */}
                <div>
                  <div className="text-xs font-medium text-muted mb-1">
                    Techniques
                  </div>
                  {rule.techniques && rule.techniques.length > 0 ? (
                    <div className="flex flex-wrap gap-1">
                      {rule.techniques.map((tech) => (
                        <span
                          key={tech}
                          className="font-mono text-xs text-muted"
                        >
                          {tech}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <span className="text-muted text-xs">None specified</span>
                  )}
                </div>

                {/* Validation Test Reference */}
                <div>
                  <div className="text-xs font-medium text-muted mb-1">
                    Validation test
                  </div>
                  <div className="flex items-center gap-2 text-muted font-mono text-xs">
                    <span className="text-text">{rule.test_reference}</span>
                  </div>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
