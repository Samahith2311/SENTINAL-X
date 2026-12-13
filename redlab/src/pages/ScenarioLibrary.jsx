// Scenario Library Page per SPEC §15
import React, { useState, useEffect } from "react";
import { Link } from "react-router-dom";
import { Search, Flame, ArrowRight, RefreshCw } from "lucide-react";
import { redlabApi } from "../lib/api";

export function ScenarioLibrary() {
  const [scenarios, setScenarios] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const [search, setSearch] = useState("");
  const [selectedCategory, setSelectedCategory] = useState("all");

  const fetchScenarios = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await redlabApi.getScenarios();
      setScenarios(data.scenarios || []);
    } catch (err) {
      setError(err.message || "Failed to load scenarios from control plane");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchScenarios();
  }, []);

  // Compute category counts directly from scenario definitions per SPEC §15
  const categories = ["all", ...new Set(scenarios.map((s) => s.category).filter(Boolean))];
  const categoryCounts = scenarios.reduce((acc, s) => {
    acc[s.category] = (acc[s.category] || 0) + 1;
    return acc;
  }, {});

  const filteredScenarios = scenarios.filter((s) => {
    const matchesCat = selectedCategory === "all" || s.category === selectedCategory;
    const q = search.toLowerCase();
    const matchesQuery =
      !search ||
      s.id.toLowerCase().includes(q) ||
      s.name.toLowerCase().includes(q) ||
      s.purpose.toLowerCase().includes(q) ||
      (s.techniques || []).some((t) => t.toLowerCase().includes(q));
    return matchesCat && matchesQuery;
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-border pb-4">
        <div>
          <h1 className="text-xl font-medium text-text flex items-center gap-2">
            <Flame className="w-5 h-5 text-muted" />
            Controlled scenario library
          </h1>
          <p className="text-xs text-muted mt-1">
            Standardised attack simulations and benign control baselines to test Sentinel-X detection rules
          </p>
        </div>
        <button
          onClick={fetchScenarios}
          disabled={loading}
          className="flex items-center gap-2 h-8 px-3 bg-raised hover:bg-border border border-border text-xs text-text font-medium rounded-md transition-colors self-start sm:self-auto"
        >
          <RefreshCw className={`w-4 h-4 text-muted ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {/* Filter and Search Bar */}
      <div className="space-y-4 bg-surface p-4 rounded-lg border border-border">
        <div className="relative">
          <Search className="w-4 h-4 text-muted absolute left-3 top-3" />
          <input
            type="text"
            placeholder="Search scenarios by ID, name, MITRE technique, or purpose"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full h-10 bg-raised border border-border rounded-md pl-10 pr-3 text-xs text-text placeholder-muted"
          />
        </div>

        {/* Category Chips with Dynamic Counts */}
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-muted font-medium mr-1">Category</span>
          {categories.map((cat) => {
            const count = cat === "all" ? scenarios.length : categoryCounts[cat] || 0;
            const isSelected = selectedCategory === cat;
            return (
              <button
                key={cat}
                type="button"
                onClick={() => setSelectedCategory(cat)}
                className={`h-8 px-3 rounded-md border text-xs transition-colors flex items-center gap-2 capitalize ${
                  isSelected
                    ? "bg-raised border-neon text-text font-medium"
                    : "bg-raised border-border text-muted hover:text-text hover:bg-border"
                }`}
              >
                <span>{cat}</span>
                <span className="text-xs font-mono text-muted">{count}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Scenario Grid */}
      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="h-32 bg-surface rounded-lg border border-border" />
          <div className="h-32 bg-surface rounded-lg border border-border" />
          <div className="h-32 bg-surface rounded-lg border border-border" />
          <div className="h-32 bg-surface rounded-lg border border-border" />
        </div>
      ) : error ? (
        <div className="p-6 bg-surface border border-coral rounded-lg text-center space-y-4">
          <p className="text-xs text-coral">{error}</p>
          <button
            onClick={fetchScenarios}
            className="h-8 px-3 bg-raised border border-border rounded-md text-xs text-text hover:bg-border transition-colors"
          >
            Retry connection
          </button>
        </div>
      ) : filteredScenarios.length === 0 ? (
        <div className="p-8 text-center bg-surface border border-border rounded-lg text-xs text-muted">
          No scenarios match your search filter.
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {filteredScenarios.map((s) => (
            <Link
              key={s.id}
              to={`/scenarios/${s.id}`}
              className="bg-surface border border-border rounded-lg p-4 hover:border-muted transition-colors flex flex-col justify-between group"
            >
              <div>
                <div className="flex items-center justify-between gap-2 border-b border-border pb-3 mb-3">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-medium text-text">{s.id}</span>
                    <span className={`text-xs font-mono ${s.is_control ? "text-success" : "text-coral"}`}>
                      {s.is_control ? "Control" : "Attack"}
                    </span>
                  </div>
                  <span className="text-xs font-mono text-muted capitalize">{s.category}</span>
                </div>

                <h2 className="text-sm font-medium text-text mb-2">{s.name}</h2>
                <p className="text-xs text-muted leading-relaxed mb-3 line-clamp-2">{s.purpose}</p>

                <div className="flex items-center gap-2 mb-3 text-xs font-mono text-muted">
                  <span>Expected rules</span>
                  <span className="text-text">
                    {s.expected_rules && s.expected_rules.length > 0
                      ? s.expected_rules.join(", ")
                      : "None (negative control)"}
                  </span>
                </div>
              </div>

              <div className="pt-3 border-t border-border flex items-center justify-between text-xs text-muted">
                <div className="flex items-center gap-2 font-mono">
                  <span>Signal</span>
                  <span className={`font-sans ${s.is_control ? "text-success" : "text-text"}`}>
                    {s.is_control ? "No alert (control)" : s.expected_signal || "Alert expected"}
                  </span>
                </div>
                <div className="flex items-center gap-1 text-muted group-hover:text-text transition-colors font-medium">
                  <span>Configure</span>
                  <ArrowRight className="w-4 h-4" />
                </div>
              </div>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}
