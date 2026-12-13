import { useState, useEffect } from "react";

export default function StatusPage() {
  const defaultTarget = `${window.location.protocol}//${window.location.hostname}:8000`;
  const [target, setTarget] = useState(defaultTarget);
  const [health, setHealth] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchHealth = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`${target}/api/health`, {
        mode: "cors",
        cache: "no-store",
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      setHealth(data);
    } catch (err) {
      setError(err.message || "Failed to reach target API");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchHealth();
  }, [target]);

  return (
    <div className="min-h-screen bg-bg text-text p-6 font-sans">
      <div className="max-w-2xl mx-auto space-y-6">
        <header className="border-b border-border pb-4">
          <div className="flex items-center justify-between">
            <div>
              <div className="flex items-center gap-2">
                <span className={`w-2 h-2 rounded-full ${error ? "bg-coral" : health ? "bg-success" : "bg-muted"}`}></span>
                <h1 className="text-xl font-medium text-text">
                  REDLAB
                </h1>
              </div>
              <p className="text-xs text-muted mt-1 font-mono">
                Controlled cyber attack simulator · preflight status
              </p>
            </div>
            <button
              onClick={fetchHealth}
              disabled={loading}
              className="h-8 px-3 text-xs font-mono font-medium rounded-md border border-border bg-raised hover:bg-border text-text transition-colors disabled:opacity-50"
            >
              {loading ? "Pinging" : "Refresh"}
            </button>
          </div>
        </header>

        <section className="bg-surface border border-border rounded-lg p-4 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <h2 className="text-xs font-mono font-medium text-muted">
              Target backend configuration
            </h2>
            <div className="flex items-center gap-2">
              <label htmlFor="target-url" className="text-xs text-muted font-mono">
                Target:
              </label>
              <input
                id="target-url"
                type="text"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                className="bg-bg border border-border rounded-md h-8 px-3 text-xs font-mono text-text"
              />
            </div>
          </div>

          {loading && !health ? (
            <div className="text-xs text-muted font-mono py-4">
              Connecting to {target}/api/health
            </div>
          ) : error ? (
            <div className="border border-coral bg-raised p-3 rounded-md text-xs font-mono text-coral">
              Target unreachable: {error}
            </div>
          ) : (
            <div className="grid grid-cols-2 gap-4">
              <div className="border border-border bg-raised p-3 rounded-md">
                <span className="text-xs text-muted block mb-1 font-mono">API connection</span>
                <span
                  className={`text-sm font-mono font-medium capitalize ${
                    health.api === "ok" ? "text-success" : "text-critical"
                  }`}
                >
                  {health.api}
                </span>
              </div>

              <div className="border border-border bg-raised p-3 rounded-md">
                <span className="text-xs text-muted block mb-1 font-mono">Target datastore</span>
                <span
                  className={`text-sm font-mono font-medium ${
                    health.mongo === "ok" ? "text-success" : "text-critical"
                  }`}
                >
                  {health.mongo === "ok" ? "Connected" : "Down"}
                </span>
              </div>

              <div className="col-span-2 border border-border bg-raised p-3 rounded-md">
                <span className="text-xs text-muted block mb-1 font-mono">Target timestamp</span>
                <span className="text-xs font-mono text-text">
                  {health.time || "N/A"}
                </span>
              </div>
            </div>
          )}
        </section>

        <footer className="text-xs text-muted font-mono border-t border-border pt-4">
          REDLAB simulator console · phase 0 scaffold
        </footer>
      </div>
    </div>
  );
}
