import { useState, useEffect } from "react";

export default function StatusPage() {
  const [health, setHealth] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchHealth = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/health");
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      setHealth(data);
    } catch (err) {
      setError(err.message || "Failed to connect to backend");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchHealth();
  }, []);

  return (
    <div className="min-h-screen bg-bg text-text p-6 font-sans">
      <div className="max-w-2xl mx-auto space-y-6">
        <header className="border-b border-border pb-4">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-lg font-medium text-text">
                SENTINEL-X Defense Center
              </h1>
              <p className="text-xs text-muted mt-1 font-mono">
                System preflight and telemetry status
              </p>
            </div>
            <button
              onClick={fetchHealth}
              disabled={loading}
              className="h-8 px-3 text-xs font-medium rounded border border-border bg-surface hover:bg-raised text-text transition-colors disabled:opacity-50"
            >
              {loading ? "Checking" : "Refresh"}
            </button>
          </div>
        </header>

        <section className="bg-surface border border-border rounded-lg p-5 space-y-4">
          <h2 className="text-sm font-medium text-text">
            Backend connectivity
          </h2>

          {loading && !health ? (
            <div className="text-xs text-muted font-mono py-4">
              Querying /api/health
            </div>
          ) : error ? (
            <div className="border border-border p-3 rounded text-xs font-mono text-critical">
              Status: Offline - {error}
            </div>
          ) : (
            <div className="grid grid-cols-2 gap-4">
              <div className="bg-raised p-3 rounded">
                <span className="text-xs text-muted block mb-1">FastAPI backend</span>
                <span
                  className={`text-sm font-mono ${
                    health.api === "ok" ? "text-success" : "text-critical"
                  }`}
                >
                  {health.api}
                </span>
              </div>

              <div className="bg-raised p-3 rounded">
                <span className="text-xs text-muted block mb-1">Local MongoDB</span>
                <span
                  className={`text-sm font-mono ${
                    health.mongo === "ok" ? "text-success" : "text-critical"
                  }`}
                >
                  {health.mongo === "ok" ? "Connected" : "Down"}
                </span>
              </div>

              <div className="col-span-2 bg-raised p-3 rounded">
                <span className="text-xs text-muted block mb-1">Server clock (UTC)</span>
                <span className="text-xs font-mono text-text">
                  {health.time || "Unknown"}
                </span>
              </div>
            </div>
          )}
        </section>

        <footer className="text-xs text-muted font-mono border-t border-border pt-4">
          SENTINEL-X SOC console
        </footer>
      </div>
    </div>
  );
}
