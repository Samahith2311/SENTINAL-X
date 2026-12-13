// System Settings, Database Status, Allowlist, and Scoped Clear/Reset per SPEC §4, §10, §13, §14
import React, { useState, useEffect } from "react";
import { X } from "lucide-react";
import { api } from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { Skeleton } from "../components/common/Skeleton";
import { ErrorState } from "../components/common/ErrorState";

export default function Settings() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";

  const [settings, setSettings] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Allowlist state
  const [allowlist, setAllowlist] = useState([]);
  const [newIp, setNewIp] = useState("");
  const [allowlistSaving, setAllowlistSaving] = useState(false);
  const [allowlistMsg, setAllowlistMsg] = useState(null);

  // Clear modal state
  const [clearModalOpen, setClearModalOpen] = useState(false);
  const [clearPreview, setClearPreview] = useState(null);
  const [clearLoading, setClearLoading] = useState(false);
  const [clearConfirmText, setClearConfirmText] = useState("");
  const [clearError, setClearError] = useState(null);

  // Reset modal state
  const [resetModalOpen, setResetModalOpen] = useState(false);
  const [keepRuns, setKeepRuns] = useState(false);
  const [resetLoading, setResetLoading] = useState(false);
  const [resetConfirmText, setResetConfirmText] = useState("");
  const [resetError, setResetError] = useState(null);

  const fetchSettings = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getSettings();
      setSettings(data);
      if (data.lab?.allowlist) {
        setAllowlist(data.lab.allowlist);
      }
    } catch (err) {
      setError(err.message || "Failed to load system settings");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchSettings();
  }, []);

  const handleSaveAllowlist = async (updatedList) => {
    setAllowlistSaving(true);
    setAllowlistMsg(null);
    try {
      await api.updateAllowlist(updatedList);
      setAllowlist(updatedList);
      setAllowlistMsg("Allowlist updated");
    } catch (err) {
      setAllowlistMsg("Error: " + err.message);
    } finally {
      setAllowlistSaving(false);
    }
  };

  const handleAddIp = (e) => {
    e.preventDefault();
    const trimmed = newIp.trim();
    if (!trimmed || allowlist.includes(trimmed)) return;
    const nextList = [...allowlist, trimmed];
    setNewIp("");
    handleSaveAllowlist(nextList);
  };

  const handleRemoveIp = (ipToRemove) => {
    const nextList = allowlist.filter((ip) => ip !== ipToRemove);
    handleSaveAllowlist(nextList);
  };

  const openClearModal = async () => {
    setClearModalOpen(true);
    setClearConfirmText("");
    setClearError(null);
    setClearLoading(true);
    try {
      const preview = await api.previewClear("all");
      setClearPreview(preview);
    } catch (err) {
      setClearError("Failed to fetch clear preview: " + err.message);
    } finally {
      setClearLoading(false);
    }
  };

  const handleExecuteClear = async () => {
    if (clearConfirmText !== "CLEAR") return;
    setClearLoading(true);
    setClearError(null);
    try {
      await api.executeClear("all");
      setClearModalOpen(false);
      await fetchSettings();
      alert("Lab activity cleared successfully. Baseline verified.");
    } catch (err) {
      setClearError(err.message || "Failed to execute clear");
    } finally {
      setClearLoading(false);
    }
  };

  const openResetModal = () => {
    setResetModalOpen(true);
    setResetConfirmText("");
    setKeepRuns(false);
    setResetError(null);
  };

  const handleExecuteReset = async () => {
    if (resetConfirmText !== "RESET") return;
    setResetLoading(true);
    setResetError(null);
    try {
      await api.executeReset(keepRuns);
      setResetModalOpen(false);
      await fetchSettings();
      alert("Lab environment reset successfully to clean baseline.");
    } catch (err) {
      setResetError(err.message || "Failed to execute reset");
    } finally {
      setResetLoading(false);
    }
  };

  if (loading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-10 w-48" />
        <Skeleton className="h-32 w-full" />
        <Skeleton className="h-48 w-full" />
        <Skeleton className="h-32 w-full" />
      </div>
    );
  }

  if (error) {
    return <ErrorState error={error} onRetry={fetchSettings} />;
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-border pb-4">
        <div>
          <h1 className="text-lg font-medium text-text">Settings</h1>
          <p className="text-xs text-muted mt-1">
            Database status, retention limits, detection thresholds, allowlist and maintenance operations
          </p>
        </div>
        <button
          onClick={fetchSettings}
          className="inline-flex items-center h-8 px-3 bg-raised hover:bg-border border border-border text-xs text-text font-medium rounded transition-colors self-start sm:self-auto"
        >
          Refresh
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Database & System Health */}
        <div className="bg-surface border border-border rounded-lg p-5 space-y-4">
          <div className="text-sm font-medium text-text border-b border-border pb-3">
            Database and system telemetry
          </div>

          <div className="grid grid-cols-2 gap-4 text-xs">
            <div className="bg-raised p-3 rounded">
              <div className="text-xs text-muted mb-1">MongoDB status</div>
              <div className="flex items-center gap-2">
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    settings?.database?.status === "connected" ? "bg-success" : "bg-critical"
                  }`}
                />
                <span className="text-text">
                  {settings?.database?.status === "connected" ? "Connected" : "Disconnected"}
                </span>
              </div>
            </div>

            <div className="bg-raised p-3 rounded">
              <div className="text-xs text-muted mb-1">Database name</div>
              <div className="font-mono text-text">{settings?.database?.name || "sentinel_x"}</div>
            </div>

            <div className="bg-raised p-3 rounded">
              <div className="text-xs text-muted mb-1">Event generation</div>
              <div className="font-mono text-text">#{settings?.lab?.generation || 1}</div>
            </div>

            <div className="bg-raised p-3 rounded">
              <div className="text-xs text-muted mb-1">Lab mode</div>
              <div className="font-mono text-text">
                {settings?.lab?.lab_enabled ? "Enabled" : "Paused"}
              </div>
            </div>
          </div>

          {/* Retention & Limits */}
          <div className="pt-2">
            <div className="text-xs font-medium text-text mb-2">Retention and safety limits</div>
            <div className="grid grid-cols-2 gap-2 text-xs font-mono bg-raised p-3 rounded">
              <div className="flex justify-between py-1 border-b border-border">
                <span className="text-muted">Event retention</span>
                <span className="text-text">{settings?.retention?.events_days} days</span>
              </div>
              <div className="flex justify-between py-1 border-b border-border">
                <span className="text-muted">Audit log retention</span>
                <span className="text-text">{settings?.retention?.audit_days} days</span>
              </div>
              <div className="flex justify-between py-1">
                <span className="text-muted">Max requests per run</span>
                <span className="text-text">{settings?.limits?.max_requests_per_run}</span>
              </div>
              <div className="flex justify-between py-1">
                <span className="text-muted">Max run duration</span>
                <span className="text-text">{settings?.limits?.max_duration_seconds}s</span>
              </div>
              <div className="flex justify-between py-1">
                <span className="text-muted">Session timeout</span>
                <span className="text-text">{settings?.session?.idle_minutes}m idle</span>
              </div>
              <div className="flex justify-between py-1">
                <span className="text-muted">Max payload size</span>
                <span className="text-text">{settings?.limits?.max_payload_bytes / 1024} KB</span>
              </div>
            </div>
          </div>
        </div>

        {/* Allowlist Management */}
        <div className="bg-surface border border-border rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-border pb-3">
            <div className="text-sm font-medium text-text">Source IP allowlist</div>
            {allowlistMsg && (
              <span className="text-xs text-muted">{allowlistMsg}</span>
            )}
          </div>

          <p className="text-xs text-muted leading-relaxed">
            Allowlisted IP addresses bypass auto-containment rate limiting and simulated hostile blocks.
            Localhost (<code>127.0.0.1</code>, <code>::1</code>) is protected by default.
          </p>

          <div className="space-y-2">
            <div className="flex flex-wrap gap-2">
              {allowlist.map((ip) => (
                <div
                  key={ip}
                  className="flex items-center gap-2 bg-raised px-3 py-1 rounded text-xs font-mono text-text"
                >
                  <span>{ip}</span>
                  {isAdmin && ip !== "127.0.0.1" && ip !== "::1" && (
                    <button
                      onClick={() => handleRemoveIp(ip)}
                      className="text-muted hover:text-critical transition-colors"
                      title="Remove IP"
                    >
                      <X className="w-3 h-3" />
                    </button>
                  )}
                </div>
              ))}
            </div>

            {isAdmin && (
              <form onSubmit={handleAddIp} className="flex items-center gap-2 pt-2">
                <input
                  type="text"
                  placeholder="e.g. 192.168.1.50"
                  value={newIp}
                  onChange={(e) => setNewIp(e.target.value)}
                  className="flex-1 h-8 bg-surface border border-border rounded px-3 text-xs text-text font-mono focus:outline-none focus:border-accent"
                />
                <button
                  type="submit"
                  disabled={allowlistSaving || !newIp.trim()}
                  className="inline-flex items-center h-8 px-3 bg-accent hover:bg-accent/90 text-bg text-xs font-medium rounded transition-colors disabled:opacity-50"
                >
                  Add IP
                </button>
              </form>
            )}
          </div>

          {/* Detection Parameters Overview */}
          <div className="pt-2">
            <div className="text-xs font-medium text-text mb-2">Core engine thresholds</div>
            <div className="grid grid-cols-2 gap-2 text-xs font-mono bg-raised p-3 rounded">
              <div className="flex justify-between py-1 border-b border-border">
                <span className="text-muted">Auth burst</span>
                <span className="text-text">≥ {settings?.detection_thresholds?.auth_burst_threshold} / 60s</span>
              </div>
              <div className="flex justify-between py-1 border-b border-border">
                <span className="text-muted">Recon paths</span>
                <span className="text-text">≥ {settings?.detection_thresholds?.recon_distinct_paths} / 60s</span>
              </div>
              <div className="flex justify-between py-1">
                <span className="text-muted">Rate burst</span>
                <span className="text-text">≥ {settings?.detection_thresholds?.rate_limit_threshold} / 10s</span>
              </div>
              <div className="flex justify-between py-1">
                <span className="text-muted">Multi-stage</span>
                <span className="text-text">≥ {settings?.detection_thresholds?.multistage_categories} categories</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Lab Maintenance Operations (Admin only) */}
      {isAdmin && (
        <div className="bg-surface border border-border rounded-lg p-5 space-y-4">
          <div className="text-sm font-medium text-text border-b border-border pb-3">
            Maintenance and lifecycle operations
            <span className="block text-xs text-muted font-normal mt-1">Admin only</span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* Scoped Clear Card */}
            <div className="bg-raised p-4 rounded-lg flex flex-col justify-between">
              <div>
                <div className="font-medium text-text text-sm mb-1">Clear lab activity</div>
                <p className="text-xs text-muted leading-relaxed mb-4">
                  Deletes all simulation events, alerts, incidents, responses and blocked sources.
                  <strong className="text-text block mt-1">
                    Preserves users, active sessions, registered assets, system settings and audit logs.
                  </strong>
                </p>
              </div>
              <button
                onClick={openClearModal}
                className="w-full h-8 px-4 bg-surface hover:bg-border border border-border text-text text-xs font-medium rounded transition-colors"
              >
                Clear lab activity
              </button>
            </div>

            {/* Reset Environment Card */}
            <div className="bg-raised p-4 rounded-lg flex flex-col justify-between">
              <div>
                <div className="font-medium text-text text-sm mb-1">Reset lab environment</div>
                <p className="text-xs text-muted leading-relaxed mb-4">
                  Resets the entire lab environment to a baseline state, cancels all running scenarios, drains
                  active streams and increments the generation counter.
                </p>
              </div>
              <button
                onClick={openResetModal}
                className="w-full h-8 px-4 bg-surface hover:bg-border border border-border text-critical text-xs font-medium rounded transition-colors"
              >
                Reset lab environment
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Clear Confirmation Modal */}
      {clearModalOpen && (
        <div className="fixed inset-0 bg-bg/80 z-50 flex items-center justify-center p-4">
          <div className="bg-surface border border-border rounded-lg max-w-lg w-full p-5 space-y-4">
            <div className="text-text text-sm font-medium">Confirm scoped clear of lab activity</div>

            {clearError && (
              <div className="p-3 border border-border rounded text-xs text-critical">
                {clearError}
              </div>
            )}

            <p className="text-xs text-muted leading-relaxed">
              This operation purges all ephemeral lab telemetry. The following documents will be deleted:
            </p>

            {clearPreview ? (
              <div className="grid grid-cols-2 gap-2 text-xs font-mono bg-raised p-3 rounded">
                {Object.entries(clearPreview.counts || {}).map(([key, val]) => (
                  <div key={key} className="flex justify-between py-0.5 border-b border-border">
                    <span className="text-muted">{key.replace("_", " ")}</span>
                    <span className="text-text">{val}</span>
                  </div>
                ))}
                <div className="col-span-2 pt-1 flex justify-between text-accent">
                  <span>Total items to delete</span>
                  <span>{clearPreview.total}</span>
                </div>
              </div>
            ) : (
              <div className="text-xs text-muted">Loading preview counts</div>
            )}

            <div className="text-xs bg-raised p-3 rounded text-muted">
              To confirm, type <strong className="text-text font-mono">CLEAR</strong> in the field below
            </div>

            <input
              type="text"
              placeholder="Type CLEAR to confirm"
              value={clearConfirmText}
              onChange={(e) => setClearConfirmText(e.target.value)}
              className="w-full h-8 bg-surface border border-border rounded px-3 text-xs text-text font-mono focus:outline-none focus:border-accent"
            />

            <div className="flex items-center justify-end gap-2 pt-3 border-t border-border">
              <button
                type="button"
                onClick={() => setClearModalOpen(false)}
                disabled={clearLoading}
                className="h-8 px-3 rounded text-xs text-muted hover:text-text hover:bg-raised transition-colors"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleExecuteClear}
                disabled={clearLoading || clearConfirmText !== "CLEAR"}
                className="h-8 px-4 rounded text-xs bg-warning hover:bg-warning/90 text-bg font-medium transition-colors disabled:opacity-40"
              >
                {clearLoading ? "Clearing" : "Execute clear"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Reset Confirmation Modal */}
      {resetModalOpen && (
        <div className="fixed inset-0 bg-bg/80 z-50 flex items-center justify-center p-4">
          <div className="bg-surface border border-border rounded-lg max-w-lg w-full p-5 space-y-4">
            <div className="text-text text-sm font-medium">Confirm complete lab reset</div>

            {resetError && (
              <div className="p-3 border border-border rounded text-xs text-critical">
                {resetError}
              </div>
            )}

            <p className="text-xs text-muted leading-relaxed">
              This resets the lab to baseline state, stops any active runs, clears telemetry collections, and
              increments the SSE generation id.
            </p>

            <label className="flex items-center gap-2 text-xs text-text cursor-pointer select-none">
              <input
                type="checkbox"
                checked={keepRuns}
                onChange={(e) => setKeepRuns(e.target.checked)}
                className="rounded bg-raised border-border text-accent focus:ring-focus"
              />
              <span>Keep scenario run history records (archive run audit summaries)</span>
            </label>

            <div className="text-xs bg-raised p-3 rounded text-muted">
              To confirm, type <strong className="text-critical font-mono">RESET</strong> in the field below
            </div>

            <input
              type="text"
              placeholder="Type RESET to confirm"
              value={resetConfirmText}
              onChange={(e) => setResetConfirmText(e.target.value)}
              className="w-full h-8 bg-surface border border-border rounded px-3 text-xs text-text font-mono focus:outline-none focus:border-accent"
            />

            <div className="flex items-center justify-end gap-2 pt-3 border-t border-border">
              <button
                type="button"
                onClick={() => setResetModalOpen(false)}
                disabled={resetLoading}
                className="h-8 px-3 rounded text-xs text-muted hover:text-text hover:bg-raised transition-colors"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleExecuteReset}
                disabled={resetLoading || resetConfirmText !== "RESET"}
                className="h-8 px-4 rounded text-xs bg-critical hover:bg-critical/90 text-bg font-medium transition-colors disabled:opacity-40"
              >
                {resetLoading ? "Resetting" : "Execute reset"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
