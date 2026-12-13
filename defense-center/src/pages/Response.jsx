// Response & Threat Containment Page per SPEC §10, §13, §14
import React, { useState } from "react";
import { Link } from "react-router-dom";
import { useLive } from "../hooks/useLive";
import { api } from "../lib/api";
import { IpCell } from "../components/common/IpCell";
import { TimeCell } from "../components/common/TimeCell";
import { ConfirmDialog } from "../components/common/ConfirmDialog";
import { TableSkeleton } from "../components/common/Skeleton";
import { ErrorState } from "../components/common/ErrorState";

const RESPONSE_EVENTS = ["response", "block"];
const BLOCKS_EVENTS = ["block", "response"];
const LAB_STATE_EVENTS = ["health", "reset"];

export function Response() {
  const [confirmModal, setConfirmModal] = useState({
    isOpen: false,
    title: "",
    description: "",
    onConfirm: null,
    isDestructive: false,
  });

  const { data: actionsData, loading: loadingActions, reload: reloadActions } = useLive(
    () => api.getResponseActions(),
    RESPONSE_EVENTS
  );

  const { data: blocksData, loading: loadingBlocks, reload: reloadBlocks } = useLive(
    () => api.getActiveBlocks(),
    BLOCKS_EVENTS
  );

  const { data: labState, reload: reloadLabState } = useLive(
    () => api.getLabState(),
    LAB_STATE_EVENTS
  );

  const actions = actionsData?.actions || [];
  const blocks = blocksData?.blocks || [];
  const proposedActions = actions.filter((a) => a.state === "proposed");
  const actionHistory = actions.filter((a) => a.state !== "proposed");

  const handleApprove = async (actionId) => {
    try {
      await api.approveResponseAction(actionId);
      reloadActions();
      reloadBlocks();
    } catch (err) {
      alert(`Approval failed: ${err.message}`);
    }
  };

  const handleReject = async (actionId) => {
    const reason = prompt("Enter rejection reason for audit log:", "Deemed benign or test traffic");
    if (reason === null) return;
    try {
      await api.rejectResponseAction(actionId, reason);
      reloadActions();
    } catch (err) {
      alert(`Rejection failed: ${err.message}`);
    }
  };

  const handleReleaseBlock = async (ip) => {
    try {
      await api.releaseBlock(ip);
      reloadBlocks();
      reloadActions();
    } catch (err) {
      alert(`Release failed: ${err.message}`);
    }
  };

  const handleExtendBlock = async (ip, seconds) => {
    try {
      await api.extendBlock(ip, seconds);
      reloadBlocks();
    } catch (err) {
      alert(`Extension failed: ${err.message}`);
    }
  };

  const handleToggleKillSwitch = () => {
    const isCurrentlyEnabled = labState?.lab_enabled ?? true;
    setConfirmModal({
      isOpen: true,
      title: isCurrentlyEnabled ? "Engage defensive kill switch" : "Disengage kill switch",
      description: isCurrentlyEnabled
        ? "Engaging the kill switch immediately disables the public decoy surface (/lab/*). In-flight requests will be rejected with HTTP 503."
        : "Disengaging the kill switch restores the public decoy surface to accept synthetic lab traffic.",
      isDestructive: isCurrentlyEnabled,
      onConfirm: async () => {
        try {
          if (isCurrentlyEnabled) {
            await api.stopLab();
          } else {
            await api.startLab();
          }
          reloadLabState();
        } catch (e) {
          alert(`Failed to toggle kill switch: ${e.message}`);
        } finally {
          setConfirmModal((prev) => ({ ...prev, isOpen: false }));
        }
      },
    });
  };

  return (
    <div className="space-y-6">
      {/* Title & Kill Switch Card */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-medium text-text">Response</h1>
          <p className="text-xs text-muted mt-1">
            Human approval of application-level containment (HTTP 403 blocks)
          </p>
        </div>

        {/* Kill Switch Tile */}
        <div className="flex items-center gap-4 px-4 py-2 bg-surface border border-border rounded-lg">
          <div className="flex items-center gap-2">
            <span
              className={`w-2 h-2 rounded-full ${labState?.lab_enabled ? "bg-success" : "bg-critical"}`}
            />
            <div className="text-xs">
              <span className="text-muted">Kill switch </span>
              <span className="font-mono text-text">
                {labState?.lab_enabled ? "Disengaged (active)" : "Engaged (stopped)"}
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={handleToggleKillSwitch}
            className="h-8 px-3 text-xs font-medium rounded bg-raised border border-border text-text hover:bg-border transition-colors"
          >
            {labState?.lab_enabled ? "Stop decoys" : "Start decoys"}
          </button>
        </div>
      </div>

      {/* 1. Proposed Containment Actions */}
      <div className="bg-surface border border-border rounded-lg p-5">
        <div className="flex items-center justify-between mb-4 border-b border-border pb-3">
          <div>
            <h2 className="text-sm font-medium text-text">
              Pending containment proposals ({proposedActions.length})
            </h2>
            <p className="text-xs text-muted mt-1">
              Recommended automatically when correlated incidents reach high or critical risk
            </p>
          </div>
        </div>

        {loadingActions && !actionsData ? (
          <TableSkeleton rows={3} cols={5} />
        ) : proposedActions.length === 0 ? (
          <div className="text-xs text-muted text-center py-6">
            No pending containment proposals. High and critical incidents surface recommendations here.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="border-b border-border text-muted font-medium">
                <tr>
                  <th className="px-3 py-2">Action ID</th>
                  <th className="px-3 py-2">Target source IP</th>
                  <th className="px-3 py-2">Incident ref</th>
                  <th className="px-3 py-2">Recommendation rationale</th>
                  <th className="px-3 py-2">Default TTL</th>
                  <th className="px-3 py-2 text-right">Decision</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {proposedActions.map((act) => (
                  <tr key={act.action_id} className="hover:bg-raised/50">
                    <td className="px-3 py-3 font-mono text-accent">{act.action_id}</td>
                    <td className="px-3 py-3">
                      <IpCell ip={act.source_ip} />
                    </td>
                    <td className="px-3 py-3 font-mono">
                      <Link to={`/incidents/${act.incident_id}`} className="text-accent hover:underline">
                        {act.incident_id}
                      </Link>
                    </td>
                    <td className="px-3 py-3 text-muted max-w-sm">{act.reason}</td>
                    <td className="px-3 py-3 font-mono tabular-nums text-muted">{act.ttl_seconds}s</td>
                    <td className="px-3 py-3 text-right">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleApprove(act.action_id)}
                          className="inline-flex items-center h-8 px-3 rounded bg-accent text-bg font-medium hover:bg-accent/90 transition-colors"
                        >
                          <span>Approve block</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => handleReject(act.action_id)}
                          className="inline-flex items-center h-8 px-3 rounded bg-raised border border-border text-muted hover:text-text hover:bg-border transition-colors"
                        >
                          <span>Reject</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* 2. Active Enforced Blocks */}
      <div className="bg-surface border border-border rounded-lg p-5">
        <div className="flex items-center justify-between mb-4 border-b border-border pb-3">
          <div>
            <h2 className="text-sm font-medium text-text">
              Active enforced blocks ({blocks.length})
            </h2>
            <p className="text-xs text-muted mt-1">
              Live HTTP 403 blocks enforced at the reverse proxy ingestion layer
            </p>
          </div>
        </div>

        {loadingBlocks && !blocksData ? (
          <TableSkeleton rows={3} cols={5} />
        ) : blocks.length === 0 ? (
          <div className="text-xs text-muted text-center py-6">
            No active blocks enforced. Approved actions will appear with live countdowns.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="border-b border-border text-muted font-medium">
                <tr>
                  <th className="px-3 py-2">Blocked IP</th>
                  <th className="px-3 py-2">Enforcement</th>
                  <th className="px-3 py-2">Remaining TTL</th>
                  <th className="px-3 py-2">Expires at</th>
                  <th className="px-3 py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {blocks.map((blk) => (
                  <tr key={blk.source_ip} className="hover:bg-raised/50">
                    <td className="px-3 py-3">
                      <IpCell ip={blk.source_ip} />
                    </td>
                    <td className="px-3 py-3 font-mono text-xs text-critical">
                      {blk.kind || "block"}
                    </td>
                    <td className="px-3 py-3 font-mono tabular-nums text-text">
                      {blk.remaining_seconds}s
                    </td>
                    <td className="px-3 py-3">
                      <TimeCell timestamp={blk.expires_at} />
                    </td>
                    <td className="px-3 py-3 text-right">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleExtendBlock(blk.source_ip, 300)}
                          className="h-8 px-2 inline-flex items-center rounded bg-raised border border-border text-xs text-muted hover:text-text transition-colors"
                          title="Extend block by 5 minutes"
                        >
                          +5m
                        </button>
                        <button
                          type="button"
                          onClick={() => handleExtendBlock(blk.source_ip, 600)}
                          className="h-8 px-2 inline-flex items-center rounded bg-raised border border-border text-xs text-muted hover:text-text transition-colors"
                          title="Extend block by 10 minutes"
                        >
                          +10m
                        </button>
                        <button
                          type="button"
                          onClick={() => handleReleaseBlock(blk.source_ip)}
                          className="h-8 px-3 inline-flex items-center rounded bg-raised border border-border text-critical hover:bg-border transition-colors font-medium"
                        >
                          Release block
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* 3. Action History & Verification Log */}
      <div className="bg-surface border border-border rounded-lg p-5">
        <h2 className="text-sm font-medium text-text mb-4">
          Containment action history ({actionHistory.length})
        </h2>
        {actionHistory.length === 0 ? (
          <div className="text-xs text-muted text-center py-4">No historical actions recorded.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="border-b border-border text-muted font-medium">
                <tr>
                  <th className="px-3 py-2">Action ID</th>
                  <th className="px-3 py-2">Source IP</th>
                  <th className="px-3 py-2">State</th>
                  <th className="px-3 py-2">Approved by</th>
                  <th className="px-3 py-2">Verified at</th>
                  <th className="px-3 py-2">Verified event fingerprint</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border font-mono text-xs">
                {actionHistory.map((act) => (
                  <tr key={act.action_id} className="hover:bg-raised/50">
                    <td className="px-3 py-2 text-accent">{act.action_id}</td>
                    <td className="px-3 py-2">
                      <IpCell ip={act.source_ip} />
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={
                          act.state === "verified"
                            ? "text-success"
                            : act.state === "applied"
                            ? "text-text"
                            : act.state === "rejected"
                            ? "text-critical"
                            : "text-muted"
                        }
                      >
                        {act.state}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-text font-sans">{act.approved_by || "—"}</td>
                    <td className="px-3 py-2">
                      {act.verified_at ? <TimeCell timestamp={act.verified_at} /> : "—"}
                    </td>
                    <td className="px-3 py-2 text-muted truncate max-w-[140px]" title={act.verified_event_id}>
                      {act.verified_event_id ? act.verified_event_id.slice(0, 10) + "…" : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Confirmation Modal */}
      <ConfirmDialog
        isOpen={confirmModal.isOpen}
        onClose={() => setConfirmModal((prev) => ({ ...prev, isOpen: false }))}
        onConfirm={confirmModal.onConfirm}
        title={confirmModal.title}
        description={confirmModal.description}
        isDestructive={confirmModal.isDestructive}
        confirmButtonText="Execute toggle"
      />
    </div>
  );
}
