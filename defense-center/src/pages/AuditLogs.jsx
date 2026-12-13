// Audit Logs Page per SPEC §11, §13, §14
import React, { useState, useEffect } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { api } from "../lib/api";
import { TimeCell } from "../components/common/TimeCell";
import { IpCell } from "../components/common/IpCell";
import { DataTable } from "../components/common/DataTable";
import { Skeleton } from "../components/common/Skeleton";
import { ErrorState } from "../components/common/ErrorState";
import { EmptyState } from "../components/common/EmptyState";

export default function AuditLogs() {
  const [logs, setLogs] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [chainStatus, setChainStatus] = useState(null);
  const [verifyingChain, setVerifyingChain] = useState(false);

  // Filters & Pagination
  const [actionFilter, setActionFilter] = useState("");
  const [actorFilter, setActorFilter] = useState("");
  const [targetFilter, setTargetFilter] = useState("");
  const [page, setPage] = useState(0);
  const pageSize = 25;

  const handleVerifyChain = async () => {
    setVerifyingChain(true);
    try {
      const res = await api.verifyAuditChain();
      setChainStatus(res);
    } catch (err) {
      setChainStatus({ valid: false, error: err.message });
    } finally {
      setVerifyingChain(false);
    }
  };

  const fetchLogs = async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        limit: pageSize,
        skip: page * pageSize,
      });
      if (actionFilter) params.append("action", actionFilter);
      if (actorFilter) params.append("actor", actorFilter);
      if (targetFilter) params.append("target", targetFilter);

      const data = await api.getAuditLogs(params.toString());
      setLogs(data.logs || []);
      setTotal(data.total || 0);
    } catch (err) {
      setError(err.message || "Failed to load audit logs");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchLogs();
  }, [page, actionFilter, actorFilter, targetFilter]);

  const totalPages = Math.ceil(total / pageSize);

  const columns = [
    {
      header: "Timestamp",
      field: "ts",
      render: (val) => <TimeCell timestamp={val} />,
    },
    {
      header: "Actor",
      field: "actor",
      render: (val) => (
        <span className="font-mono text-xs text-text">
          {val || "system"}
        </span>
      ),
    },
    {
      header: "Action",
      field: "action",
      render: (val) => (
        <span className="font-mono text-xs text-text">
          {val || "—"}
        </span>
      ),
    },
    {
      header: "Target",
      field: "target",
      render: (val) => <span className="font-mono text-xs text-muted">{val || "—"}</span>,
    },
    {
      header: "Outcome",
      field: "outcome",
      render: (val) => (
        <div className="flex items-center gap-2 text-xs">
          <span className={`w-1.5 h-1.5 rounded-full ${val === "success" ? "bg-success" : "bg-critical"}`} />
          <span className="text-text capitalize">{val === "success" ? "Success" : val || "failed"}</span>
        </div>
      ),
    },
    {
      header: "Source IP",
      field: "source_ip",
      render: (val) => <IpCell ip={val} />,
    },
    {
      header: "Record hash",
      field: "record_hash",
      render: (val) => {
        if (!val) return <span className="text-muted text-xs">—</span>;
        return (
          <span className="font-mono text-xs text-muted" title={val}>
            {val.slice(0, 8)}…{val.slice(-6)}
          </span>
        );
      },
    },
    {
      header: "Details",
      field: "detail",
      render: (val) => {
        if (!val || typeof val !== "object" || Object.keys(val).length === 0) return <span className="text-muted text-xs">—</span>;
        return (
          <pre className="font-mono text-xs text-muted max-w-xs truncate">
            {JSON.stringify(val)}
          </pre>
        );
      },
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-border pb-4">
        <div>
          <h1 className="text-lg font-medium text-text">Audit log</h1>
          <p className="text-xs text-muted mt-1">
            Immutable record of operator authentication, administration, containment decisions and maintenance
          </p>
        </div>
        <div className="flex items-center gap-2 self-start sm:self-auto">
          <button
            onClick={handleVerifyChain}
            disabled={verifyingChain}
            className="inline-flex items-center gap-2 h-8 px-3 bg-raised hover:bg-border border border-border text-xs text-text font-medium rounded transition-colors"
            title="Verify the SHA-256 record hash chain"
          >
            {chainStatus && (
              <span className={`w-1.5 h-1.5 rounded-full ${chainStatus.valid ? "bg-success" : "bg-critical"}`} />
            )}
            <span>{verifyingChain ? "Verifying" : chainStatus ? (chainStatus.valid ? `Chain valid (${chainStatus.count})` : "Chain broken") : "Verify hash chain"}</span>
          </button>
          <button
            onClick={fetchLogs}
            disabled={loading}
            className="inline-flex items-center h-8 px-3 bg-raised hover:bg-border border border-border text-xs text-text font-medium rounded transition-colors"
          >
            {loading ? "Refreshing" : "Refresh"}
          </button>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div>
          <label className="block text-xs text-muted mb-1">
            Filter by action
          </label>
          <input
            type="text"
            placeholder="e.g. login, block_create, clear"
            value={actionFilter}
            onChange={(e) => {
              setActionFilter(e.target.value);
              setPage(0);
            }}
            className="w-full h-8 bg-surface border border-border rounded px-3 text-xs text-text font-mono placeholder-muted focus:outline-none focus:border-accent"
          />
        </div>
        <div>
          <label className="block text-xs text-muted mb-1">
            Filter by actor
          </label>
          <input
            type="text"
            placeholder="e.g. admin"
            value={actorFilter}
            onChange={(e) => {
              setActorFilter(e.target.value);
              setPage(0);
            }}
            className="w-full h-8 bg-surface border border-border rounded px-3 text-xs text-text placeholder-muted focus:outline-none focus:border-accent"
          />
        </div>
        <div>
          <label className="block text-xs text-muted mb-1">
            Filter by target
          </label>
          <input
            type="text"
            placeholder="e.g. 192.168.1.100"
            value={targetFilter}
            onChange={(e) => {
              setTargetFilter(e.target.value);
              setPage(0);
            }}
            className="w-full h-8 bg-surface border border-border rounded px-3 text-xs text-text font-mono placeholder-muted focus:outline-none focus:border-accent"
          />
        </div>
      </div>

      {/* Content */}
      {loading ? (
        <div className="space-y-2">
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-12 w-full" />
          <Skeleton className="h-12 w-full" />
          <Skeleton className="h-12 w-full" />
          <Skeleton className="h-12 w-full" />
        </div>
      ) : error ? (
        <ErrorState error={error} onRetry={fetchLogs} />
      ) : logs.length === 0 ? (
        <EmptyState
          title="No audit logs found"
          message={
            actionFilter || actorFilter || targetFilter
              ? "No records match the current filters."
              : "No audit events have been logged yet."
          }
        />
      ) : (
        <div className="space-y-3">
          <DataTable columns={columns} data={logs} rowKey={(r, i) => r._id || `${r.ts}_${r.action}_${i}`} />

          {/* Pagination */}
          <div className="flex items-center justify-between text-xs text-muted pt-2 border-t border-border px-1">
            <div>
              Showing {logs.length > 0 ? page * pageSize + 1 : 0} to{" "}
              {Math.min((page + 1) * pageSize, total)} of {total} events
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                disabled={page === 0}
                className="inline-flex items-center gap-1 h-8 px-3 bg-raised hover:bg-border border border-border rounded text-text disabled:opacity-40 transition-colors"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                Previous
              </button>
              <span className="font-mono text-text">
                {page + 1} / {totalPages || 1}
              </span>
              <button
                onClick={() => setPage((p) => p + 1)}
                disabled={page + 1 >= totalPages}
                className="inline-flex items-center gap-1 h-8 px-3 bg-raised hover:bg-border border border-border rounded text-text disabled:opacity-40 transition-colors"
              >
                Next
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
