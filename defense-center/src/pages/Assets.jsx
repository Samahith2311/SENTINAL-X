// Asset Inventory & Management per SPEC §11 and §14
import React, { useState, useEffect } from "react";
import { Edit2, Trash2 } from "lucide-react";
import { api } from "../lib/api";
import { useAuth } from "../context/AuthContext";
import { SeverityChip } from "../components/common/SeverityChip";
import { TimeCell } from "../components/common/TimeCell";
import { DataTable } from "../components/common/DataTable";
import { Skeleton } from "../components/common/Skeleton";
import { ErrorState } from "../components/common/ErrorState";
import { EmptyState } from "../components/common/EmptyState";
import { ConfirmDialog } from "../components/common/ConfirmDialog";

export default function Assets() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";

  const [assets, setAssets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [search, setSearch] = useState("");

  // Create / Edit modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editingAsset, setEditingAsset] = useState(null);
  const [formData, setFormData] = useState({
    name: "",
    kind: "service",
    address: "",
    criticality: "medium",
  });
  const [formSubmitting, setFormSubmitting] = useState(false);
  const [formError, setFormError] = useState(null);

  // Delete modal state
  const [deleteTarget, setDeleteTarget] = useState(null);
  const [deleteLoading, setDeleteLoading] = useState(false);

  const fetchAssets = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getAssets();
      setAssets(data.assets || []);
    } catch (err) {
      setError(err.message || "Failed to load assets");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAssets();
  }, []);

  const openCreateModal = () => {
    setEditingAsset(null);
    setFormData({ name: "", kind: "service", address: "", criticality: "medium" });
    setFormError(null);
    setModalOpen(true);
  };

  const openEditModal = (asset) => {
    setEditingAsset(asset);
    setFormData({
      name: asset.name,
      kind: asset.kind,
      address: asset.address,
      criticality: asset.criticality,
    });
    setFormError(null);
    setModalOpen(true);
  };

  const handleFormSubmit = async (e) => {
    e.preventDefault();
    setFormSubmitting(true);
    setFormError(null);

    try {
      if (editingAsset) {
        await api.updateAsset(editingAsset.asset_id, formData);
      } else {
        await api.createAsset(formData);
      }
      setModalOpen(false);
      await fetchAssets();
    } catch (err) {
      setFormError(err.message || "Failed to save asset");
    } finally {
      setFormSubmitting(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleteLoading(true);
    try {
      await api.deleteAsset(deleteTarget.asset_id);
      setDeleteTarget(null);
      await fetchAssets();
    } catch (err) {
      alert("Failed to delete asset: " + err.message);
    } finally {
      setDeleteLoading(false);
    }
  };

  const filteredAssets = assets.filter((a) => {
    const q = search.toLowerCase();
    return (
      !search ||
      a.name.toLowerCase().includes(q) ||
      a.asset_id.toLowerCase().includes(q) ||
      a.address.toLowerCase().includes(q) ||
      a.kind.toLowerCase().includes(q)
    );
  });

  const columns = [
    {
      header: "Asset ID / name",
      field: "asset_id",
      render: (val, row) => (
        <div>
          <div className="font-medium text-text">{row?.name || "—"}</div>
          <div className="font-mono text-xs text-muted">{val || row?.asset_id || "—"}</div>
        </div>
      ),
    },
    {
      header: "Kind",
      field: "kind",
      render: (val) => (
        <span className="font-mono text-xs text-muted">
          {val || "—"}
        </span>
      ),
    },
    {
      header: "Address / host",
      field: "address",
      render: (val) => <span className="font-mono text-xs text-text">{val || "—"}</span>,
    },
    {
      header: "Criticality",
      field: "criticality",
      render: (val) => <SeverityChip severity={val} />,
    },
    {
      header: "Created",
      field: "created_at",
      render: (val, row) => (
        <div>
          <TimeCell timestamp={val || row?.created_at} />
          <div className="text-xs text-muted">by {row?.created_by || "system"}</div>
        </div>
      ),
    },
    ...(isAdmin
      ? [
          {
            header: "Actions",
            field: "actions",
            render: (_, row) => (
              <div className="flex items-center gap-2">
                <button
                  onClick={() => openEditModal(row)}
                  className="p-2 hover:bg-raised text-muted hover:text-text rounded transition-colors"
                  title="Edit asset"
                >
                  <Edit2 className="w-3.5 h-3.5" />
                </button>
                <button
                  onClick={() => setDeleteTarget(row)}
                  className="p-2 hover:bg-raised text-muted hover:text-critical rounded transition-colors"
                  title="Delete asset"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ),
          },
        ]
      : []),
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-border pb-4">
        <div>
          <h1 className="text-lg font-medium text-text">Assets</h1>
          <p className="text-xs text-muted mt-1">
            Hosts, services and critical infrastructure monitored by Sentinel-X
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={fetchAssets}
            disabled={loading}
            className="inline-flex items-center h-8 px-3 bg-raised hover:bg-border border border-border text-xs text-text font-medium rounded transition-colors"
          >
            {loading ? "Refreshing" : "Refresh"}
          </button>
          {isAdmin && (
            <button
              onClick={openCreateModal}
              className="inline-flex items-center h-8 px-3 bg-accent hover:bg-accent/90 text-bg text-xs font-medium rounded transition-colors"
            >
              Add asset
            </button>
          )}
        </div>
      </div>

      {/* Search / Filters */}
      <div className="flex items-center gap-3">
        <div className="flex-1">
          <input
            type="text"
            placeholder="Search assets by name, ID, kind or address"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full h-10 bg-surface border border-border rounded px-3 text-xs text-text placeholder-muted focus:outline-none focus:border-accent"
          />
        </div>
      </div>

      {/* Content */}
      {loading ? (
        <div className="space-y-2">
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-14 w-full" />
          <Skeleton className="h-14 w-full" />
          <Skeleton className="h-14 w-full" />
        </div>
      ) : error ? (
        <ErrorState error={error} onRetry={fetchAssets} />
      ) : filteredAssets.length === 0 ? (
        <EmptyState
          title="No assets found"
          message={
            search
              ? "No assets match the search."
              : "No assets are registered yet. Add critical network assets to establish a monitoring baseline."
          }
        />
      ) : (
        <DataTable columns={columns} data={filteredAssets} rowKey="asset_id" />
      )}

      {/* Create / Edit Modal */}
      {modalOpen && (
        <div className="fixed inset-0 bg-bg/80 z-50 flex items-center justify-center p-4">
          <div className="bg-surface border border-border rounded-lg max-w-md w-full p-5 space-y-4">
            <h2 className="text-sm font-medium text-text">
              {editingAsset ? "Edit asset" : "Add asset"}
            </h2>
            {formError && (
              <div className="p-3 border border-border rounded text-xs text-critical">
                {formError}
              </div>
            )}
            <form onSubmit={handleFormSubmit} className="space-y-3">
              <div>
                <label className="block text-xs font-medium text-muted mb-1">Asset name</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Primary auth service"
                  value={formData.name}
                  onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                  className="w-full bg-raised border border-border rounded px-3 py-2 text-xs text-text focus:outline-none focus:border-accent"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-muted mb-1">Kind</label>
                  <select
                    value={formData.kind}
                    onChange={(e) => setFormData({ ...formData, kind: e.target.value })}
                    className="w-full bg-raised border border-border rounded px-3 py-2 text-xs text-text focus:outline-none focus:border-accent"
                  >
                    <option value="service">Service</option>
                    <option value="host">Host</option>
                    <option value="database">Database</option>
                    <option value="gateway">Gateway</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-muted mb-1">Criticality</label>
                  <select
                    value={formData.criticality}
                    onChange={(e) => setFormData({ ...formData, criticality: e.target.value })}
                    className="w-full bg-raised border border-border rounded px-3 py-2 text-xs text-text focus:outline-none focus:border-accent"
                  >
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-muted mb-1">Address / IP / hostname</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. 10.0.0.5 or auth.internal"
                  value={formData.address}
                  onChange={(e) => setFormData({ ...formData, address: e.target.value })}
                  className="w-full bg-raised border border-border rounded px-3 py-2 text-xs text-text font-mono focus:outline-none focus:border-accent"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-3 border-t border-border">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  disabled={formSubmitting}
                  className="h-8 px-3 rounded text-xs text-muted hover:text-text hover:bg-raised transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={formSubmitting}
                  className="h-8 px-3 rounded text-xs bg-accent hover:bg-accent/90 text-bg font-medium transition-colors disabled:opacity-50"
                >
                  {formSubmitting ? "Saving" : editingAsset ? "Update asset" : "Create asset"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Delete Confirmation */}
      <ConfirmDialog
        isOpen={Boolean(deleteTarget)}
        title="Delete asset"
        description={`Are you sure you want to delete asset "${deleteTarget?.name}" (${deleteTarget?.asset_id})? This cannot be undone.`}
        confirmButtonText="Delete"
        isDestructive
        onConfirm={handleDelete}
        onClose={() => setDeleteTarget(null)}
        loading={deleteLoading}
      />
    </div>
  );
}
