// ConfirmDialog with optional typed confirmation per SPEC §10 and §14
import React, { useState, useEffect } from "react";
import { AlertTriangle, X } from "lucide-react";

export function ConfirmDialog({
  isOpen,
  onClose,
  onConfirm,
  title = "Confirm action",
  description = "Are you sure you want to proceed with this operation?",
  confirmString = null, // e.g. "CLEAR" or "RESET"
  confirmButtonText = "Confirm",
  isDestructive = false,
  loading = false,
}) {
  const [typedInput, setTypedInput] = useState("");

  useEffect(() => {
    if (isOpen) {
      setTypedInput("");
    }
  }, [isOpen]);

  if (!isOpen) return null;

  const isConfirmDisabled = confirmString ? typedInput !== confirmString : false;

  return (
    <div className="fixed inset-0 z-50 overflow-y-auto" role="dialog" aria-modal="true">
      {/* Backdrop */}
      <div className="fixed inset-0 bg-black/70 transition-opacity" onClick={onClose} aria-hidden="true" />

      <div className="flex min-h-screen items-center justify-center p-4">
        <div className="relative w-full max-w-md bg-surface border border-border rounded-lg overflow-hidden p-5">
          <div className="flex items-start justify-between mb-4">
            <div className="flex items-center gap-3">
              {isDestructive && (
                <AlertTriangle className="w-4 h-4 text-critical" aria-hidden="true" />
              )}
              <h3 className="text-sm font-medium text-text">{title}</h3>
            </div>
            <button
              type="button"
              onClick={onClose}
              className="text-muted hover:text-text p-1 rounded hover:bg-border transition-colors"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="text-xs text-muted mb-4 space-y-2">{description}</div>

          {confirmString && (
            <div className="mb-4">
              <label className="block text-xs font-medium text-text mb-1">
                Type <span className="font-mono font-medium text-accent">{confirmString}</span> to confirm
              </label>
              <input
                type="text"
                value={typedInput}
                onChange={(e) => setTypedInput(e.target.value)}
                placeholder={confirmString}
                className="w-full h-8 px-3 text-xs font-mono bg-bg border border-border rounded text-text placeholder-muted focus:outline-none focus:ring-1 focus:ring-focus"
              />
            </div>
          )}

          <div className="flex justify-end gap-2 mt-6">
            <button
              type="button"
              onClick={onClose}
              disabled={loading}
              className="h-8 px-3 text-xs font-medium text-text bg-raised hover:bg-border border border-border rounded transition-colors"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => onConfirm(typedInput)}
              disabled={isConfirmDisabled || loading}
              className={`h-8 px-3 text-xs font-medium rounded transition-colors ${
                isDestructive
                  ? "bg-critical text-bg hover:bg-critical/90 disabled:opacity-40"
                  : "bg-accent text-bg hover:bg-accent/90 disabled:opacity-40"
              }`}
            >
              {loading ? "Processing" : confirmButtonText}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
