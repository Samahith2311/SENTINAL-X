// ErrorState per SPEC §14: message + retry
import React from "react";
import { AlertTriangle } from "lucide-react";

export function ErrorState({
  title = "Failed to load data",
  error,
  onRetry,
  className = "",
}) {
  const message =
    typeof error === "string"
      ? error
      : error?.message || "Unexpected error while contacting the API.";

  return (
    <div
      className={`flex flex-col items-center justify-center p-8 text-center bg-surface border border-border rounded-lg ${className}`}
    >
      <AlertTriangle className="w-5 h-5 mb-3 text-critical" aria-hidden="true" />
      <h3 className="text-sm font-medium text-text mb-1">{title}</h3>
      <p className="text-xs text-muted max-w-sm mb-4 font-mono">{message}</p>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="inline-flex items-center gap-2 h-8 px-3 text-xs font-medium text-text bg-raised hover:bg-border border border-border rounded transition-colors focus:outline-none focus:ring-1 focus:ring-focus"
        >
          <span>Retry</span>
        </button>
      )}
    </div>
  );
}
