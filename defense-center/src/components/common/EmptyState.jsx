// EmptyState per SPEC §14: what is empty and the next action
import React from "react";
import { Inbox } from "lucide-react";

export function EmptyState({
  title = "No data",
  message = "There are no records to display.",
  actionLabel,
  onAction,
  icon: Icon = Inbox,
  className = "",
}) {
  return (
    <div
      className={`flex flex-col items-center justify-center p-8 text-center bg-surface border border-border rounded-lg ${className}`}
    >
      <Icon className="w-5 h-5 mb-3 text-muted" aria-hidden="true" />
      <h3 className="text-sm font-medium text-text mb-1">{title}</h3>
      <p className="text-xs text-muted max-w-sm mb-4">{message}</p>
      {actionLabel && onAction && (
        <button
          type="button"
          onClick={onAction}
          className="h-8 px-3 text-xs font-medium text-text bg-raised hover:bg-border border border-border rounded transition-colors focus:outline-none focus:ring-1 focus:ring-focus"
        >
          {actionLabel}
        </button>
      )}
    </div>
  );
}
