// TimeCell per SPEC §14 item 5: relative text, absolute on focus/hover and title
import React from "react";

function formatRelative(dateInput) {
  if (!dateInput) return "—";
  const date = new Date(dateInput);
  if (isNaN(date.getTime())) return String(dateInput);

  const now = new Date();
  const diffSec = Math.floor((now.getTime() - date.getTime()) / 1000);

  if (diffSec < 5) return "just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHours = Math.floor(diffMin / 60);
  if (diffHours < 24) return `${diffHours}h ago`;
  const diffDays = Math.floor(diffHours / 24);
  return `${diffDays}d ago`;
}

export function TimeCell({ timestamp, className = "" }) {
  if (!timestamp) return <span className="text-muted text-xs">—</span>;

  const date = new Date(timestamp);
  const isValid = !isNaN(date.getTime());
  const absoluteStr = isValid ? date.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC") : String(timestamp);
  const relativeStr = formatRelative(timestamp);

  return (
    <time
      dateTime={isValid ? date.toISOString() : undefined}
      title={absoluteStr}
      tabIndex={0}
      className={`text-xs text-muted hover:text-text cursor-default font-mono tabular-nums outline-none focus:text-accent ${className}`}
    >
      {relativeStr}
    </time>
  );
}
