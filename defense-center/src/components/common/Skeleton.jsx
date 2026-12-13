// Skeleton loading placeholders per SPEC §14
import React from "react";

export function Skeleton({ className = "" }) {
  return (
    <div
      className={`bg-raised/70 rounded ${className}`}
      aria-hidden="true"
    />
  );
}

export function TableSkeleton({ rows = 5, cols = 4 }) {
  return (
    <div className="w-full space-y-2">
      <div className="h-8 bg-raised/80 rounded w-full mb-3" />
      {Array.from({ length: rows }).map((_, r) => (
        <div key={r} className="flex gap-3">
          {Array.from({ length: cols }).map((_, c) => (
            <div
              key={c}
              className={`h-6 bg-raised/50 rounded flex-1 ${c === 0 ? "max-w-[120px]" : ""}`}
            />
          ))}
        </div>
      ))}
    </div>
  );
}

export function CardSkeleton() {
  return (
    <div className="p-4 bg-surface border border-border rounded-lg space-y-3">
      <Skeleton className="h-4 w-1/3" />
      <Skeleton className="h-8 w-1/2" />
      <Skeleton className="h-3 w-3/4" />
    </div>
  );
}
