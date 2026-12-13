// StaleBanner per SPEC §14 item 5: displays warning using semantic warning tokens
import React from "react";
import { AlertTriangle, WifiOff, RefreshCw } from "lucide-react";
import { streamClient } from "../../lib/stream";

export function StaleBanner({ status, onReconnect }) {
  if (!status || status === "Live") return null;

  const isPolling = status === "Polling";
  const isOffline = status === "Offline";

  return (
    <div
      role="alert"
      className="bg-surface border-b border-border px-4 py-2 flex items-center justify-between text-xs text-text"
    >
      <div className="flex items-center gap-2">
        {isOffline ? (
          <WifiOff className="w-4 h-4 shrink-0 text-critical" />
        ) : (
          <AlertTriangle className="w-4 h-4 shrink-0 text-warning" />
        )}
        <span>
          {isPolling
            ? "Live stream unavailable. Polling for updates every 5s."
            : isOffline
            ? "Disconnected from the telemetry stream. Live events paused."
            : "Reconnecting to the telemetry stream"}
        </span>
      </div>

      <button
        type="button"
        onClick={() => {
          if (onReconnect) onReconnect();
          else streamClient.reconnectNow();
        }}
        className="inline-flex items-center gap-1 h-6 px-2 rounded bg-raised border border-border text-text hover:bg-border transition-colors font-medium"
      >
        <RefreshCw className="w-3 h-3" />
        <span>Reconnect</span>
      </button>
    </div>
  );
}
