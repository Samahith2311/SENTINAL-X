// REDLAB Status Strip per SPEC §15: Real-time health, source IP, containment block status
import React, { useState, useEffect } from "react";
import { redlabApi } from "../lib/api";

export function StatusStrip() {
  const [health, setHealth] = useState({ status: "checking", connected: false });
  const [whoami, setWhoami] = useState({ source_ip: "", blocked: false });

  const checkStatus = async () => {
    try {
      const h = await redlabApi.getHealth();
      setHealth({ status: h.status || "ok", connected: true });
    } catch {
      setHealth({ status: "offline", connected: false });
    }

    try {
      const w = await redlabApi.getWhoAmI();
      setWhoami({
        source_ip: w.source_ip || w.ip || "Unknown / Not resolved",
        blocked: Boolean(w.blocked),
      });
    } catch {
      // Ignored if offline
    }
  };

  useEffect(() => {
    checkStatus();
    const timer = setInterval(checkStatus, 5000);
    return () => clearInterval(timer);
  }, []);

  return (
    <div className="bg-surface border-b border-border px-4 py-2 flex flex-wrap items-center justify-between gap-4 text-xs">
      <div className="flex items-center gap-4">
        {/* Connection Indicator */}
        <div className="flex items-center gap-2 font-mono text-text">
          <span className={`w-2 h-2 rounded-full ${health.connected ? "bg-success" : "bg-coral"}`} />
          <span>{health.connected ? "Lab online" : "Lab offline"}</span>
        </div>

        {/* Source IP Badge */}
        {whoami.source_ip && (
          <div className="flex items-center gap-2 text-muted">
            <span>Your IP</span>
            <span className="font-mono text-text">
              {whoami.source_ip}
            </span>
          </div>
        )}
      </div>

      {/* Containment Block State per SPEC §15 */}
      <div className="flex items-center gap-2">
        {whoami.blocked ? (
          <div className="flex items-center gap-2 text-critical font-mono font-medium">
            <span className="w-2 h-2 rounded-full bg-critical" />
            <span>Containment active (HTTP 403 blocked)</span>
          </div>
        ) : (
          <div className="flex items-center gap-2 text-muted font-mono">
            <span className="w-2 h-2 rounded-full bg-success" />
            <span>Traffic permitted</span>
          </div>
        )}
      </div>
    </div>
  );
}
