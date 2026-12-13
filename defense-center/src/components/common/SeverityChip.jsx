// SeverityChip per SPEC §14 item 5: color + icon + text using semantic tokens
import React from "react";
import { AlertOctagon, AlertTriangle, AlertCircle, Info, ShieldAlert } from "lucide-react";

export function SeverityChip({ severity = "low", className = "" }) {
  const sev = (severity || "low").toLowerCase();

  const configs = {
    critical: {
      label: "Critical",
      bg: "bg-critical/10 text-critical",
      icon: AlertOctagon,
    },
    high: {
      label: "High",
      bg: "bg-high/10 text-high",
      icon: AlertTriangle,
    },
    medium: {
      label: "Medium",
      bg: "bg-medium/10 text-medium",
      icon: AlertCircle,
    },
    low: {
      label: "Low",
      bg: "bg-low/10 text-low",
      icon: Info,
    },
    info: {
      label: "Info",
      bg: "bg-info/10 text-info",
      icon: ShieldAlert,
    },
  };

  const config = configs[sev] || configs.low;
  const Icon = config.icon;

  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium ${config.bg} ${className}`}
      title={`Severity: ${config.label}`}
    >
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{config.label}</span>
    </span>
  );
}
