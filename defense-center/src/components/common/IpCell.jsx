// IpCell per SPEC §14 item 5: mono font with copy button and copied state
import React, { useState } from "react";
import { Copy, Check } from "lucide-react";

export function IpCell({ ip, className = "" }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = (e) => {
    e.stopPropagation();
    if (!ip) return;
    navigator.clipboard.writeText(ip);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  if (!ip) return <span className="text-muted font-mono text-xs">—</span>;

  return (
    <span className={`inline-flex items-center gap-2 font-mono text-xs text-text ${className}`}>
      <span>{ip}</span>
      <button
        type="button"
        onClick={handleCopy}
        className="p-0.5 text-muted hover:text-accent focus:outline-none focus:ring-1 focus:ring-accent rounded transition-colors"
        title={copied ? "Copied" : `Copy ${ip}`}
        aria-label={`Copy IP address ${ip}`}
      >
        {copied ? (
          <Check className="w-3.5 h-3.5 text-accent" />
        ) : (
          <Copy className="w-3.5 h-3.5" />
        )}
      </button>
    </span>
  );
}
