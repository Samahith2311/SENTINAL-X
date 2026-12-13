// Lab Settings & Administration Info per SPEC §10, §15
import React from "react";
import { Sliders, Shield, ExternalLink, AlertTriangle, Lock } from "lucide-react";

export function SettingsInfo() {
  const dcHost = typeof window !== "undefined" ? window.location.hostname : "127.0.0.1";
  const defenseCenterSettingsUrl = `http://${dcHost}:8000/settings`;

  return (
    <div className="space-y-6 max-w-3xl">
      <div className="border-b border-border pb-4">
        <h1 className="text-xl font-medium text-text flex items-center gap-2">
          <Sliders className="w-5 h-5 text-muted" />
          Lab environment and settings reference
        </h1>
        <p className="text-xs text-muted mt-1">
          Operational boundaries, safety architecture, and administrative control references
        </p>
      </div>

      <div className="bg-surface border border-border rounded-lg p-6 space-y-4">
        <div className="flex items-center gap-2 text-sm font-medium text-text border-b border-border pb-4">
          <Lock className="w-4 h-4 text-muted" />
          Security architecture and separation of concerns
        </div>

        <p className="text-xs text-text leading-relaxed">
          In accordance with <strong className="font-medium">Sentinel-X Specification §10 and §15</strong>, the REDLAB
          attack simulation console operates with <strong className="font-medium">strict credential isolation</strong>:
        </p>

        <div className="bg-raised p-4 rounded-lg border border-border space-y-3 text-xs text-muted">
          <div className="flex items-start gap-2">
            <span className="font-mono text-muted">&bull;</span>
            <span>
              <strong className="font-medium text-text">Zero administrative credentials:</strong> REDLAB never stores or processes
              operator passwords, tokens, or sessions. All requests to <code>/lab/*</code> are
              unauthenticated simulated client requests.
            </span>
          </div>
          <div className="flex items-start gap-2">
            <span className="font-mono text-muted">&bull;</span>
            <span>
              <strong className="font-medium text-text">Same-origin admin protection:</strong> Sensitive operations like clear lab
              activity, reset lab environment, allowlist management, and user management are
              restricted to the Defense Center at port <code>8000</code>.
            </span>
          </div>
          <div className="flex items-start gap-2">
            <span className="font-mono text-muted">&bull;</span>
            <span>
              <strong className="font-medium text-text">Simulated header attribution:</strong> Browser-originated requests cannot modify
              the raw <code>User-Agent</code> header. REDLAB transmits <code>X-Lab-Simulated-UA</code>,
              which is inspected and attributed by the backend Gate Middleware.
            </span>
          </div>
        </div>

        <div className="pt-4 border-t border-border flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="text-xs text-muted">
            To clear activity, modify allowlists, or configure detection thresholds:
          </div>
          <a
            href={defenseCenterSettingsUrl}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-2 h-8 px-4 bg-raised hover:bg-border border border-border text-text font-medium text-xs rounded-md transition-colors self-start sm:self-auto"
          >
            <Shield className="w-4 h-4" />
            <span>Open Defense Center settings</span>
            <ExternalLink className="w-4 h-4" />
          </a>
        </div>
      </div>
    </div>
  );
}
