import React from "react";
import { NavLink } from "react-router-dom";
import {
  Activity,
  ShieldAlert,
  Radio,
  FileText,
  Sliders,
  Server,
  Users,
  Eye,
  FileClock,
  Layers,
  Shield,
  GitGraph,
  Bot,
  Database,
  X,
} from "lucide-react";
import { useAuth } from "../../context/AuthContext";

export function Sidebar({ isOpen = false, onClose }) {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";

  const navSections = [
    {
      title: "Monitor",
      items: [
        { label: "Dashboard", to: "/", icon: Activity },
        { label: "Events", to: "/events", icon: Layers },
        { label: "Network", to: "/network", icon: Radio },
        { label: "Alerts", to: "/alerts", icon: ShieldAlert },
      ],
    },
    {
      title: "Investigate",
      items: [
        { label: "Incidents", to: "/incidents", icon: FileText },
        { label: "Attack matrix", to: "/attack", icon: Shield },
        { label: "Threat intel", to: "/threat-intel", icon: Database },
        { label: "Attack graph", to: "/graph", icon: GitGraph },
        { label: "Evidence analyst", to: "/analyst", icon: Bot },
      ],
    },
    {
      title: "Respond",
      items: [
        { label: "Response", to: "/response", icon: Eye },
      ],
    },
    {
      title: "Administer",
      items: [
        { label: "Assets", to: "/assets", icon: Server },
        ...(isAdmin ? [{ label: "Users", to: "/users", icon: Users }] : []),
        { label: "Detection rules", to: "/rules", icon: Sliders },
        { label: "Audit logs", to: "/audit", icon: FileClock },
        { label: "Settings", to: "/settings", icon: Sliders },
      ],
    },
  ];

  return (
    <>
      {/* Mobile Backdrop */}
      {isOpen && (
        <div
          className="fixed inset-0 bg-black/60 z-40 lg:hidden transition-opacity"
          onClick={onClose}
          aria-hidden="true"
        />
      )}

      {/* Sidebar Drawer */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-64 bg-surface border-r border-border flex flex-col h-full select-none transform transition-transform duration-200 ease-in-out lg:static lg:translate-x-0 lg:w-60 lg:z-auto ${
          isOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        {/* Brand Header */}
        <div className="h-16 px-4 flex items-center justify-between border-b border-border">
          <div>
            <div className="font-medium text-sm text-text">SENTINEL-X</div>
            <div className="text-[11px] text-muted">Defensive SOC console</div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="lg:hidden p-1 text-muted hover:text-text rounded hover:bg-surface transition-colors"
            aria-label="Close navigation"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Nav List */}
        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-6" aria-label="Main navigation">
          {navSections.map((sec) => (
            <div key={sec.title}>
              <div className="px-3 mb-2 text-[11px] text-muted">{sec.title}</div>
              <ul className="space-y-0.5">
                {sec.items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <li key={item.to}>
                      <NavLink
                        to={item.to}
                        end={item.to === "/"}
                        onClick={() => onClose && onClose()}
                        className={({ isActive }) =>
                          `flex items-center gap-3 px-3 py-2 rounded text-xs transition-colors ${
                            isActive
                              ? "bg-raised text-text font-medium"
                              : "text-muted hover:text-text hover:bg-raised/60"
                          }`
                        }
                      >
                        <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                        <span>{item.label}</span>
                      </NavLink>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>

        {/* Environment Footer */}
        <div className="px-4 py-3 border-t border-border text-[11px] text-muted flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-success" aria-hidden="true" />
          <span>Local lab, active</span>
        </div>
      </aside>
    </>
  );
}
