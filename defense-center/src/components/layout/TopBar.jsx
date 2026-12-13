// Persistent TopBar per SPEC §14 item 1: Global time range, health pills, stream indicator, user & role, theme toggle
import React, { useState, useEffect } from "react";
import { LogOut, Menu, Sun, Moon, Monitor } from "lucide-react";
import { useAuth } from "../../context/AuthContext";
import { useTimeRange } from "../../context/TimeRangeContext";
import { useTheme } from "../../hooks/useTheme";
import { streamClient } from "../../lib/stream";
import { api } from "../../lib/api";

export function TopBar({ onToggleSidebar }) {
  const { user, logout } = useAuth();
  const { timeRange, setTimeRange } = useTimeRange();
  const { theme, toggleTheme } = useTheme();
  const [streamState, setStreamState] = useState({ status: "Offline", lastMessageTime: null });
  const [apiStatus, setApiStatus] = useState("checking");
  const [mongoStatus, setMongoStatus] = useState("checking");

  useEffect(() => {
    // Subscribe to SSE stream state
    const unsub = streamClient.onStateChange((state) => {
      setStreamState(state);
    });

    const checkHealth = () => {
      api.getHealth()
        .then((res) => {
          setApiStatus(res.api === "ok" ? "ok" : "down");
          setMongoStatus(res.mongo === "ok" ? "ok" : "down");
        })
        .catch(() => {
          setApiStatus("down");
          setMongoStatus("down");
        });
    };

    checkHealth();
    const interval = setInterval(checkHealth, 30000);

    return () => {
      unsub();
      clearInterval(interval);
    };
  }, []);

  const timeRanges = [
    { label: "15m", value: "15m" },
    { label: "1h", value: "1h" },
    { label: "24h", value: "24h" },
    { label: "7d", value: "7d" },
  ];

  const getStreamColor = (status) => {
    switch (status) {
      case "Live":
        return "bg-success";
      case "Polling":
        return "bg-accent";
      case "Reconnecting":
        return "bg-warning";
      default:
        return "bg-critical";
    }
  };

  const renderThemeIcon = () => {
    if (theme === "light") return <Sun className="w-3.5 h-3.5" />;
    if (theme === "dark") return <Moon className="w-3.5 h-3.5" />;
    return <Monitor className="w-3.5 h-3.5" />;
  };

  return (
    <header className="h-14 bg-surface border-b border-border px-3 sm:px-6 flex items-center justify-between z-20 shrink-0">
      {/* Left: Hamburger (mobile) + Global Time Range Selector */}
      <div className="flex items-center gap-2 sm:gap-3 min-w-0">
        <button
          type="button"
          onClick={onToggleSidebar}
          className="lg:hidden h-8 w-8 inline-flex items-center justify-center text-muted hover:text-text rounded hover:bg-raised transition-colors shrink-0"
          aria-label="Toggle navigation menu"
        >
          <Menu className="w-4 h-4" />
        </button>

        <div className="hidden sm:block text-xs text-muted">Range</div>
        <div className="inline-flex p-0.5 rounded border border-border">
          {timeRanges.map((tr) => (
            <button
              key={tr.value}
              type="button"
              onClick={() => setTimeRange(tr.value)}
              className={`px-2 py-0.5 sm:px-3 sm:py-1 text-[11px] sm:text-xs rounded font-medium transition-colors ${
                timeRange === tr.value
                  ? "bg-raised text-text"
                  : "text-muted hover:text-text hover:bg-raised/50"
              }`}
            >
              {tr.label}
            </button>
          ))}
        </div>
      </div>

      {/* Right: Health Pills, Stream Status, Theme Toggle, User Info, Logout */}
      <div className="flex items-center gap-2 sm:gap-3 text-xs">
        {/* Health Pills */}
        <div className="flex items-center gap-3">
          {/* API Health (hidden on very small screens) */}
          <div
            className="hidden md:flex items-center gap-2 text-muted"
            title="Defense Center API service"
          >
            <span className={`w-2 h-2 rounded-full shrink-0 ${apiStatus === "ok" ? "bg-success" : apiStatus === "checking" ? "bg-warning" : "bg-critical"}`} />
            <span className="font-mono text-[11px]">
              API: {apiStatus === "ok" ? "OK" : apiStatus === "checking" ? "…" : "Down"}
            </span>
          </div>

          {/* Mongo Health (hidden on small screens) */}
          <div
            className="hidden sm:flex items-center gap-2 text-muted"
            title="Local MongoDB telemetry datastore"
          >
            <span className={`w-2 h-2 rounded-full shrink-0 ${mongoStatus === "ok" ? "bg-success" : mongoStatus === "checking" ? "bg-warning" : "bg-critical"}`} />
            <span className="font-mono text-[11px]">
              DB: {mongoStatus === "ok" ? "OK" : mongoStatus === "checking" ? "…" : "Down"}
            </span>
          </div>

          {/* Stream Status with aria-live */}
          <div
            role="status"
            aria-live="polite"
            className="flex items-center gap-2 text-muted"
            title={`Telemetry stream: ${streamState.status}${
              streamState.lastMessageTime ? ` (last: ${new Date(streamState.lastMessageTime).toLocaleTimeString()})` : ""
            }`}
          >
            <span className={`w-2 h-2 rounded-full ${getStreamColor(streamState.status)} shrink-0`} />
            <span className="font-mono text-[11px]">
              <span className="hidden sm:inline">Stream: </span>
              {streamState.status}
            </span>
          </div>
        </div>

        {/* Theme Toggle Button */}
        <button
          type="button"
          onClick={toggleTheme}
          className="h-8 px-2 text-muted hover:text-text rounded hover:bg-raised border border-border transition-colors inline-flex items-center gap-1"
          title={`Theme: ${theme} (click to switch)`}
          aria-label={`Toggle theme, current is ${theme}`}
        >
          {renderThemeIcon()}
          <span className="hidden xl:inline text-[11px] font-mono">{theme}</span>
        </button>

        {/* User Badge & Logout */}
        {user && (
          <div className="flex items-center gap-2 sm:gap-2 pl-2 sm:pl-3 border-l border-border">
            <div className="flex items-center gap-1 sm:gap-2">
              <span className="font-medium text-text text-[11px] sm:text-xs truncate max-w-[70px] sm:max-w-none">
                {user.username}
              </span>
              <span className="text-[11px] font-mono text-muted">
                {user.role}
              </span>
            </div>
            <button
              type="button"
              onClick={logout}
              className="h-8 w-8 inline-flex items-center justify-center text-muted hover:text-text rounded hover:bg-raised transition-colors"
              title="Sign out"
              aria-label="Sign out"
            >
              <LogOut className="w-3.5 h-3.5" />
            </button>
          </div>
        )}
      </div>
    </header>
  );
}
