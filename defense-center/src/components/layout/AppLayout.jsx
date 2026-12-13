// AppLayout wrapping Sidebar, TopBar, StaleBanner, and Outlet with legal footer links
import React, { useState, useEffect } from "react";
import { Outlet, Link } from "react-router-dom";
import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";
import { StaleBanner } from "../common/StaleBanner";
import { ErrorBoundary } from "../common/ErrorBoundary";
import { TableSkeleton } from "../common/Skeleton";
import { streamClient } from "../../lib/stream";

export function AppLayout() {
  const [streamState, setStreamState] = useState({ status: "Offline", lastMessageTime: null });
  const [sidebarOpen, setSidebarOpen] = useState(false);

  useEffect(() => {
    return streamClient.onStateChange((state) => {
      setStreamState(state);
    });
  }, []);

  return (
    <div className="flex h-screen bg-bg text-text overflow-hidden font-sans">
      {/* Sidebar */}
      <Sidebar isOpen={sidebarOpen} onClose={() => setSidebarOpen(false)} />

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* TopBar */}
        <TopBar onToggleSidebar={() => setSidebarOpen((prev) => !prev)} />

        {/* Stale/Disconnected Warning Banner */}
        <StaleBanner status={streamState.status} />

        {/* Page Content Viewport */}
        <main className="flex-1 overflow-y-auto p-3 sm:p-6 bg-bg flex flex-col justify-between">
          <div className="max-w-7xl w-full mx-auto space-y-6">
            <ErrorBoundary>
              <React.Suspense fallback={<TableSkeleton rows={8} cols={5} />}>
                <Outlet />
              </React.Suspense>
            </ErrorBoundary>
          </div>

          {/* Persistent Footer with Legal Links per SPEC §17 */}
          <footer className="mt-12 pt-4 border-t border-border text-xs text-muted flex items-center justify-between max-w-7xl w-full mx-auto">
            <div>
              <span>SENTINEL-X SOC defensive operations console &bull; Academic and research platform</span>
            </div>
            <div className="flex items-center gap-4">
              <Link to="/terms" className="hover:text-accent transition-colors">
                Acceptable use terms
              </Link>
              <Link to="/privacy" className="hover:text-accent transition-colors">
                Privacy policy
              </Link>
            </div>
          </footer>
        </main>
      </div>
    </div>
  );
}
