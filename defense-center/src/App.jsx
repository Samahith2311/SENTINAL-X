// Defense Center Root App Router with Auth, TimeRange, and RouteGuard
import React from "react";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { AuthProvider } from "./context/AuthContext";
import { TimeRangeProvider } from "./context/TimeRangeContext";
import { RouteGuard } from "./components/layout/RouteGuard";
import { AppLayout } from "./components/layout/AppLayout";

import { ErrorBoundary } from "./components/common/ErrorBoundary";
import { TableSkeleton } from "./components/common/Skeleton";

// Auth Pages (Static for fast initial entry)
import { Setup } from "./pages/auth/Setup";
import { Login } from "./pages/auth/Login";

// Monitor & Investigate & Respond Pages (Lazy loaded per BUG-030)
const Dashboard = React.lazy(() => import("./pages/Dashboard").then((m) => ({ default: m.Dashboard })));
const Events = React.lazy(() => import("./pages/Events").then((m) => ({ default: m.Events })));
const Network = React.lazy(() => import("./pages/Network").then((m) => ({ default: m.Network })));
const Alerts = React.lazy(() => import("./pages/Alerts").then((m) => ({ default: m.Alerts })));
const Incidents = React.lazy(() => import("./pages/Incidents").then((m) => ({ default: m.Incidents })));
const IncidentDetail = React.lazy(() => import("./pages/IncidentDetail").then((m) => ({ default: m.IncidentDetail })));
const Response = React.lazy(() => import("./pages/Response").then((m) => ({ default: m.Response })));

// Intelligence & Investigation Pages (Phase 5 - Heavy components lazy loaded per BUG-030)
const MitreAttack = React.lazy(() => import("./pages/MitreAttack"));
const ThreatIntel = React.lazy(() => import("./pages/ThreatIntel"));
const AttackGraph = React.lazy(() => import("./pages/AttackGraph"));
const AiAnalyst = React.lazy(() => import("./pages/AiAnalyst"));
const IncidentReportView = React.lazy(() => import("./pages/IncidentReportView"));

// Administration Pages (Lazy loaded per BUG-030)
const Rules = React.lazy(() => import("./pages/Rules"));
const Assets = React.lazy(() => import("./pages/Assets"));
const Users = React.lazy(() => import("./pages/Users"));
const AuditLogs = React.lazy(() => import("./pages/AuditLogs"));
const Settings = React.lazy(() => import("./pages/Settings"));

// Legal Pages (Lazy loaded)
const LegalPage = React.lazy(() => import("./pages/LegalPage"));

export default function App() {
  return (
    <ErrorBoundary>
      <BrowserRouter>
        <AuthProvider>
          <TimeRangeProvider>
            <Routes>
              {/* Public Auth Routes */}
              <Route path="/setup" element={<Setup />} />
              <Route path="/login" element={<Login />} />

              {/* Public Legal Routes */}
              <Route
                path="/terms"
                element={
                  <React.Suspense fallback={<TableSkeleton rows={6} cols={3} />}>
                    <LegalPage docName="terms" />
                  </React.Suspense>
                }
              />
              <Route
                path="/privacy"
                element={
                  <React.Suspense fallback={<TableSkeleton rows={6} cols={3} />}>
                    <LegalPage docName="privacy" />
                  </React.Suspense>
                }
              />

              {/* Printable Incident Report (Protected) */}
              <Route
                path="/incidents/:id/report"
                element={
                  <RouteGuard>
                    <React.Suspense fallback={<TableSkeleton rows={10} cols={4} />}>
                      <IncidentReportView />
                    </React.Suspense>
                  </RouteGuard>
                }
              />

              {/* Protected SOC Console Routes */}
              <Route
                element={
                  <RouteGuard>
                    <AppLayout />
                  </RouteGuard>
                }
              >
                <Route path="/" element={<Dashboard />} />
                <Route path="/events" element={<Events />} />
                <Route path="/network" element={<Network />} />
                <Route path="/alerts" element={<Alerts />} />
                <Route path="/incidents" element={<Incidents />} />
                <Route path="/incidents/:id" element={<IncidentDetail />} />
                <Route path="/attack" element={<MitreAttack />} />
                <Route path="/threat-intel" element={<ThreatIntel />} />
                <Route path="/graph" element={<AttackGraph />} />
                <Route path="/analyst" element={<AiAnalyst />} />
                <Route path="/response" element={<Response />} />
                <Route path="/rules" element={<Rules />} />
                <Route path="/assets" element={<Assets />} />
                <Route path="/audit" element={<AuditLogs />} />
                <Route path="/settings" element={<Settings />} />


                {/* Admin-only route */}
                <Route
                  path="/users"
                  element={
                    <RouteGuard adminOnly>
                      <Users />
                    </RouteGuard>
                  }
                />
              </Route>

              {/* Fallback */}
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </TimeRangeProvider>
        </AuthProvider>
      </BrowserRouter>
    </ErrorBoundary>
  );
}
