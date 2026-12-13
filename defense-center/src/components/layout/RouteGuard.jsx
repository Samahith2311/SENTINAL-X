// RouteGuard handling first-time setup redirects, unauthenticated redirects, and admin role enforcement
import React from "react";
import { Navigate, useLocation } from "react-router-dom";
import { useAuth } from "../../context/AuthContext";

export function RouteGuard({ children, adminOnly = false }) {
  const { user, setupComplete, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="flex h-screen w-screen items-center justify-center bg-bg text-text">
        <div className="flex flex-col items-center gap-3">
          <div className="w-8 h-8 rounded-full border-2 border-accent border-t-transparent animate-spin" />
          <span className="text-xs text-muted font-mono">Loading SENTINEL-X</span>
        </div>
      </div>
    );
  }

  // 1. If setup is not complete, redirect to /setup
  if (setupComplete === false) {
    return <Navigate to="/setup" replace />;
  }

  // 2. If not logged in, redirect to /login
  if (!user) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  // 3. Admin only route protection
  if (adminOnly && user.role !== "admin") {
    return <Navigate to="/" replace />;
  }

  return children;
}
