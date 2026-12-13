// Auth Context managing setup state, current user, CSRF token, and logout per SPEC §11
import React, { createContext, useContext, useState, useEffect, useCallback } from "react";
import { api, setCsrfToken } from "../lib/api";
import { streamClient } from "../lib/stream";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [setupComplete, setSetupComplete] = useState(null); // null | boolean
  const [loading, setLoading] = useState(true);

  const checkAuth = useCallback(async () => {
    try {
      setLoading(true);
      // 1. Check setup state
      const stateRes = await api.getAuthState();
      setSetupComplete(stateRes.setup_complete);

      if (!stateRes.setup_complete) {
        setUser(null);
        setLoading(false);
        return;
      }

      // 2. If setup is complete, check current user session
      try {
        const meRes = await api.getMe();
        setUser(meRes.user);
        if (meRes.csrf_token) {
          setCsrfToken(meRes.csrf_token);
        }
        // Connect SSE stream on authenticated session
        streamClient.connect();
      } catch (err) {
        // Not authenticated
        setUser(null);
        streamClient.disconnect();
      }
    } catch (err) {
      console.error("Auth check failed:", err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    checkAuth();

    // Listen for unauthorized events from api.js
    const handleUnauthorized = () => {
      setUser(null);
      streamClient.disconnect();
    };
    window.addEventListener("sx_unauthorized", handleUnauthorized);

    return () => {
      window.removeEventListener("sx_unauthorized", handleUnauthorized);
    };
  }, [checkAuth]);

  const login = async (username, password) => {
    const res = await api.login({ username, password });
    setUser(res.user);
    if (res.csrf_token) {
      setCsrfToken(res.csrf_token);
    }
    streamClient.reconnectNow();
    return res;
  };

  const logout = async () => {
    try {
      await api.logout();
    } catch (e) {
      // Ignore
    } finally {
      setUser(null);
      setCsrfToken("");
      streamClient.disconnect();
    }
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        setupComplete,
        loading,
        login,
        logout,
        refreshUser: checkAuth,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within an AuthProvider");
  return ctx;
}
