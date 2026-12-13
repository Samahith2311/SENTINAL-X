// Operator Login Page per SPEC §11
import React, { useState } from "react";
import { useNavigate, useLocation } from "react-router-dom";
import { useAuth } from "../../context/AuthContext";

export function Login() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [isLockedOut, setIsLockedOut] = useState(false);

  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = location.state?.from?.pathname || "/";

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);
    setIsLockedOut(false);

    try {
      setLoading(true);
      await login(username.trim(), password);
      navigate(from, { replace: true });
    } catch (err) {
      if (err.status === 429) {
        setIsLockedOut(true);
        setError("Account or IP temporarily locked due to 5 failed attempts. Please wait 5 minutes before trying again.");
      } else {
        setError(err.message || "Invalid credentials.");
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen w-screen bg-bg flex items-center justify-center p-4">
      <div className="w-full max-w-sm bg-surface border border-border rounded-lg p-8 space-y-6">
        {/* Header */}
        <div className="flex flex-col items-center text-center">
          <h1 className="text-lg font-medium text-text">Sign in to SENTINEL-X</h1>
          <p className="text-xs text-muted mt-1">
            Authenticate to access defensive operations telemetry.
          </p>
        </div>

        {error && (
          <div
            role="alert"
            className={`p-3 rounded border border-border text-xs ${isLockedOut ? "text-warning" : "text-critical"}`}
          >
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-text mb-1">
              Username
            </label>
            <div>
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full h-10 px-3 text-xs font-mono bg-bg border border-border rounded text-text placeholder-muted focus:outline-none focus:ring-1 focus:ring-focus"
                placeholder="Username"
                autoFocus
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-text mb-1">
              Password
            </label>
            <div>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full h-10 px-3 text-xs font-mono bg-bg border border-border rounded text-text placeholder-muted focus:outline-none focus:ring-1 focus:ring-accent"
                placeholder="••••••••••••"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading || isLockedOut}
            className="w-full mt-2 h-10 px-4 bg-accent text-bg font-medium text-xs rounded hover:bg-accent/90 transition-colors focus:outline-none focus:ring-2 focus:ring-focus disabled:opacity-50"
          >
            {loading ? "Authenticating" : "Sign in"}
          </button>
        </form>

        <div className="text-center text-xs text-muted border-t border-border pt-4">
          Sessions expire after 30 min of inactivity or 8 hours total.
        </div>
      </div>
    </div>
  );
}
