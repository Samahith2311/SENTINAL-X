// Administrator Initial Setup Page per SPEC §11
import React, { useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import { api, setCsrfToken } from "../../lib/api";
import { useAuth } from "../../context/AuthContext";

export function Setup() {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [acceptTerms, setAcceptTerms] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const { refreshUser } = useAuth();
  const navigate = useNavigate();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);

    if (password.length < 12) {
      setError("Password must be at least 12 characters long.");
      return;
    }

    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    if (!acceptTerms) {
      setError("You must accept the terms of use before completing setup.");
      return;
    }

    try {
      setLoading(true);
      const res = await api.setupAdmin({
        username: username.trim(),
        password,
        accept_terms: true,
        terms_version: "1.0",
      });

      if (res.csrf_token) {
        setCsrfToken(res.csrf_token);
      }

      await refreshUser();
      navigate("/");
    } catch (err) {
      setError(err.message || "Failed to complete setup.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen w-screen bg-bg flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-surface border border-border rounded-lg p-8 space-y-6">
        {/* Header */}
        <div className="flex flex-col items-center text-center">
          <h1 className="text-lg font-medium text-text">Set up SENTINEL-X</h1>
          <p className="text-xs text-muted mt-1 max-w-xs">
            Create the primary administrator account for this defensive operations console.
          </p>
        </div>

        {error && (
          <div role="alert" className="p-3 rounded border border-border text-xs text-critical">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-text mb-1">
              Administrator username
            </label>
            <div>
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full h-10 px-3 text-xs font-mono bg-bg border border-border rounded text-text placeholder-muted focus:outline-none focus:ring-1 focus:ring-focus"
                placeholder="admin"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-text mb-1">
              Master password (minimum 12 characters)
            </label>
            <div>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full h-10 px-3 text-xs font-mono bg-bg border border-border rounded text-text placeholder-muted focus:outline-none focus:ring-1 focus:ring-focus"
                placeholder="••••••••••••"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-text mb-1">
              Confirm password
            </label>
            <div>
              <input
                type="password"
                required
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="w-full h-10 px-3 text-xs font-mono bg-bg border border-border rounded text-text placeholder-muted focus:outline-none focus:ring-1 focus:ring-focus"
                placeholder="••••••••••••"
              />
            </div>
          </div>

          {/* Terms Checkbox */}
          <div className="pt-2">
            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={acceptTerms}
                onChange={(e) => setAcceptTerms(e.target.checked)}
                className="mt-0.5 rounded bg-bg border-border text-accent focus:ring-focus"
              />
              <span className="text-xs text-muted leading-relaxed">
                I accept the{" "}
                <Link to="/terms" target="_blank" className="text-accent underline hover:text-accent/80">
                  Acceptable use terms
                </Link>{" "}
                and acknowledge this console is restricted to authorized private test targets only.
              </span>
            </label>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full mt-4 h-10 px-4 bg-accent text-bg font-medium text-xs rounded hover:bg-accent/90 transition-colors focus:outline-none focus:ring-2 focus:ring-focus disabled:opacity-50"
          >
            {loading ? "Initializing" : "Complete setup"}
          </button>
        </form>

        <div className="text-center text-xs text-muted border-t border-border pt-4">
          No default credentials are ever stored. Passwords hashed using Argon2id.
        </div>
      </div>
    </div>
  );
}
