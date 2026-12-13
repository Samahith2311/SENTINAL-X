// Scenario Configuration, Execution, and 3-Line Reconciliation per SPEC §10, §15, §17
import React, { useState, useEffect, useRef } from "react";
import { useParams, Link } from "react-router-dom";
import {
  Flame,
  ArrowLeft,
  Play,
  Square,
  AlertTriangle,
  CheckCircle2,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  FileCheck,
} from "lucide-react";
import { redlabApi } from "../lib/api";
import { ScenarioRunner } from "../lib/runner";
import { isAllowedTarget } from "../lib/terminal";

export function ScenarioDetail() {
  const { id } = useParams();
  const [scenario, setScenario] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Configuration state
  const [target, setTarget] = useState(window.location.hostname || "127.0.0.1");
  const [paramValues, setParamValues] = useState({});
  const [targetError, setTargetError] = useState(null);

  // Execution state
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState(null);
  const [stepLogs, setStepLogs] = useState([]);
  const [reconciliation, setReconciliation] = useState(null);
  const [runError, setRunError] = useState(null);

  // Acceptable-use acknowledgement modal state
  const [ackModalOpen, setAckModalOpen] = useState(false);
  const [ackChecked, setAckChecked] = useState(false);
  const [termsVersion, setTermsVersion] = useState("1.0");

  const runnerRef = useRef(null);

  useEffect(() => {
    runnerRef.current = new ScenarioRunner({
      onStep: (step) => {
        setStepLogs((prev) => [...prev, step]);
      },
      onProgress: (prog) => {
        setProgress(prog);
      },
      onComplete: (summary) => {
        setReconciliation(summary);
        setRunning(false);
      },
      onError: (err) => {
        setRunError(err.message || "Execution encountered an error");
        setRunning(false);
      },
    });

    return () => {
      if (runnerRef.current) {
        runnerRef.current.stop();
      }
    };
  }, []);

  const fetchScenario = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await redlabApi.getScenarios();
      const matched = (data.scenarios || []).find((s) => s.id.toLowerCase() === id.toLowerCase());
      if (!matched) {
        throw new Error(`Scenario '${id}' not found in library.`);
      }
      setScenario(matched);
      // Initialize parameter defaults
      if (matched.parameters) {
        setParamValues({ ...matched.parameters });
      }
    } catch (err) {
      setError(err.message || "Failed to load scenario details");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchScenario();
    redlabApi.getStatus().then((st) => {
      if (st && st.terms_version) {
        setTermsVersion(st.terms_version);
      }
    }).catch(() => {});
  }, [id]);

  const handleTargetChange = (val) => {
    setTarget(val);
    if (!isAllowedTarget(val)) {
      setTargetError("Target must be localhost (127.0.0.1), an RFC 1918 private IP address or this page's own host.");
    } else {
      setTargetError(null);
    }
  };

  const handleStartRun = () => {
    if (!isAllowedTarget(target)) {
      setTargetError("Safety violation: Target must be localhost, a private RFC1918 subnet or this page's own host.");
      return;
    }
    // Check if acknowledgement has been recorded in localStorage for current terms version
    const hasAcknowledged = localStorage.getItem(`sx_redlab_ack_${termsVersion}`) === "true";
    if (!hasAcknowledged) {
      setAckChecked(false);
      setAckModalOpen(true);
      return;
    }
    executeRun();
  };

  const handleConfirmAcknowledgement = async () => {
    if (!ackChecked) return;
    try {
      await redlabApi.acknowledge({ version: termsVersion, accepted: true });
      localStorage.setItem(`sx_redlab_ack_${termsVersion}`, "true");
      setAckModalOpen(false);
      executeRun();
    } catch (err) {
      setRunError(err.message || "Failed to record terms acknowledgement.");
    }
  };

  const executeRun = async () => {
    setRunning(true);
    setRunError(null);
    setReconciliation(null);
    setStepLogs([]);

    try {
      const runParams = {
        ...paramValues,
        target,
      };
      await runnerRef.current.runScenario(scenario.id, runParams);
    } catch (err) {
      console.warn("Run error:", err);
      if (err.status === 428) {
        localStorage.removeItem(`sx_redlab_ack_${termsVersion}`);
        setAckChecked(false);
        setAckModalOpen(true);
      } else {
        setRunError(err.message || "Execution failed");
      }
      setRunning(false);
    }
  };

  const handleStopRun = () => {
    if (runnerRef.current) {
      runnerRef.current.stop();
    }
    setRunning(false);
  };

  if (loading) {
    return (
      <div className="space-y-4">
        <div className="h-6 w-32 bg-surface rounded" />
        <div className="h-48 bg-surface rounded-lg" />
      </div>
    );
  }

  if (error || !scenario) {
    return (
      <div className="p-8 bg-surface border border-coral rounded-lg text-center space-y-4">
        <p className="text-xs text-coral">{error || "Scenario not found."}</p>
        <Link to="/" className="inline-flex items-center gap-2 text-xs text-muted hover:text-text transition-colors">
          <ArrowLeft className="w-4 h-4" /> Back to library
        </Link>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Back Link */}
      <div>
        <Link
          to="/"
          className="inline-flex items-center gap-2 text-xs text-muted hover:text-text transition-colors"
        >
          <ArrowLeft className="w-4 h-4" /> Back to scenario library
        </Link>
      </div>

      {/* Scenario Header Card */}
      <div className="bg-surface border border-border rounded-lg p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-border pb-4">
          <div>
            <div className="flex items-center gap-2 mb-2">
              <span className="font-mono text-xs font-medium text-text">{scenario.id}</span>
              <span className={`text-xs font-mono ${scenario.is_control ? "text-success" : "text-coral"}`}>
                {scenario.is_control ? "Control baseline" : "Attack simulation"}
              </span>
            </div>
            <h1 className="text-lg font-medium text-text">{scenario.name}</h1>
          </div>

          <div className="text-xs font-mono text-muted self-start sm:self-auto">
            Category <span className="text-text font-sans capitalize">{scenario.category}</span>
          </div>
        </div>

        {/* Purpose & Signal Spec */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="bg-raised p-4 rounded-md border border-border">
            <div className="text-xs font-medium text-muted mb-2">
              Simulation purpose
            </div>
            <p className="text-text leading-relaxed">{scenario.purpose}</p>
          </div>

          <div className="bg-raised p-4 rounded-md border border-border">
            <div className="text-xs font-medium text-muted mb-2">
              Expected defensive signal
            </div>
            <div className="flex items-center gap-2">
              {scenario.is_control ? (
                <>
                  <ShieldCheck className="w-4 h-4 text-success" />
                  <span className="text-success font-medium">
                    No alert expected (benign control baseline)
                  </span>
                </>
              ) : (
                <>
                  <ShieldAlert className="w-4 h-4 text-coral" />
                  <span className="text-coral font-medium">
                    {scenario.expected_signal || "Alert expected"}
                  </span>
                </>
              )}
            </div>
          </div>
        </div>

        {/* Configuration Parameters Form */}
        <div className="pt-4 border-t border-border space-y-4">
          <h2 className="text-xs font-medium text-text">
            Configuration and target review
          </h2>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            {/* Target Address */}
            <div>
              <label className="block text-muted font-medium mb-1">
                Target host / IP (private subnets only)
              </label>
              <input
                type="text"
                value={target}
                disabled={running}
                onChange={(e) => handleTargetChange(e.target.value)}
                className={`w-full h-10 bg-raised border rounded-md px-3 text-xs font-mono text-text ${
                  targetError ? "border-coral" : "border-border"
                }`}
              />
              {targetError && <p className="text-xs text-coral mt-1">{targetError}</p>}
            </div>

            {/* Configurable Parameters */}
            {scenario.parameters &&
              Object.entries(scenario.parameters).map(([key, defVal]) => (
                <div key={key}>
                  <label className="block text-muted font-medium mb-1 capitalize">
                    {key.replace("_", " ")}
                  </label>
                  <input
                    type="text"
                    disabled={running}
                    value={paramValues[key] !== undefined ? paramValues[key] : defVal}
                    onChange={(e) =>
                      setParamValues({ ...paramValues, [key]: e.target.value })
                    }
                    className="w-full h-10 bg-raised border border-border rounded-md px-3 text-xs font-mono text-text"
                  />
                </div>
              ))}
          </div>

          {/* Action Buttons */}
          <div className="flex items-center gap-4 pt-2">
            {!running ? (
              <button
                type="button"
                onClick={handleStartRun}
                disabled={Boolean(targetError)}
                className="flex items-center gap-2 h-10 px-4 bg-neon hover:bg-neonText text-bg font-medium text-xs rounded-md transition-colors disabled:opacity-50"
              >
                <Play className="w-4 h-4 fill-current" />
                <span>Run scenario</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={handleStopRun}
                className="flex items-center gap-2 h-10 px-4 bg-raised hover:bg-border border border-coral text-coral font-medium text-xs rounded-md transition-colors"
              >
                <Square className="w-4 h-4 fill-current" />
                <span>Stop execution</span>
              </button>
            )}

            {running && (
              <div className="flex items-center gap-2 text-xs font-mono text-muted tabular-nums">
                <span className="w-2 h-2 rounded-full bg-warning animate-pulse" />
                <span>
                  Executing step {progress?.currentStep || 0} of {progress?.totalSteps || 0}
                </span>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Error Message */}
      {runError && (
        <div className="p-4 bg-raised border border-coral rounded-lg text-xs text-coral flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{runError}</span>
        </div>
      )}

      {/* Post-Run 3-Line Reconciliation per SPEC §15 */}
      {reconciliation && (
        <div className="bg-surface border border-border rounded-lg p-6 space-y-4">
          <div className="flex items-center justify-between border-b border-border pb-4">
            <h2 className="text-xs font-medium text-text flex items-center gap-2">
              <FileCheck className="w-4 h-4 text-muted" />
              Execution and signal reconciliation summary
            </h2>
            <span className="font-mono text-xs text-muted">Run ID {reconciliation.runId}</span>
          </div>

          <div className="space-y-3 font-mono text-xs">
            {/* Line 1: Execution */}
            {/* Card 1: Execution */}
            <div className="p-4 bg-raised rounded-md border border-border flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-muted font-mono font-medium text-xs">1. Execution</span>
                <span className="text-text text-xs">
                  Sent: {reconciliation.line1_execution.clientSent} reqs &bull; success (200):{" "}
                  {reconciliation.line1_execution.successCount} &bull; blocked (403):{" "}
                  {reconciliation.line1_execution.blockedCount}
                </span>
              </div>
              <div>
                {reconciliation.line1_execution.mismatch ? (
                  <span className="text-coral text-xs font-medium">
                    Mismatch: server observed {reconciliation.line1_execution.serverObserved}
                  </span>
                ) : (
                  <span className="text-success text-xs font-medium">
                    &check; Client/server reconciled (Observed: {reconciliation.line1_execution.serverObserved})
                  </span>
                )}
              </div>
            </div>

            {/* Card 2: Detection */}
            <div className="p-4 bg-raised rounded-md border border-border flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-muted font-mono font-medium text-xs">2. Detection</span>
                <span className="text-text text-xs">
                  Rules fired:{" "}
                  {reconciliation.line2_detection.rulesFired.length > 0 ? (
                    <strong className="text-text font-mono font-medium">
                      {reconciliation.line2_detection.rulesFired.join(", ")}
                    </strong>
                  ) : (
                    <strong className="text-success font-mono font-medium">None (detector held)</strong>
                  )}
                  {" "}&bull; alerts raised: {reconciliation.line2_detection.alertsCount}
                </span>
              </div>
              <div>
                {scenario.is_control ? (
                  reconciliation.line2_detection.rulesFired.length === 0 ? (
                    <span className="text-success text-xs font-medium">
                      &check; Detector held (success: zero alerts)
                    </span>
                  ) : (
                    <span className="text-coral text-xs font-medium">
                      &times; Control failed: unexpected alert triggered
                    </span>
                  )
                ) : reconciliation.line2_detection.rulesFired.length > 0 ? (
                  <span className="text-success text-xs font-medium">
                    &check; Detection verified
                  </span>
                ) : (
                  <span className="text-coral text-xs font-medium">
                    &times; Undetected: below rule threshold
                  </span>
                )}
              </div>
            </div>

            {/* Card 3: Response */}
            <div className="p-4 bg-raised rounded-md border border-border flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-muted font-mono font-medium text-xs">3. Response</span>
                <span className="text-text text-xs">
                  Containment proposed:{" "}
                  {reconciliation.line3_response.containmentProposed ? "YES" : "NO"} &bull; applied:{" "}
                  {reconciliation.line3_response.containmentApplied ? "YES (HTTP 403 active)" : "NO"}
                </span>
              </div>
              <div className="text-xs text-muted font-mono">
                Source IP {reconciliation.line3_response.sourceIp || target}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Live Request Stream Log */}
      {stepLogs.length > 0 && (
        <div className="bg-surface border border-border rounded-lg p-6 space-y-4">
          <div className="flex items-center justify-between border-b border-border pb-4">
            <h3 className="text-xs font-medium text-text flex items-center gap-2">
              <Terminal className="w-4 h-4 text-muted" />
              Live request transmission stream ({stepLogs.length})
            </h3>
          </div>
          <div className="max-h-64 overflow-y-auto space-y-2 font-mono text-xs pr-1 tabular-nums">
            {stepLogs.map((log, idx) => (
              <div
                key={idx}
                className="flex items-center justify-between bg-raised px-3 py-2 rounded-md border border-border text-xs"
              >
                <div className="flex items-center gap-2">
                  <span className="text-muted">#{log.stepIndex}</span>
                  <span className="font-medium text-text">{log.method}</span>
                  <span className="text-text truncate max-w-sm">{log.path}</span>
                </div>
                <div className="flex items-center gap-2">
                  <span
                    className={`font-medium ${
                      log.status === 200
                        ? "text-success"
                        : log.status === 403
                        ? "text-critical"
                        : log.status === 409
                        ? "text-warm"
                        : "text-muted"
                    }`}
                  >
                    HTTP {log.status}
                  </span>
                  {log.blocked && (
                    <span className="text-xs text-critical">
                      Blocked
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Acceptable-Use Acknowledgement Modal per SPEC §17 */}
      {ackModalOpen && (
        <div className="fixed inset-0 bg-scrim z-50 flex items-center justify-center p-4">
          <div className="bg-surface border border-border rounded-lg max-w-lg w-full p-6 space-y-4">
            <div className="flex items-center gap-2 text-text text-sm font-medium">
              <ShieldAlert className="w-5 h-5 shrink-0 text-muted" />
              Authorized lab testing agreement and acceptable use
            </div>

            <p className="text-xs text-muted leading-relaxed">
              Before initiating simulated attacks, you must review and confirm adherence to the
              Sentinel-X safe lab rules per SPEC §17:
            </p>

            <div className="bg-raised p-4 rounded-md border border-border space-y-2 text-xs text-text">
              <div className="flex items-start gap-2">
                <span className="font-mono text-muted">1.</span>
                <span>You may simulate traffic <strong className="font-medium">only against localhost or your own private lab network</strong>.</span>
              </div>
              <div className="flex items-start gap-2">
                <span className="font-mono text-muted">2.</span>
                <span>All traffic is <strong className="font-medium">strictly synthetic canary simulation patterns</strong>; no live exploit payloads are transmitted.</span>
              </div>
              <div className="flex items-start gap-2">
                <span className="font-mono text-muted">3.</span>
                <span>Prohibited: scanning, fuzzing, or transmitting traffic to third-party or public internet endpoints.</span>
              </div>
            </div>

            <label className="flex items-start gap-3 text-xs text-text cursor-pointer select-none pt-2">
              <input
                type="checkbox"
                checked={ackChecked}
                onChange={(e) => setAckChecked(e.target.checked)}
                className="mt-1 rounded-sm bg-raised border-border"
              />
              <span>I acknowledge that I am testing my own authorized lab system and agree to the Acceptable Use Terms.</span>
            </label>

            <div className="flex items-center justify-end gap-3 pt-4 border-t border-border">
              <button
                type="button"
                onClick={() => setAckModalOpen(false)}
                className="h-8 px-3 rounded-md text-xs text-muted hover:text-text hover:bg-raised transition-colors"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleConfirmAcknowledgement}
                disabled={!ackChecked}
                className="h-8 px-4 rounded-md text-xs bg-neon hover:bg-neonText text-bg font-medium transition-colors disabled:opacity-40"
              >
                Confirm and run
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
