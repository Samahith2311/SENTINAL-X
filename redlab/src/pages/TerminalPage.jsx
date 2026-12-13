// Terminal Emulation Page per SPEC §15
import React, { useState, useEffect, useRef } from "react";
import { Terminal as TerminalIcon, Send, Trash2, HelpCircle, List, Activity, Ban } from "lucide-react";
import { TerminalSession } from "../lib/terminal";
import { redlabApi } from "../lib/api";
import { ScenarioRunner } from "../lib/runner";

export function TerminalPage() {
  const [lines, setLines] = useState([]);
  const [input, setInput] = useState("");
  const [history, setHistory] = useState([]);
  const [historyIndex, setHistoryIndex] = useState(-1);

  const sessionRef = useRef(null);
  const runnerRef = useRef(null);
  const bottomRef = useRef(null);

  useEffect(() => {
    runnerRef.current = new ScenarioRunner({
      onStep: (step) => {
        let stepType = "output";
        if (step.status >= 200 && step.status < 300) stepType = "success";
        else if (step.status >= 300 && step.status < 400) stepType = "warm";
        else if (step.status === 401 || step.status === 403 || step.status === 429) stepType = "warning";
        else if (step.status === 404) stepType = "muted";
        else if (step.status >= 500) stepType = "critical";
        else if (step.status >= 400) stepType = "coral";
        sessionRef.current?.addLine(`  -> Step ${step.stepIndex}: ${step.method} ${step.path} [HTTP ${step.status}]`, stepType);
        setLines([...sessionRef.current.lines]);
      },
      onProgress: (prog) => {
        if (prog.currentStep === 1) {
          sessionRef.current?.addLine(`[RUNNING] Run ID: ${prog.runId} (${prog.totalSteps} steps)`, "accent");
          setLines([...sessionRef.current.lines]);
        }
      },
      onComplete: (summary) => {
        sessionRef.current?.addLine(`[COMPLETE] Run ${summary.runId} finished.`, "accent");
        sessionRef.current?.addLine(`  Execution: Sent ${summary.line1_execution.clientSent}, Observed ${summary.line1_execution.serverObserved}`, "output");
        sessionRef.current?.addLine(`  Detection: Rules fired: ${summary.line2_detection.rulesFired.join(", ") || "None"}`, "output");
        sessionRef.current?.addLine(`  Response: Containment proposed: ${summary.line3_response.containmentProposed ? "YES" : "NO"}`, "output");
        setLines([...sessionRef.current.lines]);
      },
      onError: (err) => {
        sessionRef.current?.addLine(`[ERROR] ${err.message}`, "error");
        setLines([...sessionRef.current.lines]);
      },
    });

    sessionRef.current = new TerminalSession({
      getScenarios: async () => {
        const data = await redlabApi.getScenarios();
        return data.scenarios || [];
      },
      getStatus: async () => {
        let connected = false;
        let sourceIp = "Unknown / Not resolved";
        let isBlocked = false;
        try {
          const h = await redlabApi.getHealth();
          connected = h.status === "ok";
          const w = await redlabApi.getWhoAmI();
          sourceIp = w.source_ip || "Unknown / Not resolved";
          isBlocked = Boolean(w.blocked);
        } catch {}
        return { connected, sourceIp, isBlocked, activeRunId: runnerRef.current?.currentRunId };
      },
      onRun: async (scenarioId, params) => {
        await runnerRef.current.runScenario(scenarioId, params, true);
      },
      onStop: async () => {
        runnerRef.current.stop();
      },
    });

    setLines([...sessionRef.current.lines]);

    return () => {
      runnerRef.current?.stop();
    };
  }, []);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [lines]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    const cmd = input.trim();
    if (!cmd) return;

    setHistory((prev) => [...prev, cmd]);
    setHistoryIndex(-1);
    setInput("");

    await sessionRef.current.execute(cmd);
    setLines([...sessionRef.current.lines]);
  };

  const handleKeyDown = (e) => {
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (history.length === 0) return;
      const nextIdx = historyIndex === -1 ? history.length - 1 : Math.max(0, historyIndex - 1);
      setHistoryIndex(nextIdx);
      setInput(history[nextIdx]);
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      if (historyIndex === -1) return;
      const nextIdx = historyIndex + 1;
      if (nextIdx >= history.length) {
        setHistoryIndex(-1);
        setInput("");
      } else {
        setHistoryIndex(nextIdx);
        setInput(history[nextIdx]);
      }
    }
  };

  const handleQuickCmd = (cmd) => {
    setInput(cmd);
  };

  return (
    <div className="space-y-4 flex flex-col h-[calc(100vh-12rem)]">
      {/* Header and Quick Actions */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-border pb-3 shrink-0">
        <div>
          <h1 className="text-base font-medium text-text flex items-center gap-2">
            <TerminalIcon className="w-4 h-4 text-muted" />
            Interactive simulation terminal
          </h1>
          <p className="text-xs text-muted">
            CLI control engine for scripted attack executions and environment interrogation
          </p>
        </div>

        {/* Quick Command Shortcuts */}
        <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
          <button
            type="button"
            onClick={() => handleQuickCmd("help")}
            className="h-8 px-3 rounded-md bg-raised hover:bg-border border border-border text-muted hover:text-text transition-colors flex items-center gap-2"
          >
            <HelpCircle className="w-4 h-4" /> help
          </button>
          <button
            type="button"
            onClick={() => handleQuickCmd("list")}
            className="h-8 px-3 rounded-md bg-raised hover:bg-border border border-border text-muted hover:text-text transition-colors flex items-center gap-2"
          >
            <List className="w-4 h-4" /> list
          </button>
          <button
            type="button"
            onClick={() => handleQuickCmd("status")}
            className="h-8 px-3 rounded-md bg-raised hover:bg-border border border-border text-muted hover:text-text transition-colors flex items-center gap-2"
          >
            <Activity className="w-4 h-4" /> status
          </button>
          <button
            type="button"
            onClick={() => handleQuickCmd("stop")}
            className="h-8 px-3 rounded-md bg-raised hover:bg-border border border-border text-coral transition-colors flex items-center gap-2"
          >
            <Ban className="w-4 h-4" /> stop
          </button>
          <button
            type="button"
            onClick={() => {
              sessionRef.current?.clear();
              setLines([]);
            }}
            className="h-8 px-3 rounded-md bg-raised hover:bg-border border border-border text-muted hover:text-text transition-colors flex items-center gap-2"
          >
            <Trash2 className="w-4 h-4" /> clear
          </button>
        </div>
      </div>

      {/* Terminal Viewport */}
      <div className="flex-1 bg-surface border border-border rounded-lg p-4 font-mono text-xs overflow-y-auto flex flex-col justify-between">
        <div className="space-y-1">
          {lines.map((l, idx) => (
            <div
              key={idx}
              className={`leading-relaxed break-all ${
                l.type === "input"
                  ? "text-text font-medium"
                  : l.type === "accent"
                  ? "text-text font-medium"
                  : l.type === "success"
                  ? "text-success font-medium"
                  : l.type === "warning"
                  ? "text-warning font-medium"
                  : l.type === "critical"
                  ? "text-critical font-medium"
                  : l.type === "coral"
                  ? "text-coral font-medium"
                  : l.type === "error"
                  ? "text-coral font-medium"
                  : l.type === "muted"
                  ? "text-muted"
                  : l.type === "warm"
                  ? "text-warm font-medium"
                  : l.type === "system"
                  ? "text-warm"
                  : "text-text"
              }`}
            >
              {l.text}
            </div>
          ))}
          <div ref={bottomRef} />
        </div>
      </div>

      {/* Input Prompt */}
      <form onSubmit={handleSubmit} className="flex items-center gap-2 shrink-0">
        <div className="relative flex-1">
          <span className="absolute left-4 top-3 font-mono text-xs text-muted select-none">
            redlab&gt;
          </span>
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Type 'help', 'list', 'status', or 'run <scenario>'"
            className="w-full h-10 bg-surface border border-border rounded-md pl-20 pr-4 font-mono text-xs text-text placeholder-muted"
          />
        </div>
        <button
          type="submit"
          className="h-10 px-4 bg-neon hover:bg-neonText text-bg font-medium text-xs rounded-md transition-colors flex items-center gap-2"
        >
          <Send className="w-4 h-4" />
          <span className="hidden sm:inline">Send</span>
        </button>
      </form>
    </div>
  );
}
