// REDLAB Terminal Command Parser & State Manager per SPEC §15
// Enforces pure grammar, safety restrictions, and line-buffered terminal history

export const MAX_TERMINAL_LINES = 500;

export function isPrivateOrLocalhost(target) {
  if (!target) return true;
  const host = target.split(":")[0].toLowerCase().trim();

  if (host === "localhost" || host === "127.0.0.1" || host === "::1") {
    return true;
  }

  // IPv4 Private Ranges (RFC 1918)
  const parts = host.split(".").map(Number);
  if (parts.length === 4 && parts.every((p) => !isNaN(p) && p >= 0 && p <= 255)) {
    // 10.0.0.0/8
    if (parts[0] === 10) return true;
    // 172.16.0.0/12
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    // 192.168.0.0/16
    if (parts[0] === 192 && parts[1] === 168) return true;
    // 127.0.0.0/8
    if (parts[0] === 127) return true;
  }

  return false;
}

const DEFAULT_PORTS = { "http:": "80", "https:": "443" };

function currentLocation() {
  return typeof window !== "undefined" ? window.location : undefined;
}

// True when target names the page's own origin (e.g. the Render host serving /attack/).
// Accepts "host", "host:port" or "scheme://host[:port][/path]".
export function isPageOrigin(target, loc = currentLocation()) {
  if (!target || !loc || !loc.hostname) return false;
  let rest = String(target).trim().toLowerCase();
  let scheme = null;
  const m = rest.match(/^(https?):\/\//);
  if (m) {
    scheme = `${m[1]}:`;
    rest = rest.slice(m[0].length);
  }
  rest = rest.replace(/[/?#].*$/, "");
  if (!rest || rest.includes("@")) return false;
  if (scheme && scheme !== loc.protocol) return false;

  const parts = rest.split(":");
  if (parts.length > 2) return false; // bare IPv6 is never the page host here
  const [host, port = ""] = parts;
  if (host !== loc.hostname.toLowerCase()) return false;

  const pagePort = loc.port || DEFAULT_PORTS[loc.protocol] || "";
  return port === "" || port === pagePort;
}

// REDLAB targets: localhost / RFC 1918, or the page's own origin.
export function isAllowedTarget(target, loc = currentLocation()) {
  return isPrivateOrLocalhost(target) || isPageOrigin(target, loc);
}

export function parseCommand(rawInput) {
  const line = (rawInput || "").trim();
  if (!line) {
    return { command: "empty", args: [], raw: "" };
  }

  // Safety checks against command injection markers or shell chaining
  if (/[;&|`$><]/.test(line)) {
    return {
      command: "error",
      error: "Command injection characters (;&|`$><) are prohibited in REDLAB simulator shell.",
      raw: line,
    };
  }

  const tokens = line.split(/\s+/);
  const command = tokens[0].toLowerCase();
  const args = tokens.slice(1);

  return { command, args, raw: line };
}

export class TerminalSession {
  constructor(handlers = {}) {
    this.lines = [
      { text: "REDLAB Controlled Simulation Terminal v2.0", type: "system" },
      { text: "Type 'help' to view available simulation commands. Target restricted to private lab subnets.", type: "muted" },
      { text: "", type: "system" },
    ];
    this.handlers = handlers; // onRun, onStop, getScenarios, getStatus, etc.
  }

  addLine(text, type = "output") {
    this.lines.push({ text, type, ts: new Date().toISOString() });
    if (this.lines.length > MAX_TERMINAL_LINES) {
      this.lines = this.lines.slice(this.lines.length - MAX_TERMINAL_LINES);
    }
  }

  clear() {
    this.lines = [];
  }

  async execute(input) {
    this.addLine(`redlab> ${input}`, "input");
    const parsed = parseCommand(input);

    if (parsed.command === "empty") {
      return;
    }

    if (parsed.command === "error") {
      this.addLine(`[ERROR] ${parsed.error}`, "error");
      return;
    }

    switch (parsed.command) {
      case "help":
        this.addLine("Available Commands:", "accent");
        this.addLine("  help                  - Show this help reference", "output");
        this.addLine("  list                  - List available simulation scenarios and controls", "output");
        this.addLine("  info <scenario_id>    - Display scenario purpose, parameters, and signals", "output");
        this.addLine("  run <id> [k=v ...]    - Execute a simulation plan (target: private/localhost or this host)", "output");
        this.addLine("  status                - Show simulator connection, source IP, and active runs", "output");
        this.addLine("  stop                  - Stop / cancel the currently executing scenario run", "output");
        this.addLine("  clear                 - Clear the terminal screen buffer", "output");
        break;

      case "clear":
        this.clear();
        break;

      case "list":
        if (this.handlers.getScenarios) {
          const scenarios = await this.handlers.getScenarios();
          this.addLine(`Available Scenarios (${scenarios.length}):`, "accent");
          for (const s of scenarios) {
            const isCtrl = s.is_control ? "[CONTROL]" : "[ATTACK]";
            this.addLine(`  ${s.id.padEnd(26)} ${isCtrl.padEnd(10)} ${s.name}`, "output");
          }
        } else {
          this.addLine("[ERROR] Scenario provider unavailable.", "error");
        }
        break;

      case "info":
        if (parsed.args.length === 0) {
          this.addLine("[ERROR] Usage: info <scenario_id>", "error");
          return;
        }
        if (this.handlers.getScenarios) {
          const scenarios = await this.handlers.getScenarios();
          const targetId = parsed.args[0].toLowerCase();
          const s = scenarios.find((sc) => sc.id.toLowerCase() === targetId);
          if (!s) {
            this.addLine(`[ERROR] Unknown scenario '${parsed.args[0]}'. Type 'list' for catalog.`, "error");
          } else {
            this.addLine(`Scenario: ${s.id} (${s.name})`, "accent");
            this.addLine(`  Category: ${s.category} | Control: ${Boolean(s.is_control)}`, "output");
            this.addLine(`  Purpose: ${s.purpose}`, "output");
            this.addLine(`  Expected Signal: ${s.expected_signal || "None (Control)"}`, "output");
            this.addLine(`  Default Requests: ${s.default_requests || s.plan_steps?.length || 1}`, "output");
            if (s.parameters && Object.keys(s.parameters).length > 0) {
              this.addLine("  Configurable Parameters:", "output");
              for (const [k, v] of Object.entries(s.parameters)) {
                this.addLine(`    ${k} (default: ${JSON.stringify(v)})`, "muted");
              }
            }
          }
        }
        break;

      case "status":
        if (this.handlers.getStatus) {
          const st = await this.handlers.getStatus();
          this.addLine("REDLAB Simulation Status:", "accent");
          this.addLine(`  Server Connection: ${st.connected ? "CONNECTED (HTTP 200)" : "DISCONNECTED"}`, "output");
          this.addLine(`  Resolved Source IP: ${st.sourceIp || "Unknown"}`, "output");
          this.addLine(`  Containment Blocked: ${st.isBlocked ? "YES (HTTP 403)" : "NO (Permitted)"}`, "output");
          this.addLine(`  Active Scenario Run: ${st.activeRunId || "None (Idle)"}`, "output");
        } else {
          this.addLine("[ERROR] Status provider unavailable.", "error");
        }
        break;

      case "stop":
        if (this.handlers.onStop) {
          await this.handlers.onStop();
          this.addLine("[INFO] Cancellation signal dispatched to active runner.", "system");
        } else {
          this.addLine("[INFO] No active runner handler registered.", "muted");
        }
        break;

      case "run":
        if (parsed.args.length === 0) {
          this.addLine("[ERROR] Usage: run <scenario_id> [key=value ...]", "error");
          return;
        }
        const scenarioId = parsed.args[0];
        const paramOverrides = {};

        // Parse key=value overrides
        for (let i = 1; i < parsed.args.length; i++) {
          const arg = parsed.args[i];
          const eq = arg.indexOf("=");
          if (eq > 0) {
            const k = arg.slice(0, eq);
            const v = arg.slice(eq + 1);
            paramOverrides[k] = v;
          }
        }

        // Validate target
        if (paramOverrides.target && !isAllowedTarget(paramOverrides.target)) {
          this.addLine(`[SAFETY VIOLATION] Target '${paramOverrides.target}' is rejected.`, "error");
          this.addLine("REDLAB simulates traffic against localhost, RFC1918 private subnets or this page's own host only.", "error");
          return;
        }

        if (this.handlers.onRun) {
          this.addLine(`[INITIATING] Preparing scenario run '${scenarioId}'...`, "system");
          try {
            await this.handlers.onRun(scenarioId, paramOverrides);
          } catch (err) {
            this.addLine(`[RUN FAILED] ${err.message}`, "error");
          }
        } else {
          this.addLine("[ERROR] Run handler not configured in this context.", "error");
        }
        break;

      default:
        this.addLine(`[ERROR] Unknown command '${parsed.command}'. Type 'help' for available commands.`, "error");
        break;
    }
  }
}
