// API Client Wrapper with CSRF header injection, credentials, and error normalization per SPEC §3, §11, §13

let csrfToken = typeof window !== "undefined" && window.localStorage ? localStorage.getItem("sx_csrf_token") || "" : "";

export function setCsrfToken(token) {
  csrfToken = token || "";
  if (typeof window !== "undefined" && window.localStorage) {
    if (token) {
      localStorage.setItem("sx_csrf_token", token);
    } else {
      localStorage.removeItem("sx_csrf_token");
    }
  }
}

export function getCsrfToken() {
  return csrfToken;
}

export async function fetchApi(endpoint, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const headers = {
    Accept: "application/json",
    ...options.headers,
  };

  // Add JSON content type if body is an object and not FormData
  if (options.body && typeof options.body === "object" && !(options.body instanceof FormData)) {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(options.body);
  }

  // Inject CSRF token for state-changing requests per SPEC §11
  if (["POST", "PATCH", "PUT", "DELETE"].includes(method)) {
    if (csrfToken && !headers["X-CSRF-Token"]) {
      headers["X-CSRF-Token"] = csrfToken;
    }
  }

  const fetchOptions = {
    ...options,
    method,
    headers,
    credentials: "same-origin", // SPEC §11 cookie auth
  };

  try {
    const res = await fetch(endpoint, fetchOptions);

    // Handle 401 Unauthorized
    if (res.status === 401) {
      // Exclude public / setup endpoints
      if (!endpoint.includes("/api/auth/login") && !endpoint.includes("/api/auth/state")) {
        setCsrfToken("");
        window.dispatchEvent(new CustomEvent("sx_unauthorized"));
      }
    }

    // Try parsing json
    const contentType = res.headers.get("content-type") || "";
    let data;
    if (contentType.includes("application/json")) {
      data = await res.json();
    } else {
      data = await res.text();
    }

    if (!res.ok) {
      const errorMsg = (typeof data === "object" && (data.detail || data.error)) || res.statusText || "Request failed";
      const err = new Error(typeof errorMsg === "string" ? errorMsg : JSON.stringify(errorMsg));
      err.status = res.status;
      err.data = data;
      throw err;
    }

    return data;
  } catch (err) {
    if (err.name === "TypeError" && err.message.includes("fetch")) {
      const netErr = new Error("Network connection error. Server may be unreachable.");
      netErr.status = 0;
      throw netErr;
    }
    throw err;
  }
}

// Auth API helpers
export const api = {
  // Auth
  getAuthState: () => fetchApi("/api/auth/state"),
  setupAdmin: (payload) => fetchApi("/api/auth/setup", { method: "POST", body: payload }),
  login: (payload) => fetchApi("/api/auth/login", { method: "POST", body: payload }),
  logout: () => fetchApi("/api/auth/logout", { method: "POST" }),
  getMe: () => fetchApi("/api/auth/me"),

  // System Health
  getHealth: () => fetchApi("/api/health"),

  // Dashboard
  getDashboard: (range = "24h") => fetchApi(`/api/dashboard?range=${range}`),

  // Events & Network
  getEvents: (params = "") => fetchApi(`/api/events${params ? "?" + params : ""}`),
  getNetworkSummary: (range = "24h") => fetchApi(`/api/network/summary?range=${range}`),

  // Alerts
  getAlerts: (params = "") => fetchApi(`/api/alerts${params ? "?" + params : ""}`),
  updateAlert: (id, status) => fetchApi(`/api/alerts/${id}`, { method: "PATCH", body: { status } }),

  // Incidents
  getIncidents: (params = "") => fetchApi(`/api/incidents${params ? "?" + params : ""}`),
  getIncident: (id) => fetchApi(`/api/incidents/${id}`),
  getIncidentEvents: (id, params = "") => fetchApi(`/api/incidents/${id}/events${params ? "?" + params : ""}`),
  getIncidentLog: (id) => fetchApi(`/api/incidents/${id}/log`),
  updateIncident: (id, payload) => fetchApi(`/api/incidents/${id}`, { method: "PATCH", body: payload }),
  addIncidentNote: (id, text) => fetchApi(`/api/incidents/${id}/notes`, { method: "POST", body: { text } }),
  getIncidentReport: (id, format = "json") => fetchApi(`/api/incidents/${id}/report?format=${format}`),

  // Response
  getResponseActions: () => fetchApi("/api/response/actions"),
  createResponseAction: (payload) => fetchApi("/api/response/actions", { method: "POST", body: payload }),
  approveResponseAction: (id) => fetchApi(`/api/response/actions/${id}/approve`, { method: "POST" }),
  rejectResponseAction: (id, reason) => fetchApi(`/api/response/actions/${id}/reject`, { method: "POST", body: { reason } }),
  getActiveBlocks: () => fetchApi("/api/response/blocks"),
  releaseBlock: (ip) => fetchApi(`/api/response/blocks/${ip}/release`, { method: "POST" }),
  extendBlock: (ip, seconds = 300) => fetchApi(`/api/response/blocks/${ip}/extend`, { method: "POST", body: { seconds } }),

  // Records: Assets & Users
  getAssets: () => fetchApi("/api/assets"),
  createAsset: (payload) => fetchApi("/api/assets", { method: "POST", body: payload }),
  updateAsset: (id, payload) => fetchApi(`/api/assets/${id}`, { method: "PATCH", body: payload }),
  deleteAsset: (id) => fetchApi(`/api/assets/${id}`, { method: "DELETE" }),

  getUsers: () => fetchApi("/api/users"),
  createUser: (payload) => fetchApi("/api/users", { method: "POST", body: payload }),
  updateUser: (username, payload) => fetchApi(`/api/users/${username}`, { method: "PATCH", body: payload }),

  // Records: Audit, Rules, Settings, Legal
  getAuditLogs: (params = "") => fetchApi(`/api/audit${params ? "?" + params : ""}`),
  verifyAuditChain: () => fetchApi("/api/audit/verify"),
  getRules: () => fetchApi("/api/rules"),
  getSettings: () => fetchApi("/api/settings"),
  getLegalDoc: (name) => fetchApi(`/api/legal/${name}`),

  // Lab Control
  getLabState: () => fetchApi("/api/lab-control/state"),
  stopLab: () => fetchApi("/api/lab-control/stop", { method: "POST" }),
  startLab: () => fetchApi("/api/lab-control/start", { method: "POST" }),
  getAllowlist: () => fetchApi("/api/lab-control/allowlist"),
  updateAllowlist: (allowlist) => fetchApi("/api/lab-control/allowlist", { method: "PUT", body: { allowlist } }),
  previewClear: (scope = "all") => fetchApi("/api/lab-control/clear/preview", { method: "POST", body: { scope } }),
  executeClear: (scope = "all") => fetchApi("/api/lab-control/clear", { method: "POST", body: { confirm: "CLEAR", scope } }),
  executeReset: (keepRunHistory = false) => fetchApi("/api/lab-control/reset", { method: "POST", body: { confirm: "RESET", keep_run_history: keepRunHistory } }),

  // Intelligence & Investigation (Phase 5)
  getAttackCoverage: () => fetchApi("/api/attack/coverage"),
  getAttackTechniques: () => fetchApi("/api/attack/techniques"),
  getThreatIntel: (params = "") => fetchApi(`/api/threat-intel${params ? "?" + params : ""}`),
  addThreatIndicator: (payload) => fetchApi("/api/threat-intel", { method: "POST", body: payload }),
  matchThreatIntel: (payload) => fetchApi("/api/threat-intel/match", { method: "POST", body: payload }),
  getGraph: () => fetchApi("/api/graph"),
  investigateWithAnalyst: (payload) => fetchApi("/api/analyst/investigate", { method: "POST", body: payload }),
};

