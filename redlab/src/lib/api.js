// REDLAB API Client per SPEC §13, §15
// Note: credentials:"same-origin", mode:"cors", cache:"no-store".
// "same-origin" lets the browser resend site Basic auth when REDLAB is served
// from the API origin (/attack/), and still sends nothing cross-origin (:9000 -> :8000).

// True when built with a non-root base (REDLAB_BASE_PATH, e.g. /attack/): FastAPI serves this page itself.
export function isServedByApi() {
  return import.meta.env.BASE_URL !== "/";
}

// Origin of the SENTINEL-X API / Defense Center.
export function getBaseUrl() {
  if (typeof window !== "undefined") {
    if (window.__SENTINEL_API_BASE__) {
      return window.__SENTINEL_API_BASE__;
    }
    if (isServedByApi()) {
      return window.location.origin;
    }
    const protocol = window.location.protocol || "http:";
    const host = window.location.hostname || "127.0.0.1";
    const port = window.location.port;
    if (port === "8000" || (!port && (protocol === "http:" || protocol === "https:"))) {
      return `${protocol}//${window.location.host}`;
    }
    return `${protocol}//${host}:8000`;
  }
  return "http://127.0.0.1:8000";
}

export async function redlabFetch(endpoint, options = {}) {
  const baseUrl = options.baseUrl || getBaseUrl();
  const url = endpoint.startsWith("http") ? endpoint : `${baseUrl}${endpoint}`;

  const fetchOptions = {
    method: options.method || "GET",
    mode: "cors",
    credentials: "same-origin",
    cache: "no-store",
    headers: {
      Accept: "application/json",
      ...options.headers,
    },
  };

  if (options.body && typeof options.body === "object" && !(options.body instanceof FormData)) {
    fetchOptions.headers["Content-Type"] = "application/json";
    fetchOptions.body = JSON.stringify(options.body);
  } else if (options.body) {
    fetchOptions.body = options.body;
  }

  if (options.signal) {
    fetchOptions.signal = options.signal;
  }

  const res = await fetch(url, fetchOptions);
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
}

export const redlabApi = {
  // Lab Health & Source IP resolution
  getHealth: () => redlabFetch("/lab/health"),
  getWhoAmI: () => redlabFetch("/lab/whoami"),
  getStatus: () => redlabFetch("/redlab/api/status"),

  // Scenario Library
  getScenarios: () => redlabFetch("/redlab/api/scenarios"),

  // Runs Management
  getRuns: (params = "") => redlabFetch(`/redlab/api/runs${params ? "?" + params : ""}`),
  getRun: (runId) => redlabFetch(`/redlab/api/runs/${runId}`),
  createRun: (payload) => redlabFetch("/redlab/api/runs", { method: "POST", body: payload }),
  updateRun: (runId, payload) => redlabFetch(`/redlab/api/runs/${runId}`, { method: "PATCH", body: payload }),
  cancelRun: (runId) => redlabFetch(`/redlab/api/runs/${runId}/cancel`, { method: "POST" }),
  // Acknowledgement Gate
  acknowledge: (payload = { version: "1.0", accepted: true }) =>
    redlabFetch("/redlab/api/acknowledge", { method: "POST", body: payload }),

  // Legal Documents (Terms & Privacy)
  getLegal: (name) => redlabFetch(`/api/legal/${name}`),
};
