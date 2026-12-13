// Unit tests for streamClient and api wrapper per Phase 3 gate
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { StreamClient } from "../lib/stream";
import { fetchApi, setCsrfToken, getCsrfToken } from "../lib/api";

describe("StreamClient", () => {
  let client;

  beforeEach(() => {
    client = new StreamClient({ endpoint: "/api/test-stream" });
  });

  afterEach(() => {
    client.disconnect();
  });

  it("dispatches messages to registered event listeners", () => {
    const mockCb = vi.fn();
    client.on("alert", mockCb);

    const payload = JSON.stringify({
      id: "msg-1",
      generation: 1,
      data: { alert_id: "ALT-001", severity: "high" },
    });

    client.handleMessage("alert", payload);

    expect(mockCb).toHaveBeenCalledTimes(1);
    expect(mockCb).toHaveBeenCalledWith(
      { alert_id: "ALT-001", severity: "high" },
      { id: "msg-1", generation: 1, eventType: "alert" }
    );
  });

  it("drops duplicate messages with identical ID (monotonic deduplication)", () => {
    const mockCb = vi.fn();
    client.on("incident", mockCb);

    const payload = JSON.stringify({
      id: "dup-100",
      generation: 1,
      data: { incident_id: "INC-01" },
    });

    client.handleMessage("incident", payload);
    client.handleMessage("incident", payload);
    client.handleMessage("incident", payload);

    expect(mockCb).toHaveBeenCalledTimes(1);
  });

  it("delivers messages with same ID across different boot_id (simulated server restart)", () => {
    const mockCb = vi.fn();
    client.on("event", mockCb);

    // Message from server process 1
    client.handleMessage("event", JSON.stringify({
      boot_id: "boot-proc-1",
      id: 1,
      generation: 1,
      data: { msg: "first" },
    }));

    // Duplicate message from process 1 is ignored
    client.handleMessage("event", JSON.stringify({
      boot_id: "boot-proc-1",
      id: 1,
      generation: 1,
      data: { msg: "duplicate" },
    }));

    // Server restarts: process 2 with reset sequence id 1
    client.handleMessage("event", JSON.stringify({
      boot_id: "boot-proc-2",
      id: 1,
      generation: 1,
      data: { msg: "after-restart" },
    }));

    expect(mockCb).toHaveBeenCalledTimes(2);
    expect(mockCb).toHaveBeenNthCalledWith(1, { msg: "first" }, expect.anything());
    expect(mockCb).toHaveBeenNthCalledWith(2, { msg: "after-restart" }, expect.anything());
  });

  it("drops messages with an older generation than currentGeneration", () => {
    const mockCb = vi.fn();
    client.on("event", mockCb);
    client.currentGeneration = 3;

    // Stale generation 2 message
    const stalePayload = JSON.stringify({
      id: "stale-1",
      generation: 2,
      data: { detail: "should be ignored" },
    });
    client.handleMessage("event", stalePayload);
    expect(mockCb).not.toHaveBeenCalled();

    // Current generation 3 message
    const currentPayload = JSON.stringify({
      id: "cur-1",
      generation: 3,
      data: { detail: "should be received" },
    });
    client.handleMessage("event", currentPayload);
    expect(mockCb).toHaveBeenCalledTimes(1);
  });

  it("updates generation counter and clears seen cache on reset event", () => {
    const resetCb = vi.fn();
    client.on("reset", resetCb);
    client.seenIds.add("id-to-clear");
    client.currentGeneration = 1;

    const resetPayload = JSON.stringify({
      id: "rst-1",
      generation: 2,
      data: { scope: "all", generation: 2 },
    });

    client.handleMessage("reset", resetPayload);

    expect(client.currentGeneration).toBe(2);
    expect(client.seenIds.has("id-to-clear")).toBe(false);
    expect(resetCb).toHaveBeenCalledTimes(1);
  });

  it("switches to Polling status after 2 consecutive connection failures", () => {
    expect(client.status).toBe("Offline");

    // Failure 1
    client.handleDisconnect();
    expect(client.status).toBe("Reconnecting");
    expect(client.retryAttempts).toBe(1);

    // Failure 2
    client.handleDisconnect();
    expect(client.status).toBe("Polling");
    expect(client.retryAttempts).toBe(2);
  });
});

describe("API Wrapper CSRF & Options", () => {
  beforeEach(() => {
    setCsrfToken("test-csrf-token-12345");
  });

  afterEach(() => {
    setCsrfToken("");
    vi.restoreAllMocks();
  });

  it("stores and retrieves CSRF token", () => {
    expect(getCsrfToken()).toBe("test-csrf-token-12345");
  });

  it("injects X-CSRF-Token and same-origin credentials on mutating requests", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => ({ status: "success" }),
    });
    global.fetch = mockFetch;

    await fetchApi("/api/test-mutation", {
      method: "POST",
      body: { key: "value" },
    });

    expect(mockFetch).toHaveBeenCalledTimes(1);
    const [url, options] = mockFetch.mock.calls[0];

    expect(url).toBe("/api/test-mutation");
    expect(options.method).toBe("POST");
    expect(options.credentials).toBe("same-origin");
    expect(options.headers["X-CSRF-Token"]).toBe("test-csrf-token-12345");
    expect(options.headers["Content-Type"]).toBe("application/json");
  });

  it("does not inject X-CSRF-Token on GET requests", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => ({ data: [] }),
    });
    global.fetch = mockFetch;

    await fetchApi("/api/test-query");

    expect(mockFetch).toHaveBeenCalledTimes(1);
    const [, options] = mockFetch.mock.calls[0];

    expect(options.method).toBe("GET");
    expect(options.credentials).toBe("same-origin");
    expect(options.headers["X-CSRF-Token"]).toBeUndefined();
  });
});
