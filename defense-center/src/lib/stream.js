// SSE Stream Client with monotonic deduplication, generation checks, backoff, and polling fallback per SPEC §12

export class StreamClient {
  constructor(options = {}) {
    this.endpoint = options.endpoint || "/api/stream";
    this.listeners = new Map(); // eventType -> Set of callbacks
    this.stateListeners = new Set();
    this.status = "Offline"; // "Live" | "Reconnecting" | "Polling" | "Offline"
    this.lastMessageTime = null;
    this.eventSource = null;
    this.seenIds = new Set();
    this.maxSeenCache = 1000;
    this.currentGeneration = 1;

    // Reconnection & Polling
    this.retryAttempts = 0;
    this.retryDelays = [1000, 2000, 4000, 8000, 15000];
    this.reconnectTimer = null;
    this.pollTimer = null;
    this.isManualClosed = false;
    this.hasConnectedOnce = false;
  }

  on(eventType, callback) {
    if (!this.listeners.has(eventType)) {
      this.listeners.set(eventType, new Set());
    }
    this.listeners.get(eventType).add(callback);
    return () => this.off(eventType, callback);
  }

  off(eventType, callback) {
    const set = this.listeners.get(eventType);
    if (set) {
      set.delete(callback);
    }
  }

  onStateChange(callback) {
    this.stateListeners.add(callback);
    callback({ status: this.status, lastMessageTime: this.lastMessageTime });
    return () => this.stateListeners.delete(callback);
  }

  setStatus(status) {
    if (this.status !== status) {
      this.status = status;
      this.notifyState();
    }
  }

  notifyState() {
    for (const cb of this.stateListeners) {
      try {
        cb({ status: this.status, lastMessageTime: this.lastMessageTime });
      } catch (e) {
        console.error("Stream state listener error:", e);
      }
    }
  }

  connect() {
    if (this.eventSource || this.isManualClosed) return;

    this.setStatus(this.retryAttempts === 0 ? "Reconnecting" : (this.retryAttempts >= 2 ? "Polling" : "Reconnecting"));

    try {
      this.eventSource = new EventSource(this.endpoint, { withCredentials: true });

      // Connection opened
      this.eventSource.onopen = () => {
        const wasReconnect = this.hasConnectedOnce;
        this.hasConnectedOnce = true;
        this.retryAttempts = 0;
        this.stopPolling();
        this.setStatus("Live");
        if (wasReconnect) {
          this.handleMessage("__reconnect__", JSON.stringify({ id: 0, generation: this.currentGeneration, data: {} }));
        }
      };

      // Register named events per SPEC §12
      const namedEvents = ["event", "alert", "incident", "risk", "response", "block", "health", "reset"];
      for (const evtName of namedEvents) {
        this.eventSource.addEventListener(evtName, (e) => this.handleMessage(evtName, e.data));
      }

      // Error handler
      this.eventSource.onerror = () => {
        this.cleanupEventSource();
        this.handleDisconnect();
      };
    } catch (err) {
      console.warn("EventSource creation failed:", err);
      this.handleDisconnect();
    }
  }

  cleanupEventSource() {
    if (this.eventSource) {
      this.eventSource.close();
      this.eventSource = null;
    }
  }

  handleDisconnect() {
    if (this.isManualClosed) return;

    this.retryAttempts++;
    if (this.retryAttempts >= 2) {
      this.setStatus("Polling");
      this.startPolling();
    } else {
      this.setStatus("Reconnecting");
    }

    // Schedule reconnect with exponential backoff (1, 2, 4, 8, max 15s)
    const delayIndex = Math.min(this.retryAttempts - 1, this.retryDelays.length - 1);
    const delay = this.retryDelays[Math.max(0, delayIndex)];

    clearTimeout(this.reconnectTimer);
    this.reconnectTimer = setTimeout(() => {
      this.connect();
    }, delay);
  }

  handleMessage(eventType, rawData) {
    this.lastMessageTime = new Date();
    this.setStatus("Live");

    try {
      const payload = JSON.parse(rawData);
      const { boot_id, id, generation, data } = payload;

      // 1. Generation check per SPEC §10 & §12: drop messages from older generations
      if (generation !== undefined && generation < this.currentGeneration) {
        return;
      }

      // If a reset event arrives with a newer generation, update our local generation and notify
      if (eventType === "reset" && generation !== undefined && generation > this.currentGeneration) {
        this.currentGeneration = generation;
        this.seenIds.clear(); // Clear seen IDs for new generation
      }

      // 2. Monotonic ID deduplication by (boot_id, id) per SPEC §12 & BUG-010
      if (id !== undefined) {
        const key = boot_id ? `${boot_id}:${id}` : `${id}`;
        if (this.seenIds.has(key)) {
          return; // Drop duplicate
        }
        this.seenIds.add(key);
        if (this.seenIds.size > this.maxSeenCache) {
          // Drop oldest half
          const arr = Array.from(this.seenIds);
          this.seenIds = new Set(arr.slice(arr.length - 500));
        }
      }

      // 3. Dispatch to listeners
      const cbs = this.listeners.get(eventType);
      if (cbs) {
        for (const cb of cbs) {
          try {
            cb(data, { id, generation, eventType });
          } catch (err) {
            console.error(`Error in listener for ${eventType}:`, err);
          }
        }
      }
    } catch (e) {
      console.warn("Failed to parse SSE payload:", e, rawData);
    }
  }

  startPolling() {
    if (this.pollTimer) return;
    // SPEC §12: Poll relevant endpoints every 5s
    this.pollTimer = setInterval(() => {
      this.dispatchPoll();
    }, 5000);
  }

  stopPolling() {
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  dispatchPoll() {
    // Notify listeners that a poll cycle triggered
    const cbs = this.listeners.get("__poll__");
    if (cbs) {
      for (const cb of cbs) {
        try {
          cb();
        } catch (e) {
          console.error("Poll callback error:", e);
        }
      }
    }
  }

  disconnect() {
    this.isManualClosed = true;
    clearTimeout(this.reconnectTimer);
    this.stopPolling();
    this.cleanupEventSource();
    this.setStatus("Offline");
  }

  reconnectNow() {
    this.isManualClosed = false;
    clearTimeout(this.reconnectTimer);
    this.stopPolling();
    this.cleanupEventSource();
    this.retryAttempts = 0;
    this.connect();
  }
}

export const streamClient = new StreamClient();
