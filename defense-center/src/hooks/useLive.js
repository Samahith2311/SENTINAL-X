// Custom hook for subscribing to real-time SSE stream with polling fallback per SPEC §12
import { useState, useEffect, useCallback, useRef } from "react";
import { streamClient } from "../lib/stream";

export function useLive(fetchFn, eventTypes = [], deps = []) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const fetchRef = useRef(fetchFn);
  fetchRef.current = fetchFn;
  const debounceTimerRef = useRef(null);

  const reload = useCallback(async () => {
    try {
      setError(null);
      const res = await fetchRef.current();
      setData(res);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, []);

  // Debounced reload (trailing 500 ms per SPEC §12 & BUG-011)
  const debouncedReload = useCallback(() => {
    if (debounceTimerRef.current) {
      clearTimeout(debounceTimerRef.current);
    }
    debounceTimerRef.current = setTimeout(() => {
      reload();
    }, 500);
  }, [reload]);

  // Initial load when dependencies change
  useEffect(() => {
    setLoading(true);
    reload();
  }, deps); // eslint-disable-line react-hooks/exhaustive-deps

  // Cleanup debounce timer on unmount
  useEffect(() => {
    return () => {
      if (debounceTimerRef.current) {
        clearTimeout(debounceTimerRef.current);
      }
    };
  }, []);

  // Stabilise eventTypes list by value
  const eventTypesKey = Array.isArray(eventTypes) ? eventTypes.join(",") : "";

  // Subscribe to SSE events, reconnects, and polling cycles
  useEffect(() => {
    const unsubscribes = [];
    const types = eventTypesKey ? eventTypesKey.split(",") : [];

    // Subscribe to each named event with debounced reload
    for (const evt of types) {
      if (evt) {
        const unsub = streamClient.on(evt, () => {
          debouncedReload();
        });
        unsubscribes.push(unsub);
      }
    }

    // Listen to reconnect event to reload fresh state
    const unsubReconnect = streamClient.on("__reconnect__", () => {
      debouncedReload();
    });
    unsubscribes.push(unsubReconnect);

    // Always listen to global reset event to reload fresh state
    const unsubReset = streamClient.on("reset", () => {
      debouncedReload();
    });
    unsubscribes.push(unsubReset);

    // Subscribe to polling fallback cycles
    const unsubPoll = streamClient.on("__poll__", () => {
      reload();
    });
    unsubscribes.push(unsubPoll);

    return () => {
      for (const unsub of unsubscribes) {
        unsub();
      }
    };
  }, [eventTypesKey, debouncedReload, reload]);

  return { data, loading, error, reload, setData };
}
