// Global Time Range Context per SPEC §14 item 1
import React, { createContext, useContext, useState } from "react";

const TimeRangeContext = createContext(null);

export function TimeRangeProvider({ children }) {
  const [timeRange, setTimeRange] = useState("24h"); // "15m" | "1h" | "24h" | "7d"

  return (
    <TimeRangeContext.Provider value={{ timeRange, setTimeRange }}>
      {children}
    </TimeRangeContext.Provider>
  );
}

export function useTimeRange() {
  const ctx = useContext(TimeRangeContext);
  if (!ctx) throw new Error("useTimeRange must be used within a TimeRangeProvider");
  return ctx;
}
