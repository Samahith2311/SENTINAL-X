// REDLAB Router per SPEC §15
import React from "react";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { Shell } from "./components/layout/Shell";
import { ScenarioLibrary } from "./pages/ScenarioLibrary";
import { ScenarioDetail } from "./pages/ScenarioDetail";
import { TerminalPage } from "./pages/TerminalPage";
import { RunHistory } from "./pages/RunHistory";
import { SettingsInfo } from "./pages/SettingsInfo";
import { LegalPage } from "./pages/LegalPage";

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<Shell />}>
          <Route path="/" element={<ScenarioLibrary />} />
          <Route path="/scenarios/:id" element={<ScenarioDetail />} />
          <Route path="/terminal" element={<TerminalPage />} />
          <Route path="/history" element={<RunHistory />} />
          <Route path="/info" element={<SettingsInfo />} />
          <Route path="/terms" element={<LegalPage docName="terms" />} />
          <Route path="/privacy" element={<LegalPage docName="privacy" />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
