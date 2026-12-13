# SENTINEL-X End-to-End Demonstration Guide

This guide details the exact step-by-step procedure for demonstrating the complete incident response and autonomous defense lifecycle in SENTINEL-X.

---

## Prerequisites & Launch

1. **Start MongoDB**:
   Ensure local MongoDB 7.0 is running on `mongodb://127.0.0.1:27017`.
2. **Start Backend Server**:
   ```powershell
   cd backend
   venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
   ```
3. **Start REDLAB Simulator**:
   ```powershell
   python redlab_server.py
   ```
4. **Open Browsers**:
   - Defense Center: `http://localhost:5173` (or `http://127.0.0.1:8000`)
   - REDLAB Simulator: `http://localhost:9000`

---

## Demonstration Walkthrough

### Step 1: Initial Setup & SOC Authentication
1. Navigate to Defense Center (`http://127.0.0.1:8000`).
2. If initial setup has not been performed, the **Setup Wizard** appears:
   - Configure SOC Operator credentials (e.g. `intel_admin` / `AdminPassword123!`).
   - Fill in contact information and legal operational boundaries.
3. Log in to Defense Center. The Live Security Operations Dashboard appears with zero active incidents and a clean baseline.

---

### Step 2: Triggering an Attack Simulation in REDLAB
1. Open the REDLAB tab (`http://localhost:9000`).
2. Browse the **Adversary Scenarios Catalog**.
3. Select `SCN-MULTI-01` (**Multi-Stage Kill Chain**):
   - *Phase 1*: Directory reconnaissance and sensitive file discovery (`T1595.002`, `T1083`).
   - *Phase 2*: Credential brute-force burst against `/lab/login` (`T1110.001`).
   - *Phase 3*: Command injection attempt with inert test marker (`T1190`, `T1059`).
4. Click **Execute Scenario** (or type `run SCN-MULTI-01` in the REDLAB interactive terminal).
5. Watch the execution progress bar and terminal logs as HTTP requests are dispatched against `/lab/*`.

---

### Step 3: Event Ingestion & Alert Generation
1. Switch back to the Defense Center dashboard.
2. In the **Live Event Stream**:
   - Incoming requests appear in real-time via Server-Sent Events (SSE).
   - Requests are fingerprinted and aggregated into bounded event groups (`events`).
3. Under **Active Alerts**:
   - `DET-RECON` fires as sensitive files are accessed.
   - `DET-AUTH` fires as login failures accumulate past the threshold (5).
   - `DET-INJ` fires as the `SXLAB-CMD-TEST-*` pattern is ingested.
   - `DET-MULTI` fires as the incident correlates alerts across >= 2 distinct categories.

---

### Step 4: Incident Correlation & Risk Scoring
1. Observe the **Incident Queue**:
   - All alerts from the adversary source IP (`127.0.0.1` or LAN IP) are correlated into a single unified incident.
   - The deterministic risk engine evaluates the incident:
     - Multi-stage multiplier: `x 1.5`
     - Threat intelligence scanner penalties applied.
     - Final Risk Score reaches **90+ / 100** (Severity: `CRITICAL`).
2. Click on the incident to open the **Incident Investigation Workspace**:
   - **Chronological Timeline**: Step-by-step sequence of attack events.
   - **Linked Alerts**: Complete technical details and rule triggers.
   - **Risk Factor Breakdown**: Transparent scoring rationale.
   - **Evidence Excerpts**: Bounded raw request samples preserved in MongoDB.

---

### Step 5: ATT&CK Mapping & Attack Graph Exploration
1. In the incident workspace, navigate to the **ATT&CK Coverage** tab:
   - Techniques are highlighted against the STIX v20.0 MITRE enterprise matrix.
   - Direct cross-references to tactics (`Reconnaissance`, `Credential Access`, `Execution`).
2. Open the **Attack Graph**:
   - An interactive, deterministic SVG graph renders the real entity relationships:
     `Source IP` ➔ `Scanner Signature / User Agent` ➔ `ATT&CK Techniques` ➔ `Target Decoy Assets`.

---

### Step 6: AI Analyst Investigation
1. Scroll down to the **AI Security Analyst** panel.
2. Click **Run Automated Investigation**:
   - The analyst analyzes all persisted database evidence in real-time.
   - Generates an executive summary, adversary profile, and containment strategy.
   - **Strict Grounding**: Every finding cites verified database entities (`[ALERT:...]`, `[EVENT:...]`, `[TECHNIQUE:...]`).
   - Recommends an immediate **Source IP Block** (`block_source`).

---

### Step 7: Operator Approval & Active Containment Enforcement
1. Under **Proposed Actions**, review the proposed `block_source` action (TTL: 300 seconds).
2. Click **Approve Containment**:
   - The action is committed to `response_actions` and `blocked_sources`.
   - Incident state transitions atomically from `open` to `contained`.
   - An immutable entry is written to `audit_logs`.
3. Switch to REDLAB and attempt to execute any scenario or command.
4. **Instant 403 Enforcement**:
   - Every request is immediately rejected by the ingestion gateway with `403 Forbidden` (`{"error":"source_blocked"}`).
   - The Defense Center registers the 403 response, transitioning the containment status to **Verified Active**.

---

### Step 8: Containment Countdown & Manual Release
1. In Defense Center, watch the live **Containment TTL Countdown** timer (counting down from 5:00).
2. Click **Release Containment**:
   - Confirmation dialog prompts for operator authorization.
   - Block is removed from `blocked_sources`.
   - Audit log records the manual release.
   - Subsequent test requests succeed immediately.

---

### Step 9: Reset & Baseline Verification
1. Navigate to **Admin Settings > Lab Control**.
2. Click **Clear Lab Activity**:
   - Enter confirmation keyword `CLEAR`.
   - Select scope `all`.
   - The system sets `lab_enabled=false`, flushes in-flight requests, deletes run-scoped collections (`events`, `detection_windows`, `alerts`, `incidents`, `incident_logs`, `lab_runs`, `response_actions`, `blocked_sources`), and verifies zero remaining records.
   - Increments system generation counter and restores `lab_enabled=true`.
3. Confirm that users, settings, and `audit_logs` remain completely intact.
4. Launch a fresh REDLAB scenario to confirm that the platform is ready for the next test cycle.
