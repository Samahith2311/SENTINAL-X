# SENTINEL-X Step-by-Step Verified Demonstration Script

> **Objective:** A structured, empirical demonstration guide for instructors, evaluators, and judges. Every step corresponds to verified backend tests and demonstrable system states.

---

## Prerequisites & Startup

1. **Verify MongoDB is listening:**
   ```powershell
   Test-NetConnection -ComputerName 127.0.0.1 -Port 27017
   ```
2. **Start the applications:**
   ```powershell
   .\scripts\start.ps1
   ```
   - Defense Center: `http://127.0.0.1:8000`
   - REDLAB Simulator: `http://127.0.0.1:9000`

---

## Demonstration Steps

### Step 1: Truthful System Health Check
- **Action:** Visit `http://127.0.0.1:8000/api/health` in browser or curl:
  ```powershell
  curl http://127.0.0.1:8000/api/health
  ```
- **Observed Truth:**
  ```json
  {"api":"ok","mongo":"ok","lab_enabled":true,"reset_in_progress":false,"time":"2026-11-06T..."}
  ```
- **Talking Point:** Health status is truthful and live; it checks real MongoDB reachability, not a mocked boolean.

---

### Step 2: Reserved SOC Master Administrator Bootstrap
- **Action:** Demonstrate headless, idempotent initialization of `sentinel.admin`:
  ```powershell
  $env:SENTINEL_BOOTSTRAP_ADMIN_PASSWORD="DemoSecurePassword2026!"
  backend\venv\Scripts\python.exe backend\app\bootstrap_admin.py
  ```
- **Observed Truth:**
  If already initialized, prints:
  `"reserved administrator already initialized; no credential changes made"`
  Exits code 0 without overwriting credentials or leaking passwords.
- **Talking Point:** Persistent administrator is created once with Argon2id hashing; normal user management cannot delete, deactivate, or demote this reserved account.

---

### Step 3: Login to Defense Center
- **Action:** Open `http://127.0.0.1:8000` in browser.
- **Login Credentials:**
  - Username: `sentinel.admin`
  - Password: `[Password configured in SENTINEL_BOOTSTRAP_ADMIN_PASSWORD]`
- **Observation:**
  - TopBar shows live `API: OK`, `DB: OK`, and `Stream: Live` SSE indicator.
  - Sidebar shows `Local Lab / Active` environment footer.

---

### Step 4: Negative Control Execution in REDLAB (No False Positive)
- **Action:** Open `http://127.0.0.1:9000` (REDLAB).
- **Navigate to:** Scenario Library -> Select **"Authentication Below Threshold (Control)"** (`auth-below-threshold`).
- **Observe:**
  - Badge clearly reads **"Control Baseline"** with **"No alert expected"**.
  - Execute the scenario.
- **Verify in Defense Center:**
  - Visit **Alerts** and **Incidents** pages.
  - Exactly **0 alerts** and **0 incidents** are created.
- **Talking Point:** Validates detection threshold boundaries ($3 < 5$). Normal login retries do not generate false positives.

---

### Step 5: Positive Attack Simulation & Detection Correlation
- **Action:** In REDLAB, select **"Authentication Burst"** (`auth-burst`) or **"SQL Injection Marker"** (`injection-sqli`).
- **Execute scenario:** Observe live terminal output tracking HTTP responses.
- **Verify in Defense Center:**
  - SSE real-time notification delivers alert instantly.
  - **Incidents Queue:** Shows new incident categorized by threat, with deterministic risk score (e.g. 75).
  - **Dashboard Risk Trend:** Accurately attributes risk to the active interval without cumulative leakage.

---

### Step 6: Evidence Analyst Workbench
- **Action:** In Defense Center, navigate to **Evidence Analyst** in sidebar.
- **Select Incident:** Click **"Investigate"**.
- **Observe:**
  - Clear notice: *"Deterministic, citation-backed investigative correlation and evidence synthesis. (External LLM reasoning is unconfigured; running in fully deterministic local evidence mode.)"*
  - Grounded timeline citing exact event IDs, rule IDs, and MITRE ATT&CK techniques.
  - Recommended response: "Block Source IP".

---

### Step 7: Approved Containment Response & Real Enforcement
- **Action:** Click **"Approve Containment"** on the recommended IP block.
- **Verify Enforcement:**
  - In REDLAB, send any request from that IP to `/lab/*`.
  - Server immediately responds with **HTTP 403 Forbidden** (`{"detail": "source_ip_contained"}`).
- **Verify Safe Scope:**
  - Admin console on `/api/*` remains fully accessible; containment is scoped strictly to the application decoy surface.

---

### Step 8: Cryptographic Audit Hash Chain Verification
- **Action:** In Defense Center, navigate to **Audit Logs**.
- **Observe:**
  - All operator actions (login, scenario run, containment approval) are logged with a truncated `Record Hash`.
  - Click **"Verify Hash Chain"** button.
  - Button dynamically turns green: **"Chain Valid (N)"**.
- **API Check:**
  ```powershell
  curl http://127.0.0.1:8000/api/audit/verify -H "Cookie: sx_session=..."
  # Returns {"valid": true, "count": N, "head_hash": "...", "verified_at": "..."}
  ```
- **Talking Point:** Every audit entry is cryptographically linked to the previous record's SHA-256 hash under a concurrency lock. Any tampering or deletion breaks the chain.

---

### Step 9: Persistence Across Restart
- **Action:** Stop backend server, restart it, and refresh Defense Center.
- **Observe:**
  - All incidents, alerts, audit records, and containment actions remain intact in MongoDB.
  - `sentinel.admin` logs in with the exact same credentials.

