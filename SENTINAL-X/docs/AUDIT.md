# Sentinel-X Live Lab — Comprehensive Codebase Audit (M0)

**Date:** 2026-10-05  
**Auditor:** Sentinel-X Senior Engineering Team  
**Scope:** Complete repository inspection (`c:\Anit\MINI PROJECT V1\SENTINAL-X`) against Master Prompt Specification.  
**Baseline Commit:** `4ade198` ("try1")

---

## 1. Executive Summary

A comprehensive inspection of the Sentinel-X Live Lab codebase reveals a functional initial prototype skeleton with critical architectural and operational gaps. The core FastAPI + SQLite backend exists, but key requirements from the Master Specification are either missing, partially implemented, or architecturally misaligned.

Most critically:
1. **Phone Traffic Generation Architecture:** REDLAB currently triggers attack traffic via a backend Python `requests` runner (`simulator/runner.py`), causing the server/laptop IP to appear as the attack source rather than the real phone browser.
2. **In-Memory Volatility:** Correlation campaigns and multi-stage tracking rely on transient in-memory dictionaries (`_active_campaigns`, `_fired_rules`, `_source_windows`) instead of the authoritative database.
3. **Security & Auth Gaps:** Session expiration is not checked, CSRF tokens are generated but never validated, and RBAC permissions are not enforced across router endpoints.
4. **Missing Capabilities:** Attack Graph, Network Event telemetry, Detection Rules UI/API, offline ATT&CK and Threat Intel datasets, Legal/Privacy workflow, and data retention are incomplete or absent.
5. **Testing & Hygiene:** The test suite is empty (0 tests). The repository lacks `.gitignore`, and runtime artifacts (`.env`, `sentinel_x.db`, `__pycache__`) were present.

---

## 2. Component-by-Component Audit

### 2.1 Architecture & Phone Traffic (REDLAB)
- **Current State:** The REDLAB frontend (`frontend/redlab/index.html`) calls `POST /api/run` on the REDLAB backend (`backend/redlab_server.py`), which launches `SimulationRunner.execute_scenario(...)` using Python `requests`.
- **Defect:** This sends traffic from `127.0.0.1` or the server LAN IP to the Defense Center. The phone's actual peer IP is never observed by the socket peer on `/lab/*`.
- **Required Fix:** Move request dispatching directly into the phone browser via JavaScript `fetch()`. The REDLAB backend should only supply scenario definitions, target validation, run metadata, and history. Every browser request must carry `X-Lab-Run-Id`, `X-Lab-Scenario`, `X-Lab-Step`, and `X-Lab-Simulated-UA`.

### 2.2 Target Safety & CORS
- **Current State:** `is_safe_target_url` allows loopback and private networks. `main.py` adds `CORSMiddleware` with `settings.redlab_origins` (defaulting to `http://localhost:9000`).
- **Defect:** Accessing REDLAB on a mobile device over LAN (e.g. `http://192.168.1.50:9000`) and sending requests to Defense Center (`http://192.168.1.50:8000`) fails CORS preflight because the LAN origin is not included in `redlab_origins` by default.
- **Required Fix:** Dynamically allow configured origins and local/LAN REDLAB origin patterns, ensure explicit headers (`X-Lab-Run-Id`, `X-Lab-Scenario`, `X-Lab-Step`, `X-Lab-Simulated-UA`), test preflight and origin rejection, and restrict non-lab endpoints from wildcard access.

### 2.3 Scenario Thresholds & Safety Controls
- **Current State:** `rate_abuse_dos` is hardcoded to 12 requests in `simulator/scenarios.py`, while `settings.rate_abuse_requests` defaults to 20.
- **Defect:** The rate abuse scenario never triggers its own detection rule because 12 < 20.
- **Required Fix:** Dynamically compute scenario step counts from settings so they always exceed detection thresholds while respecting `MAX_EVENTS_PER_RUN`. Implement server-side safety controls: max concurrency, max duration, cooldown, kill switch/stop.

### 2.4 Ingestion & Blocked Event Handling
- **Current State:** `services/ingest.py` checks `BlockedSource.is_active == True`. If blocked, it immediately returns `{"blocked": True}` without saving an `Event` record.
- **Defect:** Violates Rule 7: Blocked events must be recorded to preserve the security trail (source IP, endpoint, action="blocked", status=403/429, rule, timestamp).
- **Expiry Defect:** `ingest.py` does not verify if `blocked.expires_at <= now` at request time. Expired blocks remain active until manual cleanup.
- **Latency Defect:** Detection latency measured arbitrary `datetime.now()` calls in memory before persistence rather than measuring ingest receipt timestamp to DB commit timestamp.

### 2.5 Detection Rules & Multi-Stage State
- **Current State:** 7 rules implemented in `detection/rules.py`. `check_multistage` checks `_fired_rules`.
- **Defect:** `_fired_rules` in `ingest.py` has no timestamps, so old rules never expire from the correlation window. State is lost on server restart.
- **Required Fix:** Windowed database query for alerts from `source_ip` within `CORRELATION_WINDOW_SECONDS`.

### 2.6 Correlation Engine
- **Current State:** `_active_campaigns` in `services/correlation.py` is an in-memory dictionary mapping `source_ip -> (campaign_id, last_ts)`.
- **Defect:** Violates Rule 9: Server restart destroys campaign continuity. Detections outside the window must spawn a new campaign.
- **Required Fix:** Database-authoritative correlation: query the database for active/open incidents for `source_ip` within the correlation window.

### 2.7 Risk Engine
- **Current State:** `services/risk_engine.py` implements additive factors capped at 100 with explainable breakdown.
- **Status:** Good foundation. Needs exact test cases verifying weights, repeat bonuses, TI match bonuses, and multi-stage bonuses matching settings.

### 2.8 Authentication, CSRF & RBAC
- **Current State:** `services/auth.py` hashes passwords with Argon2id. `routers/auth.py` provides login/setup/logout.
- **Defects:**
  - Session tokens stored in in-memory dict with no expiration timestamp check.
  - CSRF cookie set on login, but never verified on any state-changing endpoint.
  - No RBAC enforcement on router endpoints (`routers/response.py`, `routers/settings_router.py`, `routers/users.py`, `routers/ai_analyst.py`).
  - No terms acceptance check prior to first-run admin creation.

### 2.9 Real-Time Events (SSE) & Fallback
- **Current State:** `backend/routers/stream.py` yields named events (`event`, `alert`, `incident`, `containment`).
- **Defect:** `frontend/defense/static/js/app.js` only sets `sseSource.onmessage`, ignoring all named events. Polling fallback is not implemented in the frontend.

### 2.10 Network Telemetry (`network_events`)
- **Current State:** Model `NetworkEvent` exists in `models/tables.py`.
- **Defect:** It is never instantiated or populated during request ingestion. No Network page exists in the UI.

### 2.11 Missing UI Pages & Endpoints
- **Network Page:** Missing.
- **Attack Graph:** Missing (needs real graph from stored entities: source, incident, alert, asset, event).
- **Detection Rules Page:** Missing (needs display of all rules, thresholds, rationale, ATT&CK mapping).
- **Incident Investigation Details:** Incomplete (lacks raw events, timeline, TI matches, response actions, audit records, printable report).

### 2.12 ATT&CK & Threat Intelligence Datasets
- **Current State:** `data/attack/` and `data/threat_intel/` directories are empty.
- **Defect:** No local ATT&CK dataset file exists. No local threat indicators file exists.
- **Required Fix:** Vendor official ATT&CK Enterprise subset JSON locally. Provide local threat intelligence indicator file (`indicators.json`) with IP, domain, URL, hash, and CVE types. Support optional on-demand CISA KEV caching.

### 2.13 AI Analyst
- **Current State:** `backend/routers/ai_analyst.py` defines `POST /api/ai-analyst/analyse`.
- **Defect:** Frontend `app.js` calls `POST /api/ai-analyst/investigate/{id}` and `POST /api/ai-analyst/approve/{id}/{idx}`. Route mismatch causes 404 errors. Human approval flow and action execution must be completed and audit-logged.

### 2.14 Data Privacy & Legal Lifecycle
- **Current State:** `legal/` is empty. No `/terms` or `/privacy` endpoints.
- **Defect:** No data retention policy purge, export, or deletion endpoints. No terms acceptance tracking in REDLAB or Defense Center.

### 2.15 Testing & Project Hygiene
- **Current State:** `tests/` contains only `__init__.py`.
- **Defect:** 0 tests exist. Master Prompt requires 15 test files covering all modules and an end-to-end campaign verification.
- **Hygiene Defect:** No `.gitignore`. Secrets in `.env`, runtime DB `data/sentinel_x.db`, and `__pycache__` tracked.

---

## 3. Milestone Execution Roadmap

| Milestone | Scope | Target Outcomes |
|---|---|---|
| **M0** | Audit & Baseline Verification | Comprehensive `AUDIT.md`, `TRACEABILITY.md`, baseline assessment. |
| **M1** | Environment, Config, CORS, Startup & Git Hygiene | Add `.gitignore`, clean secrets/caches, fix CORS for LAN/phone, verify startup scripts, LAN IP detection. |
| **M2** | Ingestion Pipeline & Telemetry | Fix `/lab/*` ingestion, real socket peer IP, XFF validation, preserve telemetry on blocked requests, populate `network_events`, real latency measurement. |
| **M3** | Detection, Correlation, Risk & Containment | Database-authoritative correlation, windowed multi-stage state, dynamic scenario thresholds, request-time block expiry, explainable risk engine with tests. |
| **M4** | Real-Time SSE, Polling Fallback & Dashboard | Frontend named event listeners for SSE, automated short-polling fallback, live connection status, real dashboard metrics. |
| **M5** | REDLAB Browser-Origin Engine & Mobile UI | Client-side `fetch()` execution directly from browser/phone, mobile responsive layout (<600px, 48px touch targets), safety controls (concurrency, cooldown, kill switch), terms acceptance. |
| **M6** | ATT&CK, Threat Intel, Attack Graph, Network & Rules Pages | Vendored ATT&CK dataset, offline TI provider + CISA KEV cache, real dynamic attack graph, Network page, Detection Rules page. |
| **M7** | Evidence-First AI Analyst & Human Approval | Fix route mismatch, evidence/interpretation separation citing real record IDs, human action approval with audit logging. |
| **M8** | Legal, Privacy, Retention, Docs & Full Test Suite | Terms and Privacy markdown and routes, data retention purge/export/delete, 15 automated test suites, end-to-end test, full documentation suite. |
