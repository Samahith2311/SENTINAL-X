# SENTINEL-X Current State & Source Baseline Audit

**Project:** SENTINEL-X SOC Operations & Threat Telemetry Monitoring System  
**Audit Date:** 2026-11-06  
**Auditor:** Lead Full-Stack, AppSec & QA Engineer  
**Audit Mode:** Source-Grounded Baseline (Phase 1, No Code Modifications)  
**Execution Verification:** Python 3.14.0 (Windows), Node 20+, MongoDB 6.0+ (`sentinel_x`)  
**Test Baseline:** 108 tests executed: 91 Pytest passed (83.6s), 9 Defense Center Vitest passed, 8 REDLAB Vitest passed (0 failures).

---

## 1. Runtime Data-Flow Architecture

```mermaid
flowchart TD
    subgraph Range["Attack Generation & Range (Port 9000)"]
        RL_UI["REDLAB Terminal / Runner UI"]
        EXT_DEV["LAN Mobile / Secondary Laptop"]
    end

    subgraph Edge["Boundary & Ingress (Port 8000)"]
        CORS["CORSMiddleware\n(Outermost Origin Check)"]
        SEC_HDR["SecurityHeadersMiddleware\n(CSP, NoSniff, FrameOptions)"]
        ORIG_GD["OriginGuardMiddleware\n(/api Same-Origin Enforcement)"]
        GATE["GateMiddleware\n(Body/Path Caps, Kill-Switch, Rate/Block Check)"]
    end

    subgraph Decoys["Inert Decoy Services (/lab/*)"]
        DEC_AUTH["/lab/login\n(Auth Decoy, Zero Plaintext Storage)"]
        DEC_SEARCH["/lab/search\n(Query & Injection Decoy)"]
        DEC_API["/lab/api/items\n(BOLA / Enumeration Decoy)"]
        DEC_CATCH["/lab/{path}\n(Recon / 404 Decoy)"]
    end

    subgraph Pipeline["Ingestion & Pure Rule Engine"]
        INGEST["Ingest Pipeline & Normalizer\n(Excerpting, Hashing, Normalization)"]
        RULES["Pure Detection Engine (7 Rule Families)\n(DET-AUTH, RECON, INJ, RATE, UA, API, MULTI)"]
        RISK["Additive Risk Engine [0, 100]\n(Factor-based + Half-life Decay)"]
        CORR["Campaign Correlation Engine\n(10-Minute Grouping Window)"]
    end

    subgraph Data["MongoDB Operational Datastore (sentinel_x)"]
        M_EVT[("events")]
        M_ALT[("alerts")]
        M_INC[("incidents")]
        M_RUN[("lab_runs")]
        M_BLK[("blocked_sources")]
        M_AUD[("audit_logs")]
    end

    subgraph Stream["Realtime & Operations Console (Port 8000)"]
        SSE["SSE Broadcaster\n(/api/stream)"]
        DC_UI["Defence Center React Console\n(Dashboard, Triage, Incidents, Graph)"]
    end

    RL_UI -->|Direct HTTP Traffic| CORS
    EXT_DEV -->|Direct LAN Traffic| CORS
    CORS --> SEC_HDR --> ORIG_GD --> GATE
    GATE -->|Blocked: 403 / Throttled: 429| RL_UI
    GATE -->|Forward to Decoys| DEC_AUTH & DEC_SEARCH & DEC_API & DEC_CATCH
    DEC_AUTH & DEC_SEARCH & DEC_API & DEC_CATCH --> INGEST
    INGEST --> M_EVT
    INGEST --> RULES
    RULES -->|Alert Generation| M_ALT
    M_ALT --> RISK --> CORR
    CORR --> M_INC
    CORR --> SSE
    SSE -->|SSE Events| DC_UI
    DC_UI -->|REST Operations| ORIG_GD
```

---

## 2. Complete Route-to-Component Integration Matrix

| HTTP Method | Route Path | Request Schema | Response Schema | Collections Touched | Auth Role | Frontend Caller & Location | Observed Status & Audit Notes |
|---|---|---|---|---|---|---|---|
| **GET** | `/api/health` | None | `{"api":"ok", "mongo":"ok"\|"down", "time": str}` | MongoDB ping | None (Public) | `TopBar.jsx`, `StatusStrip.jsx` | **Working.** Truthful DB ping. |
| **GET** | `/api/auth/state` | None | `{"setup_complete": bool}` | `settings`, `users` | None (Public) | `defense-center/src/lib/api.js` | **Working.** Returns true if admin setup done. |
| **POST** | `/api/auth/setup` | `SetupPayload` (user, pwd, accept_terms) | `{"status":"ok", "csrf_token": str}` + cookie | `users`, `assets`, `settings`, `sessions`, `audit_logs` | None (Public First-Run) | `FirstRunSetup.jsx` | **Working.** Atomic Argon2id hashing. Needs reserved admin protection. |
| **POST** | `/api/auth/login` | `LoginPayload` (user, pwd) | `{"status":"ok", "csrf_token": str}` + cookie | `users`, `sessions`, `audit_logs` | None (Public) | `LoginModal.jsx` | **Working.** Argon2id verify, session cookie issued. |
| **POST** | `/api/auth/logout` | None | `{"status":"logged_out"}` | `sessions`, `audit_logs` | Session Authenticated | `TopBar.jsx` | **Working.** Session deleted from DB and cookie cleared. |
| **GET** | `/api/auth/me` | None | `UserPublic` (username, role, created_at) | `sessions`, `users` | Session Authenticated | `useAuth.js` | **Working.** Validates current session. |
| **GET** | `/api/dashboard` | Query: `time_range` (15m, 1h, 24h, 7d) | `DashboardData` (kpis, volume, risk_trend, top_rules, containment, live_feed) | `events`, `alerts`, `incidents`, `blocked_sources`, `settings` | Analyst / Admin | `Dashboard.jsx` | **DEFECT #1 & #2.** Risk trend bucket lower-bound missing (cumulative); contract mismatch `incidents` vs `count`. |
| **GET** | `/api/events` | Query: `limit`, `skip`, `source_ip`, `severity` | `PaginatedEvents` | `events` | Analyst / Admin | `Events.jsx` | **Working.** Filtered and sorted event table. |
| **GET** | `/api/network/summary` | Query: `window` | `NetworkSummary` (nodes, connections, bandwidth) | `events` | Analyst / Admin | `Network.jsx` | **Working.** Aggregates unique client IPs. |
| **GET** | `/api/alerts` | Query: `incident_id`, `rule_id`, `limit` | List of alerts | `alerts` | Analyst / Admin | `Alerts.jsx` | **Working.** Rule attribution verified. |
| **PATCH** | `/api/alerts/{id}` | Status payload | Updated alert | `alerts`, `audit_logs` | Analyst / Admin | `Alerts.jsx` | **Working.** Status transition audited. |
| **GET** | `/api/incidents` | Query: `status`, `severity`, `limit` | List of incidents | `incidents` | Analyst / Admin | `Incidents.jsx` | **Working.** Triage queue sorted by risk. |
| **GET** | `/api/incidents/{id}` | None | Incident detail document | `incidents` | Analyst / Admin | `IncidentDetail.jsx` | **Working.** Full timeline and metadata. |
| **GET** | `/api/incidents/{id}/events` | Query: `limit` | Associated events | `events` | Analyst / Admin | `IncidentDetail.jsx` | **Working.** Events correlated to incident. |
| **GET** | `/api/incidents/{id}/log` | None | Operator action notes/logs | `incident_logs` | Analyst / Admin | `IncidentDetail.jsx` | **Working.** Chronological notes log. |
| **PATCH** | `/api/incidents/{id}` | Status update (`investigating`, `closed`, etc.) | Updated incident | `incidents`, `audit_logs` | Analyst / Admin | `IncidentDetail.jsx` | **Working.** State transitions audited. |
| **POST** | `/api/incidents/{id}/notes` | Note text | Created log entry | `incident_logs`, `audit_logs` | Analyst / Admin | `IncidentDetail.jsx` | **Working.** Append-only operator notes. |
| **GET** | `/api/incidents/{id}/report` | None | Incident PDF/Markdown dossier payload | `incidents`, `alerts`, `events`, `incident_logs` | Analyst / Admin | `IncidentReportView.jsx` | **Working.** Grounded dossier generation. |
| **GET** | `/api/response/actions` | Query: `status`, `limit` | List of response actions | `response_actions` | Analyst / Admin | `Response.jsx` | **Working.** Human-in-the-loop proposals. |
| **POST** | `/api/response/actions` | Action proposal (ip, kind, duration, reason) | Created action | `response_actions`, `audit_logs` | Analyst / Admin | `IncidentDetail.jsx`, `Response.jsx` | **Working.** Requires explicit approval. |
| **POST** | `/api/response/actions/{id}/approve` | None | Enforced action | `response_actions`, `blocked_sources`, `audit_logs` | Admin Only | `Response.jsx` | **Working.** Applies HTTP 403/429 containment. |
| **POST** | `/api/response/actions/{id}/reject` | None | Rejected action | `response_actions`, `audit_logs` | Admin Only | `Response.jsx` | **Working.** Rejection audited. |
| **GET** | `/api/response/blocks` | None | List of active IP blocks | `blocked_sources` | Analyst / Admin | `Response.jsx`, `Dashboard.jsx` | **Working.** Live containment table. |
| **POST** | `/api/response/blocks/{ip}/release` | None | Release confirmation | `blocked_sources`, `audit_logs` | Admin Only | `Response.jsx` | **Working.** Early manual uncontainment. |
| **POST** | `/api/response/blocks/{ip}/extend` | Duration extension | Updated block | `blocked_sources`, `audit_logs` | Admin Only | `Response.jsx` | **Working.** Extends TTL. |
| **GET** | `/api/assets` | None | List of monitored assets | `assets` | Analyst / Admin | `Assets.jsx` | **Working.** Asset directory. |
| **POST** | `/api/assets` | Asset payload | Created asset | `assets`, `audit_logs` | Admin Only | `Assets.jsx` | **Working.** Criticality and address tracked. |
| **PATCH** | `/api/assets/{id}` | Asset update | Updated asset | `assets`, `audit_logs` | Admin Only | `Assets.jsx` | **Working.** Audited asset modifications. |
| **DELETE** | `/api/assets/{id}` | None | Deletion confirmation | `assets`, `incidents`, `audit_logs` | Admin Only | `Assets.jsx` | **Working.** Prevents deletion if referenced by open incidents. |
| **GET** | `/api/users` | None | List of user accounts | `users` | Admin Only | `Users.jsx` | **Working.** Role and status displayed. |
| **POST** | `/api/users` | User creation payload | Created user | `users`, `audit_logs` | Admin Only | `Users.jsx` | **Working.** Argon2id hashed. Needs reserved admin protection. |
| **PATCH** | `/api/users/{username}` | Role / active / password update | Updated user | `users`, `sessions`, `audit_logs` | Admin Only | `Users.jsx` | **Working.** Password update revokes existing sessions. Needs protection against demoting/disabling `sentinel.admin`. |
| **GET** | `/api/audit` | Query: `limit`, `skip`, `action`, `actor` | Paginated audit logs | `audit_logs` | Admin Only | `AuditLogs.jsx` | **DEFECT #7.** Stored records lack SHA-256 hash chaining. |
| **GET** | `/api/rules` | None | List of 7 rule family descriptors | In-memory / pure rule definitions | Analyst / Admin | `Rules.jsx` | **Working.** Explainable pure rule definitions. |
| **GET** | `/api/settings` | None | System runtime settings | `settings` | Analyst / Admin | `Settings.jsx` | **Working.** Thresholds and windows. |
| **GET** | `/api/legal/{doc}` | None | Legal / terms Markdown | Filesystem (`legal/*.md`) | Public | `LegalPage.jsx` | **Working.** Terms of service & ethical lab boundaries. |
| **GET** | `/api/lab-control/state` | None | Lab kill switch & reset state | `settings` | Analyst / Admin | `Settings.jsx`, `Response.jsx` | **Working.** Lab enabled flag. |
| **POST** | `/api/lab-control/stop` | None | State confirmation | `settings`, `audit_logs` | Admin Only | `Settings.jsx` | **Working.** Immediate decoy kill-switch. |
| **POST** | `/api/lab-control/start` | None | State confirmation | `settings`, `audit_logs` | Admin Only | `Settings.jsx` | **Working.** Restores decoy surface. |
| **GET** | `/api/lab-control/allowlist` | None | CIDR / IP allowlist | `settings` | Analyst / Admin | `Settings.jsx` | **Working.** Excludes IPs from containment. |
| **PUT** | `/api/lab-control/allowlist` | CIDR list | Updated allowlist | `settings`, `audit_logs` | Admin Only | `Settings.jsx` | **Working.** Validates CIDR formats. |
| **POST** | `/api/lab-control/clear` | Clear options (events, alerts, etc.) | Deleted counts | All telemetry collections, `audit_logs` | Admin Only | `Settings.jsx` | **Working.** Scoped reset preserving users & audit logs. |
| **GET** | `/api/stream` | Header: `Accept: text/event-stream` | SSE event stream | In-memory pub/sub | Analyst / Admin | `useStream.js` | **Working.** Real-time push updates. |
| **GET** | `/api/attack/techniques` | None | STIX MITRE ATT&CK techniques | `data/mitre_attack_enterprise_v15.json` | Analyst / Admin | `MitreAttack.jsx` | **Working.** Offline MITRE matrix. |
| **GET** | `/api/attack/coverage` | None | Mapped active techniques | `incidents`, `alerts` | Analyst / Admin | `MitreAttack.jsx` | **Working.** Real-time coverage calculation. |
| **GET** | `/api/threat-intel` | None | Threat indicator feeds | `threat_indicators` | Analyst / Admin | `ThreatIntel.jsx` | **Working.** Offline indicator repository. |
| **POST** | `/api/threat-intel` | Indicator payload | Created indicator | `threat_indicators`, `audit_logs` | Analyst / Admin | `ThreatIntel.jsx` | **Working.** IOC entry creation. |
| **GET** | `/api/graph` | Query: `time_range` | Nodes and edges JSON | `incidents`, `alerts`, `events`, `assets` | Analyst / Admin | `AttackGraph.jsx` | **Working.** Deterministic SVG attack graph. |
| **POST** | `/api/analyst/investigate` | `{"incident_id": str}` | Structured evidence findings & citations | `incidents`, `alerts`, `events`, `assets` | Analyst / Admin | `AiAnalyst.jsx` | **DEFECT #8.** Deterministic evidence engine mislabelled as "AI Analyst" in UI. |
| **GET** | `/redlab/api/scenarios` | None | Scenario catalog (16 scenarios) | `scenarios.py` | None (Private LAN) | `ScenarioLibrary.jsx`, `ScenarioDetail.jsx` | **DEFECT #4.** Missing `is_control` attribute on negative controls. |
| **POST** | `/redlab/api/runs` | Scenario ID & execution parameters | Created run state | `lab_runs` | None (Private LAN) | `ScenarioDetail.jsx`, `TerminalPage.jsx` | **Working.** Server-authoritative state machine. |
| **GET** | `/redlab/api/runs` | Query: `limit`, `skip` | Run history | `lab_runs` | None (Private LAN) | `RunHistory.jsx` | **Working.** Complete run executions. |
| **GET** | `/redlab/api/runs/{id}` | None | Detailed run metrics & events | `lab_runs` | None (Private LAN) | `ScenarioDetail.jsx` | **Working.** Observed signals and reconciliation. |
| **PATCH** | `/redlab/api/runs/{id}` | Progress updates | Updated run | `lab_runs` | None (Private LAN) | `runner.js` | **Working.** Real-time client progress sync. |
| **POST** | `/redlab/api/runs/{id}/cancel` | None | Cancelled run state | `lab_runs` | None (Private LAN) | `runner.js`, `TerminalPage.jsx` | **Working.** Safe execution abort. |

---

## 3. Confirmed Defects and Deficiencies Summary

1. **Dashboard Cumulative Bucketing (`backend/app/api/dashboard.py` lines 158-164):**  
   Risk trend filters incidents only with `last_seen <= b_end` without lower bound `last_seen >= b_start`.
2. **Dashboard Contract Mismatch (`defense-center/src/pages/Dashboard.jsx` line 74):**  
   Frontend checks `r.count > 0` while backend returns `r["incidents"]`.
3. **Hardcoded UI Status Copy (`Sidebar.jsx` & `TopBar.jsx`):**  
   TopBar displays static `<span className="font-mono text-[11px]">API: OK</span>` without inspecting stream/API health; Sidebar displays static `Production v2.0` / `Active`.
4. **REDLAB Scenario Metadata Omission (`backend/app/scenarios.py`):**  
   Negative control scenarios (`auth-below-threshold`, `recon-below-threshold`, `request-below-threshold`, `api-below-threshold`) have `is_control: None`, causing REDLAB to present them as "ATTACK" with "Alert Expected".
5. **REDLAB Hardcoded Backend URL (`redlab/src/lib/api.js` line 6 & `Shell.jsx` line 9):**  
   Hardcodes `http://${host}:8000`, breaking custom ports and HTTPS setups.
6. **REDLAB Fabricated Loopback Fallback (`redlab/src/components/StatusStrip.jsx` line 21):**  
   Falls back to `"127.0.0.1"` when `whoami` fails or returns empty.
7. **Audit Log Cryptographic Hash Chain Gap (`backend/app/audit.py`):**  
   Audit records are inserted as plain documents without SHA-256 previous-record chaining.
8. **Analyst Terminology Misrepresentation (`backend/app/analyst.py` & `AiAnalyst.jsx`):**  
   Deterministic evidence correlation engine is presented in UI as generative "AI Analyst".
9. **Missing Idempotent Reserved Administrator Script:**  
   Codebase lacks `backend/app/bootstrap_admin.py` for headless bootstrap of `sentinel.admin` via `SENTINEL_BOOTSTRAP_ADMIN_PASSWORD`.

