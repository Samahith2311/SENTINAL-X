# SENTINEL-X Requirements Traceability Matrix

> Seeded per SPEC §21 and updated through Phases 0, 1, 2, 3, 4, and 5. All core architectural tiers P0 and P1 are fully implemented and verified against automated test suites and live execution gates.

## 1. Primary Requirements (SPEC §21)

| Req # | Requirement Description | Phase | Implementing Artifacts | Test / Evidence | Status |
|---|---|---|---|---|---|
| 1 | Event ingestion including blocked requests | 1 | `backend/app/ingest.py`, `backend/app/lab.py` | `test_gate_limits_and_cors`, `test_fingerprint_grouping_and_counts`, real curl /lab/search | Verified |
| 2 | Detection rules aligned to scenario thresholds | 1 | `backend/app/rules.py`, `backend/app/scenarios.py` | `test_scenario_alignment` (all 16 scenarios pass), `test_det_*` threshold tests | Verified |
| 3 | Risk scoring | 2 | `backend/app/risk.py` | Deterministic factor engine, cap 100, levels, decay; test vectors a and b in `test_risk.py` | Verified |
| 4 | Incident correlation with persisted state | 2 | `backend/app/incidents.py` | Unique `(incident_id, rule_id)` alert dedupe, 5 separate totals, consolidated log | Verified |
| 5 | Containment with expiry and audit | 2 | `backend/app/response.py` | Proposal on high/critical, approval, 403 enforcement, verified_event_id, release/extend | Verified |
| 6 | Live dashboard with SSE and polling fallback | 2, 3 | `backend/app/realtime.py`, `defense-center/src/pages/Dashboard.jsx` | Real-time SSE stream, metrics cards, feed, live countdowns; vitest + live browser screenshots | Verified |
| 7 | Incident investigation (timeline, linked alerts, risk reasons, evidence, response history) | 2, 3 | `backend/app/api/incidents.py`, `defense-center/src/pages/IncidentDetail.jsx` | List, detail, paginated evidence, consolidated log, status patching, analyst notes | Verified |
| 8 | AI Analyst (database evidence, audited approvals) | 5 | `backend/app/analyst.py`, `defense-center/src/pages/AiAnalyst.jsx` | Strict citation validator against DB record IDs; audited approvals; verified in test_phase5 and live browser | Verified |
| 9 | Network page | 2, 3 | `backend/app/api/network.py`, `defense-center/src/pages/Network.jsx` | Aggregations over `events` collection (top sources, endpoints, methods, status codes) | Verified |
| 10 | Attack graph from real relationships | 5 | `backend/app/graph.py`, `defense-center/src/pages/AttackGraph.jsx` | Deterministic 4-column node/edge schema from stored records; SVG pan/zoom, live browser verified | Verified |
| 11 | Detection Rules page | 2, 3 | `backend/app/api/records.py`, `defense-center/src/pages/Rules.jsx` | `GET /api/rules` read-only metadata, parameters, MITRE techniques, 24h trigger counts | Verified |
| 12 | REDLAB browser-originated traffic | 1, 4 | `backend/app/scenarios.py`, `redlab/src/lib/runner.js` | 16 scenario plans executed from browser/runner; 100% precision vs detector; 0 alerts on controls | Verified |
| 13 | Mobile/LAN support, CORS, source IP | 0, 1, 4, 6 | `scripts/start.ps1`, `scripts/start.sh`, `backend/app/main.py` | Outermost CORS on 200/400/403/413/429/503 verified; REDLAB mobile bottom tab bar; LAN IP start scripts | Verified |
| 14 | Threat intelligence | 5 | `backend/app/intel.py`, `backend/app/data/threat_indicators.json`, `defense-center/src/pages/ThreatIntel.jsx` | Seeded lab indicators (markers, scanner UAs); matching without outbound lookups; admin CRUD | Verified |
| 15 | ATT&CK mapping | 5 | `backend/app/data/attack_techniques.json`, `defense-center/src/pages/MitreAttack.jsx` | Official STIX v20.0 bundle subset; evidence conditions; mapped coverage matrix | Verified |
| 16 | Reports | 2, 5, 6 | `backend/app/api/incidents.py`, `defense-center/src/pages/IncidentReportView.jsx` | Printable report route; JSON and Markdown export under 1MB cap; bounded evidence items | Verified |
| 17 | Authentication and session expiry | 2 | `backend/app/auth.py`, `backend/app/api/auth.py` | Argon2id, first-run setup-once, absolute & idle expiry with frozen clock, logout | Verified |
| 18 | RBAC | 2 | `backend/app/auth.py`, `backend/app/api/records.py` | Analyst vs Admin role permissions, user list forbidden to analyst | Verified |
| 19 | CSRF | 2 | `backend/app/auth.py`, `backend/app/api/` | Constant-time `X-CSRF-Token` header enforcement on POST/PATCH/DELETE | Verified |
| 20 | Audit logs | 2 | `backend/app/audit.py`, `defense-center/src/pages/AuditLogs.jsx` | Append-only audit writer, no delete/update route, preserved by Clear/Reset | Verified |
| 21 | Simulator safety enforced on the server | 1, 2, 4 | `backend/app/runs.py`, `backend/app/lab.py`, `redlab/src/lib/terminal.js` | Target validation, acknowledgement gate (428), run budget, cancel (409), injection rejection | Verified |
| 22 | Privacy and terms | 2, 6 | `legal/terms.md`, `legal/privacy.md`, `defense-center/src/pages/LegalPage.jsx`, `redlab/src/pages/LegalPage.jsx` | Public `GET /api/legal/{terms\|privacy}` with configured operator placeholders and local markdown rendering | Verified |
| 23 | Automated tests | 0-7 | `backend/tests/`, `defense-center/src/__tests__/`, `redlab/src/__tests__/`, `scripts/high_volume_test.py` | 91/91 backend pytest passed; 9/9 defense-center vitest passed; 8/8 redlab vitest passed; 2,000-req stress test passed; 108/108 total tests passing | Verified |
| 24 | Documentation | 6, 7 | `docs/` (`ARCHITECTURE.md`, `DETECTION-RULES.md`, `TESTING.md`, `MOBILE-LAB-SETUP.md`, `DEMO-GUIDE.md`, `DATA-INVENTORY.md`, `LEGAL-NOTES.md`, `BASELINE.md`, `TRACEABILITY.md`), `README.md` | All 10 documents written with real technical detail; zero stubs; verified docs honesty | Verified |

## 2. Specification Structural Groups (SPEC §0–§20)

| Section | Group Title | Primary Target Files | Status |
|---|---|---|---|
| §0 | Precedence, scope and priorities | `docs/SPEC.md`, `docs/BASELINE.md` | Verified |
| §1 | Stack (fixed) | `backend/requirements.txt`, `package.json` | Verified |
| §2 | Repository layout | Directory structure | Verified |
| §3 | Processes, ports, API surfaces, CORS, source IP | `backend/app/main.py`, `scripts/start.ps1` | Verified |
| §4 | Configuration | `backend/app/config.py` | Verified |
| §5 | MongoDB datastore | `backend/app/database.py` | Verified |
| §6 | Ingestion pipeline | `backend/app/ingest.py` | Verified |
| §7 | Detection rules | `backend/app/rules.py` | Verified |
| §8 | Risk engine | `backend/app/risk.py` | Verified |
| §9 | Alerts, incidents, one incident / one log | `backend/app/incidents.py` | Verified |
| §10 | Response, runs, Clear / Reset | `backend/app/runs.py`, `backend/app/response.py`, `backend/app/labctl.py` | Verified |
| §11 | Authentication, authorisation, security | `backend/app/auth.py`, `backend/app/api/auth.py`, `SecurityHeadersMiddleware` | Verified |
| §12 | Real-time SSE | `backend/app/realtime.py` | Verified |
| §13 | API contract | `backend/app/main.py`, `backend/app/api/` | Verified (All Admin, Lab & REDLAB routes) |
| §14 | Defense Center UI | `defense-center/src/` | Verified (Full SOC console + Intel pages) |
| §15 | REDLAB simulator UI | `backend/app/scenarios.py`, `redlab/src/` | Verified (16 scenarios, terminal, runner, mobile shell) |
| §16 | Intelligence (ATT&CK, threat intel, graph, analyst) | `backend/app/intel.py`, `analyst.py`, `graph.py` | Verified |
| §17 | Reports, retention, legal | `backend/app/api/incidents.py`, `scripts/purge.py`, `docs/DATA-INVENTORY.md`, `legal/` | Verified |
| §18 | Testing and quality gates | `backend/tests/`, frontend test suites, `high_volume_test.py`, `security_audit.py` | Verified (108/108 tests passing across stack) |
| §19 | Documents | `docs/` suite, `README.md` | Verified |
| §20 | Pitfall checklist | Architecture & validation checks (16/16 pitfalls verified) | Verified |
