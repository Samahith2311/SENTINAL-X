# SENTINEL-X Current Bug & Defect Register

**Audit Date:** 2026-11-06  
**Auditor:** Lead Full-Stack & AppSec Engineer  
**Status:** Baseline Established (Phase 1 Audit)  
**Classification Rules:** All defects verified against current source code and execution. Historical bugs preserved for traceability.

---

## 1. Active Defects Identified in Current Source (Prioritized for P0–P3 Fixes)

| Defect ID | Priority / Severity | Component & Exact Location | Defect Description | Root Cause | Proposed Smallest Correct Fix | Verification Strategy | Status |
|---|---|---|---|---|---|---|---|
| **DEF-01** | **P2 / High** | `backend/app/api/dashboard.py` L161-168 | **Dashboard Risk Trend Cumulative Bucket Bug.** Incident risk points accumulate across all time buckets rather than showing interval activity. | `inc["last_seen"] <= b_end` filtered only upper bound without `b_start <= inc["last_seen"]`. | Changed to discrete interval `[b_start, b_end)` with final bucket closed `[b_start, b_end]`. | Verified in `backend/tests/test_phase4_repairs.py::test_risk_trend_interval_bucketing_def01` (2 discrete attributions vs cumulative). | **FIXED** |
| **DEF-02** | **P2 / Medium** | `defense-center/src/pages/Dashboard.jsx` L74 | **Dashboard Contract Mismatch on `hasRiskTrend`.** Empty state logic checked `r.count > 0` which was undefined. | Backend returns key `"incidents"` (`r["incidents"]`), but frontend checked `r.count`. | Aligned contract: updated frontend to check `(r.incidents || 0) > 0 || (r.count || 0) > 0`. | Verified in defense-center vitest & production build. | **FIXED** |
| **DEF-03** | **P2 / Medium** | `defense-center/src/components/layout/TopBar.jsx` & `Sidebar.jsx` | **Hardcoded False Status Copy.** TopBar hardcoded `API: OK`; Sidebar hardcoded `Production v2.0 / Active`. | Static JSX text rendered without checking real `/api/health` response or deployment settings. | Derived status dynamically via `api.getHealth()` (`API: OK / DOWN`) and updated footer to truthful `Local Lab / Active`. | Verified in defense-center vitest & production build. | **FIXED** |
| **DEF-04** | **P2 / High** | `backend/app/scenarios.py` & `redlab/src/pages/ScenarioLibrary.jsx` | **REDLAB Control Classification Mismatch.** Negative controls (`auth-below-threshold`, etc.) lacked `is_control: True`. | Negative control scenarios omitted `is_control: True` and `expected_signal` in `SCENARIOS` catalog, defaulting to `Attack`. | Added `"is_control": True` and `"expected_signal": "No alert expected"` to control scenarios; normalized all 16 scenarios. | Verified in `backend/tests/test_phase4_repairs.py::test_scenario_classification_and_signals`. | **FIXED** |
| **DEF-05** | **P2 / Medium** | `redlab/src/lib/api.js` & `redlab/src/components/layout/Shell.jsx` | **REDLAB Hardcoded Backend Host & Port.** Redlab assumed `http://${host}:8000`. | Hardcoded port 8000 broke reverse proxy, custom ports, and HTTPS deployments. | Used runtime window protocol/port, global override `__SENTINEL_API_BASE__`, and relative same-host mapping. | Verified in redlab vitest & production build. | **FIXED** |
| **DEF-06** | **P2 / Low** | `redlab/src/components/StatusStrip.jsx`, `TerminalPage.jsx`, `RunHistory.jsx` | **Fabricated Loopback IP Fallback.** Displayed `127.0.0.1` when source IP was unresolved. | Fallback expression `w.source_ip \|\| "127.0.0.1"` invented a loopback IP. | Changed fallback to truthful `"Unknown / Not resolved"`. | Verified in redlab vitest (`terminal_and_runner.test.js`) & production build. | **FIXED** |
| **DEF-07** | **P3 / High** | `backend/app/audit.py` & `backend/app/api/records.py` | **Audit Cryptographic Hash Chain Gap.** Audit records lacked SHA-256 previous-record chaining. | `log_audit_event()` performed single `insert_one(doc)` without computing `previous_hash` or `record_hash`. | Implemented thread-safe SHA-256 canonical hash chain (`previous_hash` + `record_hash`) and `/api/audit/verify` verification endpoint with frontend status button. | Verified in `backend/tests/test_audit_hash_chain.py` (5 tests passing: genesis, sequential chaining, tampering detection, deletion detection, API route). | **FIXED** |
| **DEF-08** | **P3 / Medium** | `defense-center/src/pages/AiAnalyst.jsx` & `Sidebar.jsx` | **Analyst Misrepresentation as Generative AI.** Presented as "AI Analyst" despite being deterministic evidence correlation. | UI headings and routes claimed "AI Analyst" without active LLM backing. | Relabelled UI as "Evidence Analyst" across sidebar and workbench, explicitly stating deterministic correlation mode without external LLM. | Verified in UI build and routing checks. | **FIXED** |
| **DEF-09** | **P0 / Critical** | `backend/app/bootstrap_admin.py` | **Headless Reserved Administrator Bootstrap.** Implemented idempotent headless bootstrap for `sentinel.admin` reading `SENTINEL_BOOTSTRAP_ADMIN_PASSWORD` (min 16 chars). | N/A (Implemented) | Created `backend/app/bootstrap_admin.py` with atomic upsert, role admin, active, is_reserved=True. | Tested via `test_reserved_admin.py` (idempotence, non-overwrite, login, exit code 0). | **FIXED** |
| **DEF-10** | **P1 / High** | `backend/app/api/records.py` (Users API) | **Immutability Protection for Reserved Admin.** Server-side check preventing demotion, deactivation, or deletion of `is_reserved` user accounts. | N/A (Implemented) | Added 403 Forbidden checks on PATCH role/active and DELETE user when `target_user.get("is_reserved")` is True. | Tested via `test_reserved_admin.py::test_reserved_admin_protection_against_demotion_and_deactivation`. | **FIXED** |

---

## 2. Historical Defects Register (Retained from Improvement Pack Audits)

| Historical ID | Summary | Code Reference | Verified State in Current Baseline |
|---|---|---|---|
| **BUG-001** | Runner doesn't send completion state | `redlab/src/lib/runner.js` | **FIXED.** Tested in `test_phase2.py::test_bug_001_and_017_run_lifecycle_and_details`. |
| **BUG-002** | Incident created for every request | `backend/app/ingest.py` | **FIXED.** Tested in `test_phase2.py::test_bug_002_incident_creation_only_on_finding`. |
| **BUG-003** | `timezone` NameError on naive datetimes | `backend/app/runs.py` | **FIXED.** Clean ruff checks and UTC enforcement via `clock.py`. |
| **BUG-004** | Sync ingest calls block event loop | `backend/app/lab.py` | **FIXED.** Tested in `test_phase3.py::test_bug_004_health_responsive_during_burst`. |
| **BUG-005** | Alerts attributed to run by source IP | `backend/app/runs.py` | **FIXED.** Tested in `test_phase2.py::test_bug_005_honest_evaluation_control_vs_burst`. |
| **BUG-006** | DB outage returns 500 instead of 503 | `backend/app/main.py` | **FIXED.** PyMongoError exception handler active; tested in `test_phase0.py`. |
| **BUG-007** | Missing unique indexes in MongoDB | `backend/app/database.py` | **FIXED.** Indexes verified in `test_phase0.py::test_indexes_present_and_unique`. |
| **BUG-008** | Lab clear leaks or leaves orphans | `backend/app/labctl.py` | **FIXED.** Scoped clear verified in `test_phase4.py::test_run_scoped_clear_preserves_other_runs`. |
| **BUG-009** | Containment actions lack expiration | `backend/app/response.py` | **FIXED.** Verified in `test_phase4.py::test_action_expiration_and_new_proposal`. |
| **BUG-010** | Event sequencing monotonicity | `backend/app/ingest.py` | **FIXED.** Tested in `test_phase3.py::test_bug_010_boot_id_and_seq_monotonicity`. |
| **BUG-011** | SSE broadcast event coalescing | `backend/app/realtime.py` | **FIXED.** Tested in `test_phase3.py::test_bug_011_event_coalescing_rate_limit`. |
| **BUG-013** | Scenario parameters validation | `backend/app/runs.py` | **FIXED.** Tested in `test_phase2.py::test_bug_013_scenario_params_validation`. |
| **BUG-018** | Terms versioning tracking | `backend/app/auth.py` | **FIXED.** Tested in `test_phase2.py::test_bug_018_terms_versioning`. |
| **BUG-019** | Run ownership and state guards | `backend/app/runs.py` | **FIXED.** Tested in `test_phase2.py::test_bug_019_run_ownership_and_state_guards`. |
| **BUG-020** | Ingestion marker detection | `backend/app/ingest.py` | **FIXED.** Tested in `test_phase6.py::test_bug020_post_lab_search_marker_fires_det_inj`. |
| **BUG-023** | Body cap streaming & length | `backend/app/main.py` | **FIXED.** Tested in `test_phase6.py::test_bug023_body_cap_chunked_streaming`. |
| **BUG-024** | Stream session expiry closes SSE | `backend/app/realtime.py` | **FIXED.** Tested in `test_phase3.py::test_bug_024_stream_session_expiry_closes_connection`. |
| **BUG-025** | Incident totals aggregation | `backend/app/incidents.py`| **FIXED.** Tested in `test_phase3.py::test_bug_025_compute_incident_totals_mongo_aggregation`. |
| **BUG-027** | Multi-category rule firing | `backend/app/rules.py` | **FIXED.** Tested in `test_phase3.py::test_bug_027_det_multi_fires_on_second_category_request`. |
| **BUG-028** | Concurrent incident creation race | `backend/app/incidents.py`| **FIXED.** Tested in `test_phase2.py::test_bug_028_concurrent_open_incident_creation`. |
| **BUG-035** | Event linked within same minute | `backend/app/ingest.py` | **FIXED.** Tested in `test_phase6.py::test_bug035_event_linked_to_incident_within_same_minute`. |

