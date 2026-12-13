# SENTINEL-X Remediation & Implementation Plan (P0–P3)

**Audit Date:** 2026-11-06  
**Auditor:** Lead Full-Stack & AppSec Engineer  
**Strategy:** Tiered, minimal-diff remediation adhering strictly to `ponytail.md` (no blind rewrites, no unneeded abstractions, verifiable acceptance tests).

---

## 1. Prioritized Remediation Roadmap

```mermaid
flowchart TD
    P0["P0: Security & Persistence (Phase 2)\n- Reserved admin bootstrap (sentinel.admin)\n- Server-side protection for is_reserved\n- Truthful /api/health"]
    P1["P1: Pipeline Correctness (Phase 3)\n- Event sliding windows & rule boundaries\n- Incident correlation deduplication\n- SSE connection stability"]
    P2["P2: UI & Simulator Alignment (Phase 4)\n- Dashboard risk trend interval bug [b_start, b_end)\n- Contract mismatch r.incidents vs count\n- Truthful TopBar & Sidebar status copy\n- REDLAB control classification & dynamic URL"]
    P3["P3: Audit Chain & Evidence Integrity (Phase 5-7)\n- SHA-256 canonical audit hash chain\n- Evidence Analyst truthful labelling\n- Accessibility & clean packaging"]

    P0 --> P1 --> P2 --> P3
```

---

## 2. Workstream Breakdown

### P0 — Persistence, Reserved Admin & Truthful Health (Phase 2 — MUST)

| Task ID | Component / Target Files | Planned Remediation | Dependencies | Acceptance Test |
|---|---|---|---|---|
| **P0-1** | `backend/app/bootstrap_admin.py` (New file) | Implement idempotent headless bootstrap command for `sentinel.admin`. Reads `SENTINEL_BOOTSTRAP_ADMIN_PASSWORD` (min 16 chars). Performs atomic `$setOnInsert` with Argon2id hash, role `admin`, `active=True`, `is_reserved=True`. Never overwrites existing account. | None | Test bootstrap idempotence: run twice, verify second execution outputs "reserved administrator already initialized" with exit code 0. |
| **P0-2** | `backend/app/api/records.py` (Users API) | Add server-side protection in `update_user` and `delete_user` preventing deletion, deactivation, or demotion of any account where `is_reserved=True`. | P0-1 | Attempt to PATCH or DELETE `sentinel.admin`; assert HTTP 403 Forbidden. |
| **P0-3** | `backend/app/main.py` & `/api/health` | Ensure `GET /api/health` returns separate status for API, MongoDB reachability, and lab status without mask. | None | Test health route when MongoDB is active vs simulated offline. |

---

### P1 — Ingestion & Detection Pipeline Correctness (Phase 3 — MUST)

| Task ID | Component / Target Files | Planned Remediation | Dependencies | Acceptance Test |
|---|---|---|---|---|
| **P1-1** | `backend/app/rules.py` & `ingest.py` | Verify 7 detection rule families at exact boundary conditions (`threshold - 1`, `threshold`, `threshold + 1`). | None | Pytest boundary test suite passing. |
| **P1-2** | `backend/app/incidents.py` | Verify campaign correlation window (10 min), ensure no duplicate incidents for the same attack source, and maintain monotonic timeline milestones. | None | Concurrent event ingestion test asserting single unified campaign. |
| **P1-3** | `backend/app/realtime.py` | Verify SSE stream reconnection, monotonically increasing event sequence IDs, and session expiration handling. | None | Pytest SSE test verifying sequence numbers. |

---

### P2 — Defence Center & REDLAB Repairs (Phase 4 — MUST)

| Task ID | Component / Target Files | Planned Remediation | Dependencies | Acceptance Test |
|---|---|---|---|---|
| **P2-1** | `backend/app/api/dashboard.py` L158-164 | **Fix cumulative bucketing (DEF-01).** Replace `inc["last_seen"] <= b_end` with `b_start <= inc["last_seen"] < b_end` (closed on final bucket). | None | Test dashboard API with mock incidents in distinct time buckets; assert each incident counted only once. |
| **P2-2** | `defense-center/src/pages/Dashboard.jsx` L74 | **Fix contract mismatch (DEF-02).** Update `hasRiskTrend` check from `r.count > 0` to `(r.incidents || 0) > 0`. | P2-1 | Vitest test asserting risk trend chart renders correctly when incidents exist. |
| **P2-3** | `defense-center/src/components/layout/TopBar.jsx` L111 & `Sidebar.jsx` L139 | **Fix false status copy (DEF-03).** Bind TopBar API indicator to live stream/health state; bind Sidebar footer to configured environment name instead of static `Production v2.0`. | None | Frontend tests checking dynamic rendering of status indicators. |
| **P2-4** | `backend/app/scenarios.py` & `redlab/src/pages/ScenarioLibrary.jsx` | **Fix scenario control classification (DEF-04).** Add `"is_control": True` and `"expected_signal": "No alert expected"` to negative control scenarios in `backend/app/scenarios.py`. | None | Verify `auth-below-threshold` displays as "Control" badge with green signal copy in REDLAB UI. |
| **P2-5** | `redlab/src/lib/api.js` L6 & `redlab/src/components/layout/Shell.jsx` L9 | **Fix dynamic URL resolution (DEF-05).** Replace hardcoded `:8000` with configurable API target based on `window.location`. | None | Verify REDLAB operates cleanly over custom port or reverse proxy. |
| **P2-6** | `redlab/src/components/StatusStrip.jsx` L21 | **Remove fake IP fallback (DEF-06).** Replace `"127.0.0.1"` fallback with `"Unknown / Not resolved"`. | None | Vitest test checking unresolved status. |

---

### P3 — Audit Hash Chain, Evidence Analyst & Packaging (Phases 5–7 — SHOULD / COULD)

| Task ID | Component / Target Files | Planned Remediation | Dependencies | Acceptance Test |
|---|---|---|---|---|
| **P3-1** | `backend/app/audit.py` (DEF-07) | Implement canonical SHA-256 audit chaining: `record_hash = SHA256(canonical_payload || previous_hash)`. Add mutex lock for concurrent writes and admin verification endpoint `GET /api/audit/verify`. | P0 | Audit verification test: assert valid chain, detect modified/deleted record, detect invalid head. |
| **P3-2** | `defense-center/src/pages/AiAnalyst.jsx` & `analyst.py` (DEF-08) | Rebrand to "Evidence Analyst"; explicitly document that external LLM reasoning is unconfigured/disabled; ensure every finding cites stored record IDs. | None | Unit tests validating citation checker and UI inspection. |
| **P3-3** | `defense-center/src/**/*` & `redlab/src/**/*` | Responsive review at 1440px, 1280px, 1024px, and mobile viewports; verify contrast, keyboard focus, and empty/error states. | P2 | Visual and accessibility linting pass. |
| **P3-4** | `docs/` & distribution scripts | Reconcile documentation claims with verified code; prepare clean packaging script excluding `.git`, `venv`, `node_modules`. | All | Full end-to-end regression and clean archive build test. |

