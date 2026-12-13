# SENTINEL-X Baseline

## 1. Files Read
- `ponytail.md` (v2.0.0, senior engineer operating rules)
- `.agents/rules/sentinel-x-core.md` (core always-on rule)
- `.agents/workflows/phase-0.md` through `phase-6.md`
- `docs/SPEC.md` (§0–§5, §14, §15, §20, §21)
- `START-HERE.md`

## 2. Key Decisions from Specification
- Precedence: User > SPEC.md > sentinel-x-core.md > ponytail.md.
- Monorepo layout: `backend/`, `defense-center/`, `redlab/`, `docs/`, `scripts/`.
- Backend: Python 3.14, FastAPI, Uvicorn (1 worker, `--no-proxy-headers`), PyMongo (sync, `tz_aware=True`).
- Database: Local MongoDB only (`mongodb://127.0.0.1:27017`), no SQLite or in-memory mocks.
- Frontends: React 18, Vite, Tailwind CSS 3.4, bundled IBM Plex fonts (fully offline capable).
- Ports: API 8000 (serves Defense Center dist at `/`), REDLAB 9000 (`host: true`), DC dev 5173.
- Security: Outermost CORS on `/lab/*`, same-origin guard on `/api/*`, app-level containment.
- Clear/Reset: Confirmed, audited, scoped deletes only; `audit_logs` never cleared.

## 3. Assumptions & Resolved Ambiguities
- Python 3.14 installed on host: used `pydantic>=2.11.5` to provide pre-built Windows wheels.
- Dynamic LAN IP: resolved via network interface at startup and exported into `REDLAB_ALLOWED_ORIGINS`.
- Git hygiene: prompt packs excluded in `.gitignore` as instructed by user prompt.
- Status verification: both frontends query live `/api/health` with real MongoDB connection checks.
