# SENTINEL-X

**A local SOC defense console with a controlled attack simulator.**
Generate safe attack traffic, watch it get detected in real time, approve a containment action, and prove every step in a tamper-evident audit log. Everything runs on your own machine.

![Defense Center dashboard](docs/screenshots/dashboard_live.png)

---

## Contents

- [What it is](#what-it-is)
- [Features](#features)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Using the lab](#using-the-lab)
- [Detection rules](#detection-rules)
- [Risk scoring](#risk-scoring)
- [REDLAB scenarios](#redlab-scenarios)
- [Configuration](#configuration)
- [Testing](#testing)
- [Project structure](#project-structure)
- [Safety and scope](#safety-and-scope)
- [Known limitations](#known-limitations)
- [Further documentation](#further-documentation)

---

## What it is

SENTINEL-X is two web applications and one backend:

| Part | Address | Purpose |
|---|---|---|
| **Defense Center** | http://127.0.0.1:8000 | Analyst console: dashboard, alerts, incidents, response approvals, audit log, settings |
| **REDLAB** | http://127.0.0.1:9000 | Attack simulator: 16 safe scenarios sent to decoy endpoints, from the browser or a terminal |
| **Backend** | port 8000 | FastAPI app with decoy `/lab/*` endpoints, REDLAB run API and the console API, backed by MongoDB |

It is an educational and demonstration platform for detection engineering and incident response. It is **not** a production firewall or SIEM.

## Features

- **Seven deterministic detection rules** written as pure functions: authentication bursts, reconnaissance, injection markers, request floods, scanner user-agents, API enumeration and multi-stage campaigns.
- **Explainable risk score (0 to 100)** built from named factors, with a 30-minute half-life decay.
- **Incident correlation** by source IP within a 10-minute window.
- **Human-approved containment**: HTTP 403 on decoy endpoints only, time limited (5 minutes by default), never touching OS firewalls.
- **Tamper-evident audit log**: SHA-256 hash chain verified by `GET /api/audit/verify`.
- **Evidence analyst**: deterministic investigation where every claim cites a stored record. No external LLM is called.
- **MITRE ATT&CK view and attack graph** computed from local data and stored evidence.
- **Live updates** over Server-Sent Events with automatic polling fallback.
- **Safe simulator**: inert test markers, private-network targets only, run budgets, cooldown and watchdog.
- **Offline by design**: fonts, ATT&CK subset and threat indicators are bundled.

| Attack graph | REDLAB library |
|---|---|
| ![Attack graph](docs/screenshots/attack_graph.png) | ![REDLAB library](docs/screenshots/redlab_scenarios.png) |
| ![ATT&CK coverage](docs/screenshots/mitre_attack.png) | ![REDLAB execution](docs/screenshots/redlab_execution.png) |

## Architecture

```mermaid
flowchart LR
    subgraph Browser
        DC["Defense Center<br/>:8000"]
        RL["REDLAB<br/>:9000"]
    end
    subgraph Backend["FastAPI backend (:8000)"]
        MW["Middleware<br/>CORS, headers,<br/>origin guard, gate"]
        ING["Ingest + rules"]
        INC["Incidents + risk"]
        RESP["Containment"]
    end
    DB[("MongoDB<br/>sentinel_x")]

    RL -->|"/lab/* traffic"| MW --> ING --> INC --> RESP
    ING --> DB
    INC --> DB
    RESP -->|"403 on blocked IP"| MW
    DC -->|"REST + SSE"| MW
```

Request flow: **middleware** → **ingest** (classify, aggregate) → **rules** (sliding windows) → **incident correlation** → **risk score** → **containment proposal** → **SSE push** to the console.

## Quick start

### Prerequisites

- Python 3.10 or newer
- Node.js 20 or newer
- MongoDB 6 or newer listening on `127.0.0.1:27017`

### 1. Install

```powershell
python -m venv backend\venv
backend\venv\Scripts\pip install -r backend\requirements.txt

cd defense-center; npm install; npm run build; cd ..
cd redlab;         npm install; npm run build; cd ..
```

### 2. Create the administrator

Choose your own password (at least 16 characters). It is stored only as an Argon2id hash.

```powershell
$env:SENTINEL_BOOTSTRAP_ADMIN_PASSWORD = "<your 16+ character password>"
backend\venv\Scripts\python.exe backend\app\bootstrap_admin.py
```

This creates the reserved administrator `sentinel.admin`. It is safe to re-run and never overwrites an existing account. If the database has no users, the Defense Center also offers a first-run setup page.

### 3. Start

```powershell
.\scripts\start.ps1          # Windows
./scripts/start.sh           # Linux / macOS
```

Check it:

```powershell
curl http://127.0.0.1:8000/api/health
# {"api":"ok","mongo":"ok","lab_enabled":true,"reset_in_progress":false,"time":"..."}
```

Open **http://127.0.0.1:8000** (Defense Center) and **http://127.0.0.1:9000** (REDLAB). Sign in as `sentinel.admin`.

> **Path with a space?** `start.ps1` starts the API but fails to launch REDLAB if the project path contains a space (it passes the path to `Start-Process` unquoted). Start both manually in two terminals instead:
>
> ```powershell
> $env:REDLAB_ALLOWED_ORIGINS = "http://127.0.0.1:9000,http://localhost:9000"
> backend\venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port 8000 --no-proxy-headers
> backend\venv\Scripts\python.exe backend\redlab_server.py     # second terminal, same env var
> ```

### Ports

| Service | Port |
|---|---|
| API and Defense Center | 8000 |
| REDLAB | 9000 |
| Defense Center dev server (`npm run dev`, proxies `/api`) | 5173 |
| MongoDB | 27017 |

## Using the lab

A clean demo takes about five minutes:

1. **Control first.** In REDLAB run `auth-below-threshold`. The Defense Center shows no new alert, which proves normal behaviour is not flagged.
2. **Attack.** Wait 60 seconds, then run `auth-burst` or `injection-sqli`. An alert and an incident appear live.
3. **Investigate.** Open the incident, read the risk breakdown, then use **Evidence analyst** for a cited timeline.
4. **Contain.** On the **Response** page approve the proposed block. Run any scenario again: the steps now return HTTP 403.
5. **Audit.** Open **Audit log** and click **Verify hash chain**: `Chain valid (N)`.

### REDLAB terminal

| Command | Meaning |
|---|---|
| `help` | List commands |
| `list` | Show scenarios, marked `[ATTACK]` or `[CONTROL]` |
| `info <id>` | Purpose, expected signal and parameters |
| `run <id> [key=value ...]` | Run a scenario |
| `status` | Connection, source IP, containment, active run |
| `stop` | Cancel the active run |
| `clear` | Clear the screen |

### Why a run ends after about two seconds

Run time is **steps × delay**, and the defaults are short (for example 8 × 150 ms ≈ 1.2 s). For a roughly ten-second run:

```text
run auth-burst count=20 delay_ms=500
```

Keep slower runs inside the detection window (60 s for authentication and recon, 30 s for API, only 10 s for request rate). Scenarios that use a fixed path list ignore `count`.

### Tips

- Blocking `127.0.0.1` also blocks your own browser's REDLAB traffic for 5 minutes. **Release** it on the Response page or add it to the allowlist in Settings.
- Wait about a minute between an attack and a control scenario from the same IP so the 60-second windows clear.
- Pre-fill history for a presentation: `backend\venv\Scripts\python.exe scripts\seed_demo_telemetry.py`.

A full page-by-page walkthrough is in [`docs/submission/SENTINEL-X_User_Guide.docx`](docs/submission/SENTINEL-X_User_Guide.docx) and [`docs/DEMO_WALKTHROUGH.md`](docs/DEMO_WALKTHROUGH.md).

## Detection rules

| Rule | Detects | Fires when | Severity |
|---|---|---|---|
| `DET-AUTH` | Credential guessing on `/lab/login` | 5+ attempts in 60 s per IP | high |
| `DET-RECON` | Directory and file probing | 5 decoy paths or 3 sensitive paths in 60 s | medium |
| `DET-INJ` | SQLi, XSS and command markers | One request with a marker or exploit shape | high |
| `DET-RATE` | Request flooding | 40+ requests in 10 s | medium |
| `DET-UA` | Scanner user-agents | sqlmap, nikto, nmap, masscan, gobuster, dirbuster, wfuzz, hydra, zgrab | low |
| `DET-API` | ID enumeration on the decoy API | 10 calls with 8 distinct IDs in 30 s, or 10 4xx errors in 30 s | medium |
| `DET-MULTI` | Multi-stage campaign | Incident holds 2+ attack categories | critical |

Thresholds are settings in `backend/app/config.py` (`DET_*`) and can be overridden with environment variables.

## Risk scoring

Raw score = sum of factors, capped at 100:

| Factor | Points |
|---|---|
| Categories | injection 25, authentication 20, request rate 15, API abuse 15, recon 10, user agent 5 |
| Highest alert severity | low 0, medium 5, high 10, critical 15 |
| Repetition | up to 15 |
| Repeat offender | up to 10 |
| Asset criticality | +5 (medium) |
| Threat-intel match | +15 |
| Multi-stage | +15 (two categories), +25 total (three or more) |

Displayed score = `round(raw × 0.5 ^ (idle_minutes / 30))` while an incident is open or investigating. Bands: **0-24** low, **25-49** medium, **50-74** high, **75-100** critical. A containment proposal is created when raw risk reaches 50.

## REDLAB scenarios

Sixteen scenarios: eleven attacks and five negative controls.

| Family | Attack scenarios | Control (no alert expected) |
|---|---|---|
| Authentication | `auth-burst` | `auth-below-threshold` |
| Reconnaissance | `recon-probe`, `recon-sensitive-paths` | `recon-below-threshold` |
| Injection | `injection-sqli`, `injection-xss`, `injection-cmd`, `injection-all` | |
| Request rate | `request-burst` | `request-below-threshold` |
| Scanner user-agent | `suspicious-ua-sqlmap`, `suspicious-ua-nikto` | |
| API abuse | `api-enumeration` | `api-below-threshold` |
| Multi-stage | `full-campaign` (fires all seven rules) | |

Limits: 200 requests per run, 120 s watchdog, 10 s cooldown, one active run per IP.

## Configuration

Set environment variables or create a `.env` file in the folder you start the backend from (see [`.env.example`](.env.example)).

| Variable | Default | Meaning |
|---|---|---|
| `MONGODB_URI` | `mongodb://127.0.0.1:27017` | Database connection |
| `MONGODB_DATABASE` | `sentinel_x` | Database name |
| `REDLAB_ALLOWED_ORIGINS` | `127.0.0.1:9000, localhost:9000` | Browser origins allowed to call the lab |
| `AUTO_CONTAIN` | `false` | Apply proposals without approval |
| `BLOCK_TTL_SECONDS` | `300` | Containment duration |
| `RISK_HALF_LIFE_MINUTES` | `30` | Risk decay |
| `CORRELATION_WINDOW_MINUTES` | `10` | Incident grouping window |
| `LAB_MAX_REQUESTS_PER_RUN` | `200` | Request cap per run |
| `LAB_MAX_DURATION_SECONDS` | `120` | Run watchdog |
| `LAB_COOLDOWN_SECONDS` | `10` | Gap between runs |
| `LAB_ALLOW_NON_PRIVATE_TARGETS` | `false` | Permit non-private targets |
| `SESSION_ABSOLUTE_HOURS` / `SESSION_IDLE_MINUTES` | `8` / `30` | Session lifetime |
| `RETENTION_DAYS_EVENTS` / `RETENTION_DAYS_AUDIT` | `7` / `90` | Data retention |
| `SENTINEL_BOOTSTRAP_ADMIN_PASSWORD` | (none) | Password for `sentinel.admin`, 16+ characters |

## Testing

```powershell
backend\venv\Scripts\pytest.exe -q backend/tests
cd defense-center; npm test -- --run; npm run build; cd ..
cd redlab;         npm test -- --run; npm run build; cd ..
```

Backend tests use the separate database `sentinel_x_test`.

**Last verified run (2026-11-11):** backend **114 passed** (120.8 s), Defense Center **9 passed**, REDLAB **8 passed**: **131 of 131, 0 failures**.

Coverage includes every rule at threshold minus one, at and above; all 16 scenarios against their expected rules; negative controls; gate limits and kill switch; authentication, RBAC, CSRF and lockout; containment lifecycle; audit-chain tamper and deletion detection; risk vectors and decay; a 2,000-request stress test; and an end-to-end attack-to-containment test.

## Project structure

```text
backend/
  app/            FastAPI app: rules, risk, incidents, response, audit, auth, analyst ...
  app/api/        Console REST routers
  redlab_server.py  Static server for REDLAB (port 9000)
  tests/          Pytest suite
defense-center/   React + Vite + Tailwind analyst console
redlab/           React + Vite + Tailwind attack simulator
scripts/          start.ps1 / start.sh, purge, seed, stress and verification tools
docs/             Specs, audit notes, screenshots, submission files
legal/            Terms of use and privacy notice
```

**Stack:** Python, FastAPI 0.115, Uvicorn, PyMongo, argon2-cffi · MongoDB 6+ · React 18, Vite 8, Tailwind CSS 3.4, React Router 7, Recharts · Pytest and Vitest.

## Safety and scope

- Use REDLAB only on systems and networks you own or are authorised to test. The server accepts runs only from loopback or private (RFC 1918) addresses unless `LAB_ALLOW_NON_PRIVATE_TARGETS` is set.
- Payloads are inert labelled markers (for example `SXLAB-SQLI-TEST-1a2b`). Decoy endpoints return static JSON and never execute input.
- Telemetry covers only `/lab/*` decoys and REDLAB runs. Containment is HTTP 403 (and optionally 429) at the application level. OS firewalls are never modified.
- Passwords entered at the decoy login are never stored. Authorization and Cookie headers are stripped.
- Console security: Argon2id, HttpOnly sessions with idle and absolute expiry, CSRF tokens, same-origin guard on `/api`, Content-Security-Policy, 16 KB body cap.
- The reserved administrator `sentinel.admin` cannot be deleted, demoted or deactivated through the API.

## Known limitations

- Educational lab only; not a production firewall, WAF or SIEM.
- The console can propose only IP blocks (403). Rate-limit (429) enforcement exists but cannot be created from the API.
- Control scenarios are timing sensitive: windows are per source IP, so an attack followed by a control within 60 s from the same IP can make the control fire.
- The default allowlist is empty, so blocking your own IP blocks local REDLAB traffic until release or expiry.
- The audit chain detects edits and mid-chain deletion but not truncation of its tail, and assumes a single worker process.
- REDLAB run creation is not written to the audit log (operator actions are).
- The threat-intel IP lookup used for the +15 risk factor queries the field `value`, while indicators store `indicator`, so that factor is unlikely to apply to IP indicators.

## Further documentation

| Document | Contents |
|---|---|
| [`docs/submission/SENTINEL-X_Project_Report.docx`](docs/submission/SENTINEL-X_Project_Report.docx) | Full mini-project report |
| [`docs/submission/SENTINEL-X_User_Guide.docx`](docs/submission/SENTINEL-X_User_Guide.docx) | What works and how to use it |
| [`docs/submission/SENTINEL-X_Presentation.pptx`](docs/submission/SENTINEL-X_Presentation.pptx) | Presentation slides |
| [`docs/DEPLOY.md`](docs/DEPLOY.md) | Single-service Docker deploy (Render + MongoDB Atlas) and its environment variables |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Architecture and threat model |
| [`docs/DETECTION-RULES.md`](docs/DETECTION-RULES.md) | Rule catalogue |
| [`docs/DEMO_WALKTHROUGH.md`](docs/DEMO_WALKTHROUGH.md) | Step-by-step demo |
| [`docs/TEST_RESULTS.md`](docs/TEST_RESULTS.md) | Recorded test results |
| [`docs/DATA-INVENTORY.md`](docs/DATA-INVENTORY.md) | Data and privacy inventory |
| [`legal/terms.md`](legal/terms.md), [`legal/privacy.md`](legal/privacy.md) | Terms of use and privacy notice |

Some older files under `docs/` predate the current code. Where they disagree with this README, the source code is authoritative.
