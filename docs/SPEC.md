# SENTINEL-X — Specification v2

> Place at `docs/SPEC.md`. The always-on rule file and the phase workflows cite sections of this file as `§n`. Read only the sections a phase names. This is a build specification, not evidence that anything is implemented.

## §0 Precedence, scope and priorities

**Precedence:** (1) latest user instruction, (2) this spec, (3) `.agents/rules/sentinel-x-core.md`, (4) `ponytail.md`, (5) general convention. This is a from-scratch build: `ponytail.md` and the prompt files are the only inputs; the project statement and requirement checklist are embedded below (§0.1, §21).

**Overrides of `ponytail.md`** (it still governs code style): the tests and documents listed in §18 and §19 are required; REDLAB uses a controlled neon-red accent; `lucide-react` and `recharts` are the only icon and chart libraries allowed.

**Clean build:** no earlier code or document is assumed. Fixed decisions: local MongoDB (not SQLite), React + Tailwind for both apps (not vanilla JS), FastAPI/Uvicorn backend.

### §0.1 Project statement (use for README and documentation)

**Title:** SENTINEL-X: An Integrated SOC Defensive Operations Console and Security Telemetry Monitoring System, with REDLAB, a controlled attack simulator.

**Problem:** commercial SIEMs are heavy and cloud-dependent; many detectors are opaque black boxes; detection, correlation and response are decoupled, causing alert fatigue; automated response often lacks human oversight.

**Objectives:** (1) a lightweight local SOC console for telemetry monitoring and incident management; (2) modular pure-function rules for authentication bursts, reconnaissance, injection markers, request-rate abuse, user-agent and API abuse; (3) a deterministic, factor-based risk engine and correlation of alerts into incident campaigns; (4) safe application-level containment with audit logging and human-in-the-loop approval; (5) an evidence-first AI Analyst that cites stored records.

**Modules:** Ingestion and routing · Defense and detection engine · Risk and correlation · Response and containment · AI Analyst and reporting.

**Limitations to state honestly:** containment is application level (HTTP 403/429), not OS firewall; Wi-Fi client isolation can block phone-to-laptop traffic; threat intelligence is a local offline snapshot; the AI Analyst is deterministic and offline.

**Future scope (not built):** CEF/Syslog export, webhook and ticketing playbooks, multi-node sensors, advanced graph analytics, hybrid ML anomaly detection.

**Priorities** (build P0 completely before P1; P2 is not built):

| Tier | Scope |
|---|---|
| P0 demo-critical | `/lab/*` decoys, ingestion, 6 detection rules + multi-stage, risk, alerts, incidents + one consolidated log, containment (block, 429, TTL, allowlist, kill switch), audit, auth/RBAC/CSRF, SSE + polling, Dashboard, Incidents, Alerts, Response, Audit Logs, Settings (clear/reset), REDLAB library + terminal + run + history + mobile |
| P1 | Assets, Users, Network, Detection Rules, ATT&CK, Threat Intelligence (offline), Attack Graph, AI Analyst (template), incident report, Terms/Privacy + acknowledgement gate, retention purge, docs |
| P2 deferred | CISA KEV refresh, LLM provider, per-source export/delete, SIEM export, multi-node. List under "Future work" in the README. Do not build, stub or show in the UI. |

## §1 Stack (fixed)

| Layer | Choice |
|---|---|
| Frontend (both apps) | Node 20+, React 18, Vite 8, React Router 7, Tailwind CSS 3.4 (+ PostCSS, autoprefixer), JavaScript/JSX |
| Allowed frontend extras | `lucide-react`, `recharts` (Defense Center only), `react-markdown` (legal pages), `@fontsource/ibm-plex-sans`, `@fontsource/ibm-plex-mono` (bundled locally, so the lab works offline), `vitest` (dev) |
| Backend | Python 3.10+, FastAPI, Uvicorn (one worker, `--no-proxy-headers`), Pydantic v2, `pydantic-settings`, PyMongo (sync), `argon2-cffi`, `pytest`, `httpx` |
| Database | Local MongoDB 6+ (`MONGODB_URI` default `mongodb://127.0.0.1:27017`, `MONGODB_DATABASE` default `sentinel_x`). If `mongod` is not installed: `docker run -d --name sentinelx-mongo -p 127.0.0.1:27017:27017 -v sentinelx-mongo:/data/db mongo:7` (still local MongoDB). |
| Never | SQLite, Motor, ORM, mock/in-memory DB, cloud DB, Redis, Celery, CDN assets, analytics, a second operational datastore |

Pin dependency versions in `backend/requirements.txt` and `package-lock.json`. Tests use the real database `sentinel_x_test`, emptied between tests.

## §2 Repository layout

```text
SENTINEL-X/
├── ponytail.md  README.md  .env.example  .gitignore
├── .agents/rules/sentinel-x-core.md   .agents/workflows/phase-*.md
├── backend/
│   ├── requirements.txt  redlab_server.py          # 9000: static files + SPA fallback only
│   ├── app/  main.py config.py clock.py database.py auth.py
│   │         lab.py ingest.py rules.py risk.py incidents.py response.py
│   │         runs.py scenarios.py labctl.py realtime.py audit.py
│   │         intel.py analyst.py report.py graph.py
│   │         api/ (admin routers)   data/ (attack_techniques.json, threat_indicators.json)
│   └── tests/
├── defense-center/   (Vite: src/{pages,components,hooks,lib,styles})
├── redlab/           (Vite: src/{pages,components,lib,styles})
├── legal/ terms.md privacy.md
├── scripts/ start.ps1 start.sh purge.py build_attack_subset.py
└── docs/ SPEC.md BASELINE.md TRACEABILITY.md ARCHITECTURE.md DETECTION-RULES.md
         TESTING.md MOBILE-LAB-SETUP.md DEMO-GUIDE.md DATA-INVENTORY.md LEGAL-NOTES.md
```

Create each file when its phase needs it. Modules above are the intended split; do not split further and do not merge the backend into one file.

## §3 Processes, ports, API surfaces, CORS, source IP

| Process | Port | Notes |
|---|---|---|
| API `uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-proxy-headers` | 8000 | Also serves built `defense-center/dist` at `/` (production URL). |
| Defense Center dev server | 5173 | Vite; proxies `/api` to 8000 (SSE must not be buffered). |
| REDLAB UI | 9000 | Dev: Vite `host: true`. Production: `redlab_server.py` serving `redlab/dist`. |

| Surface | Auth | Cross-origin | Purpose |
|---|---|---|---|
| `/lab/*` | none, open on LAN | allowed only from `REDLAB_ALLOWED_ORIGINS` | inert decoys; containment applies except `/lab/whoami`, `/lab/health` |
| `/redlab/api/*` | none; peer must be loopback/RFC1918; rate-limited | allowed only from `REDLAB_ALLOWED_ORIGINS` | scenario catalog, run lifecycle, acknowledgement |
| `/api/*` | session cookie + CSRF | **not allowed**: reject any request whose `Origin` is present and not the request's own origin or the Vite dev origin | all admin functions |

Rules:
- `CORSMiddleware` is the **outermost** middleware, so 403, 429, 409, 413 and 503 responses from `/lab/*` still carry CORS headers; otherwise the phone sees an opaque network error instead of "blocked". Methods `GET, POST, PATCH, OPTIONS`; headers `Content-Type, X-Lab-Run-Id, X-Lab-Scenario, X-Lab-Step, X-Lab-Simulated-UA`; expose `X-Lab-Event, Retry-After`; no credentials, no wildcard.
- The start script detects the laptop's LAN IPv4 (default-route interface; `LAN_IP` overrides), sets `REDLAB_ALLOWED_ORIGINS=http://127.0.0.1:9000,http://localhost:9000,http://<LAN_IP>:9000`, and prints the real URLs (`0.0.0.0` is a bind address, never printed as a URL). A fixed allowlist breaks when the LAN IP changes, so it is generated at start.
- REDLAB's default target is `${location.protocol}//${location.hostname}:8000`, so a phone that opened `http://192.168.1.5:9000` targets `http://192.168.1.5:8000`.
- Source IP = socket peer (`request.client.host`, `::ffff:a.b.c.d` normalised to IPv4). `X-Forwarded-For` is honoured only when the peer is in `TRUSTED_PROXIES` (default empty). Uvicorn's own proxy-header rewriting is disabled, because it trusts `127.0.0.1` by default.
- Target validation (server-side, `LAB_ALLOW_NON_PRIVATE_TARGETS=false`): run creation is refused unless the caller's peer IP and the request `Host` hostname are loopback, `localhost` or RFC1918.

## §4 Configuration (`backend/app/config.py`, env-overridable, validated, shown read-only in Settings)

| Variable | Default | | Variable | Default |
|---|---|---|---|---|
| `LAB_MAX_REQUESTS_PER_RUN` | 200 | | `DET_AUTH_THRESHOLD` / window | 5 / 60 s |
| `LAB_MAX_CONCURRENCY` | 1 | | `DET_RECON_DISTINCT` / `_SENSITIVE` / window | 5 / 3 / 60 s |
| `LAB_MAX_DURATION_SECONDS` | 120 | | `DET_RATE_THRESHOLD` / window | 40 / 10 s |
| `LAB_COOLDOWN_SECONDS` | 10 | | `DET_API_CALLS` / `_DISTINCT_IDS` / window | 10 / 8 / 30 s |
| `LAB_MAX_PAYLOAD_BYTES` | 16384 | | `DET_API_4XX` | 10 in the API window |
| `EVENT_SAMPLE_LIMIT` | 10 | | `DET_MULTISTAGE_CATEGORIES` | 2 |
| `MAX_INCIDENT_LOG_ENTRIES` | 50 | | `CORRELATION_WINDOW_MINUTES` | 10 |
| `MAX_LIVE_FEED_ITEMS` | 100 | | `RISK_HALF_LIFE_MINUTES` | 30 |
| `MAX_TERMINAL_LINES` | 500 | | `BLOCK_TTL_SECONDS` | 300 |
| `REPORT_MAX_EVIDENCE_ITEMS` | 100 | | `RATE_LIMIT_PER_10S` (action) | 10 |
| `REPORT_MAX_BYTES` | 1048576 | | `AUTO_CONTAIN` | false |
| `RETENTION_DAYS_EVENTS` / `_AUDIT` | 7 / 90 | | `SESSION_ABSOLUTE_HOURS` / `_IDLE_MINUTES` | 8 / 30 |
| `TRUSTED_PROXIES` | empty | | `HTTPS` | false |
| `LEGAL_OPERATOR_NAME`, `LEGAL_CONTACT_EMAIL`, `LEGAL_GOVERNING_LAW` | unset → "Not configured" | | `LAN_IP` | auto |

Scenario defaults (§15) are chosen above the thresholds with margin; one test asserts that every non-control scenario fires its expected rule at default parameters, so thresholds and scenarios cannot drift apart.

## §5 MongoDB

Client: `MongoClient(uri, tz_aware=True, serverSelectionTimeoutMS=2000)`. All DB routes are plain `def` (FastAPI runs them in a threadpool); never call PyMongo inside `async def`. The SSE hub is in-process and thread-safe (`loop.call_soon_threadsafe`), which is why the app runs a single worker; MongoDB holds all state, so a restart loses nothing but open SSE connections. API ids are our own strings (never ObjectId). Timestamps: BSON dates in UTC, serialised as ISO-8601 `Z`. `init_db()` is idempotent (indexes + settings docs) and runs at startup; failure leaves the API up with `mongo: "down"` and every DB route returning 503, never mock data.

| Collection | Key fields | Indexes |
|---|---|---|
| `users` | username, password_hash (Argon2id), role `admin\|analyst`, active, created_at, last_login_at | unique username |
| `sessions` | session_id, user_id, csrf_token, created_at, last_seen, expires_at | unique session_id; TTL expires_at |
| `settings` | `_id:"lab"` {lab_enabled, reset_in_progress, generation, allowlist[]}; `_id:"setup"` {complete} | — |
| `assets` | asset_id, name, kind, address, criticality `low\|medium\|high\|critical`, created_by (`setup` or username) | unique asset_id |
| `events` | `_id` = fingerprint; first_seen, last_seen, occurrence_count, source_ip, event_type, endpoint (normalised), method, status_code, action `allowed\|blocked\|rate_limited`, severity, rule_ids, run_id, scenario_id, flags, incident_id, samples[≤10] {ts, path, query_excerpt≤120, ua≤200, step, matched_field}, expires_at | (source_ip,last_seen), last_seen, run_id, incident_id, TTL expires_at |
| `detection_windows` | `_id` = `ip\|category\|bucket`; source_ip, category, bucket (epoch s), count, keys[] (distinct paths/ids), expires_at | (source_ip,category,bucket), TTL expires_at |
| `alerts` | alert_id, incident_id, rule_id, category, severity, status `new\|acknowledged\|closed`, source_ip, first_seen, last_seen, occurrence_count, evidence_event_ids[≤20], detection_latency_ms | **unique (incident_id, rule_id)**; (status,severity,last_seen) |
| `incidents` | incident_id (`INC-`+8 hex), source_ip, status, severity, risk_score, risk_factors[{id,label,points,detail}], categories, rule_ids, run_ids, technique_ids, asset_id, first_seen, last_seen, occurrence_total, notes[≤50], response_state | (source_ip,status,last_seen), (status,risk_score) |
| `incident_logs` | incident_id, summary, totals{observed, groups, samples, alerts, rejected}, first_seen, last_seen, risk_history[≤50], transitions[≤50 {ts,type,actor,detail}], truncated | **unique incident_id** |
| `lab_runs` | run_id, scenario_id, source_ip, params, limits, state, created_at, started_at, ended_at, cancel_requested, client_reported{sent,last_status,stage}, observed{requests,rejected,blocked,rate_limited}, outcome{execution, detection{rule_ids,alert_ids,incident_id}, response{blocked,rate_limited,verified}} | unique run_id; (source_ip,created_at) |
| `response_actions` | action_id, type `block_source\|rate_limit`, incident_id, source_ip, scope `/lab/*`, state, proposed_by, approved_by, reason, evidence_event_ids, ttl_seconds, expires_at, applied_at, verified_at, verified_event_id, history[≤20] | unique action_id; (state,created) |
| `blocked_sources` | source_ip, kind `block\|rate_limit`, action_id, incident_id, reason, created_at, expires_at | unique source_ip |
| `audit_logs` | ts, actor, action, target, outcome, detail{} (no secrets), source_ip. Append-only; no update/delete route; never cleared by Clear/Reset. | ts; (action,ts) |
| `threat_indicators` | type `ip\|domain\|url\|hash\|cve\|ua\|marker`, value, source, provenance, confidence, first_seen, last_seen, tags | unique (type,value) |

Patterns: atomic `update_one(..., upsert=True)` with `$inc`, `$min`, `$max`, `$push` + `$slice`; on `DuplicateKeyError` retry the update once. Never load whole collections. `_id` and ObjectId never appear in API output. `now()` comes from `app/clock.py` so tests can freeze time.

## §6 Ingestion pipeline (every `/lab/*` request, in this order)

1. **Gate middleware:** kill switch or reset guard → 503 `{"error":"lab_disabled"}`; body larger than `LAB_MAX_PAYLOAD_BYTES` → 413; path > 200 chars or header values > 512 → 400. `/lab/whoami` and `/lab/health` skip steps 3–8.
2. Resolve `source_ip` (§3).
3. **Containment:** allowlisted → skip. Active `blocked_sources` entry (`expires_at > now()`, checked here, never only by a cleanup job) → respond 403 `{"blocked":true,"until":...}`; rate-limit entry over `RATE_LIMIT_PER_10S` → 429 + `Retry-After`. Blocked requests still continue through steps 5–8 as `action=blocked` events so evidence is not lost, and the first blocked request after an action is applied marks that action `verified` with the event id.
4. **Run attribution:** read `X-Lab-Run-Id`. Unknown/absent → `run_id=null`, flag `unregistered_run`. Registered but not `running`, cancelled (409 `run_cancelled`) or over its request budget (409 `run_budget_exceeded`) → counted in `observed.rejected`, no event.
5. Build the sanitised event: classify into one or more categories; truncate all strings; keep the username for `/lab/login` (≤32 chars) but never the password; keep only a ≤120-char excerpt of fields that matched a marker. Never store cookies, authorization headers or bodies.
6. Upsert the event group. Fingerprint = sha1(`source_ip|endpoint_normalised|method|event_type|status_code|run_id|minute_bucket`); `/lab/api/items/7` normalises to `/lab/api/items/{id}`. `$inc occurrence_count`, `$min first_seen`, `$max last_seen`, `$push` sample with `$slice:-10`, set `expires_at = now + RETENTION_DAYS_EVENTS`.
7. Update `detection_windows`: one document per (source, category, 1-second bucket) with `$inc count` and `$addToSet keys` (TTL 1 h). Aggregation to events never affects counting because every request increments a window.
8. Evaluate rules (§7). Per finding: get-or-create the incident (§9) → upsert alert → recompute risk (§8) → refresh incident log → publish SSE → record `detection_latency_ms` = alert commit time − request receipt (monotonic clock). Even without a finding, if the source has an open incident, attach the event and `$inc occurrence_total`.
9. Respond with the decoy payload and header `X-Lab-Event: <event fingerprint>`.

Event types: `auth_failed`, `recon_probe`, `injection_marker`, `suspicious_ua`, `api_call`, `request`. One request may carry several categories.

## §7 Detection rules (pure functions: `rule(ctx) -> Finding | None`; ctx holds the event and a window reader)

Window reader: `sum(count)` and `union(keys)` over buckets `>= now − T` for (source, category) via one indexed aggregate.

| Rule id | Category | Fires when (defaults, §4) | Severity |
|---|---|---|---|
| `DET-AUTH` | authentication | ≥ 5 `auth_failed` from one source in 60 s | high |
| `DET-RECON` | reconnaissance | ≥ 5 distinct decoy paths in 60 s, or ≥ 3 sensitive-path hits in 60 s | medium |
| `DET-INJ` | injection | any field matches the marker regex `SXLAB-(SQLI\|XSS\|CMD)-TEST-[0-9a-f]{4}` or an inert generic shape (`' OR '1'='1`, `<script`, `; cat /etc/`) | high |
| `DET-RATE` | request rate | ≥ 40 requests in 10 s to `/lab/*` excluding whoami/health | medium |
| `DET-UA` | user agent | real `User-Agent` or, on `/lab/*` only, `X-Lab-Simulated-UA` contains a scanner signature (`sqlmap`, `nikto`, `nmap`, `masscan`, `gobuster`, `dirbuster`, `wfuzz`, `hydra`, `zgrab`); record which field matched | low |
| `DET-API` | api abuse | ≥ 10 calls to `/lab/api/items*` in 30 s with ≥ 8 distinct ids, or ≥ 10 4xx on the API decoy | medium |
| `DET-MULTI` | multi-stage | incident already holds ≥ 2 distinct categories from the rules above | critical |

Decoy paths (all return fixed 403/404 JSON; no filesystem access): `/lab/admin, /lab/backup, /lab/.env, /lab/.git/config, /lab/wp-login.php, /lab/phpmyadmin, /lab/config.json, /lab/server-status, /lab/api/v1/users, /lab/console, /lab/debug, /lab/old, /lab/test, /lab/login.bak`. Sensitive subset: `.env`, `.git/config`, `backup`, `config.json`, `admin`. Decoy API: `/lab/api/items` lists 20 fixed fake items; `/lab/api/items/{id}` returns the item or 404.

A rule fires on the request that crosses its threshold and again (updating counts, not creating records) on later requests while the window stays above threshold. Document each rule's rationale and parameters in `docs/DETECTION-RULES.md`.

## §8 Risk engine (`risk.py`, deterministic, additive, cap 100, one config source)

Every score stores its factor list `[{id,label,points,detail}]`. Missing data contributes no factor (it is not treated as a match).

| Factor id | Points |
|---|---|
| `category` | per distinct category present: authentication 20, injection 25, reconnaissance 10, request rate 15, API abuse 15, user agent 5 |
| `severity` | highest alert severity: low 0, medium 5, high 10, critical 15 |
| `repetition` | for the rule with the largest in-window count: `min(15, 5 × (floor(count ÷ threshold) − 1))`, never below 0 |
| `history` | +5 per earlier incident from the same source, max 10 |
| `asset` | criticality of the targeted asset: low 0, medium 5, high 10, critical 15 |
| `threat_intel` | +15 when the source IP, user-agent signature or marker matches a stored indicator |
| `multi_stage` | +15 for ≥ 2 categories, +10 more for ≥ 3 |

Levels (single definition, returned by the API, used by the UI): 0–24 `low`, 25–49 `medium`, 50–74 `high`, 75–100 `critical`.

Decay: the stored score is raw; the displayed `risk_effective = round(raw × 0.5^(idle_minutes / RISK_HALF_LIFE_MINUTES))` for open or investigating incidents. Dashboard trends use stored `risk_history`.

Test vectors (assert exactly): (a) 8 failed logins, asset medium, no history, no intel → `20 + 10 + 0 + 5 = 35`, `medium`. (b) authentication + reconnaissance + `DET-MULTI` fired, asset medium → `(20+10) + 15 (critical) + 15 (multi) + 0 + 5 = 65`, `high`. Add zero, boundary (24/25, 49/50, 74/75), cap-at-100, decay and absent-factor cases.

## §9 Alerts, incidents, one incident / one log

- **Alert dedupe:** unique `(incident_id, rule_id)`. Repeated firings `$inc occurrence_count`, `$max last_seen`; distinct rules stay distinct alerts.
- **Incident key:** one incident per `source_ip` while its status is `open`, `investigating` or `contained` and `last_seen` is within `CORRELATION_WINDOW_MINUTES`. Activity after the window, or after `resolved`/`closed`, starts a new incident (that earlier incident feeds the `history` factor). Different sources are never merged. Run ids are recorded as a set on the incident.
- **Lifecycle:** `open → investigating → contained → resolved → closed` (analyst may move forward or close with a reason). Every transition goes into `incident_logs.transitions` and `audit_logs`.
- **Technique ids:** from §16 mapping, stored on the incident only when the evidence condition holds.
- **One consolidated log:** one `incident_logs` document per incident (unique index, upsert). Refresh it on rule firing, status change, response change and risk-level change; never per request. Keep `transitions` and `risk_history` bounded by `MAX_INCIDENT_LOG_ENTRIES` (oldest dropped, `truncated=true`). Show these totals separately and never call a sample a transcript: observed occurrences, stored event groups, representative samples, alerts, rejected/over-budget requests.
- **Evidence:** raw event groups for an incident are fetched by an indexed, paginated query (default 25 per page).

## §10 Response, runs, Clear / Reset

**Actions:** `block_source` (403 on `/lab/*`, TTL) and `rate_limit` (429 above `RATE_LIMIT_PER_10S`). The system proposes an action when an incident reaches `high` or `critical`; an analyst approves or rejects. With `AUTO_CONTAIN=true` the system applies a `block_source` itself and the audit entry says `actor: system`. Allowlist entries (IP or CIDR) are never blocked. The admin can toggle the kill switch (`lab_enabled`).

| State | Meaning (set only when true) |
|---|---|
| `proposed` | created, nothing enforced |
| `applied` | `blocked_sources` entry written, incident → `contained` |
| `verified` | a later request from that source observed the 403/429 (store `verified_event_id`) |
| `failed` | write failed |
| `expired` / `released` | TTL passed (checked at request time) / analyst released |
| `rejected` | analyst declined |

Never touch the OS firewall, routing or other devices. Never block the dashboard, `/api`, `/redlab/api` or any UI.

**Runs** (`runs.py`, `/redlab/api/*`): `POST /runs {scenario_id, params}` validates the scenario and bounds, target validation (§3), acknowledgement of the current terms version (else 428), cooldown (`LAB_COOLDOWN_SECONDS` since this source's last run) and one active run per source (else 409/429). It returns `{run_id, limits, expires_at}` and the run is `ready`. The browser `PATCH`es `running` and progress (`stage`, `sent`, `last_status`) and a final `finished`/`failed`. `POST /runs/{id}/cancel` sets `cancel_requested`; the next `/lab/*` request of that run gets 409 `run_cancelled` and the browser stops. A watchdog closes runs beyond `LAB_MAX_DURATION_SECONDS` as `failed` (reason `timeout`). States shown in the UI: `ready, running, completed, failed, cancelled`, plus the evaluation computed from MongoDB at the end (detection rule ids, alert ids, incident id, blocked/rate-limited counts, verified). The server compares client-reported `sent` with its own `observed.requests`; a mismatch is reported, not hidden. "Completed" means the plan finished, nothing more.

**Clear Lab Activity** (admin only; `/api/lab-control/clear/preview` then `/clear` with `{confirm:"CLEAR", scope:"all"|"run:<id>"}`): set `lab_enabled=false` and wait up to 5 s for in-flight requests, delete only `events, detection_windows, alerts, incidents, incident_logs, lab_runs, response_actions, blocked_sources` in that scope, re-count to verify zero, bump `generation`, restore `lab_enabled`, write the audit entry (who, scope, per-collection counts, result). Preserves users, sessions, assets, settings, allowlist, indicators, ATT&CK data and `audit_logs`. Never `drop` anything, never an unscoped route.

**Reset Lab Environment** (admin only; `/api/lab-control/reset` with `{confirm:"RESET", keep_run_history:false}`): set `reset_in_progress` (new runs refused) → cancel active runs → run Clear (scope `all`) → clear in-memory limiter/SSE queues → release all lab-created blocks → verify baseline (all counts zero, no active run, no blocks) → bump `generation` → re-enable runs only on verified success → audit. On failure leave `reset_in_progress=true`, report what failed and the recovery step; never report success early. Every SSE message carries `generation`; clients drop messages from older generations.

## §11 Authentication, authorisation, security

- First run: `GET /api/auth/state` → `{setup_complete}`. `POST /api/auth/setup` works only while no user exists (atomic check-and-insert), requires `accept_terms:true` with the terms version, password ≥ 12 characters, and creates the admin plus one asset `SENTINEL-X lab decoy service` (criticality `medium`, `created_by:"setup"`). No default credentials anywhere.
- Sessions live in `sessions` (random 32-byte id). Cookie `sx_session`: `HttpOnly`, `SameSite=Lax`, `Secure` when `HTTPS=true`. Absolute expiry `SESSION_ABSOLUTE_HOURS`, idle expiry `SESSION_IDLE_MINUTES`, both enforced server-side on every request. Logout deletes the session.
- CSRF: `/api/auth/me` and login return the session's `csrf_token`; every POST/PATCH/PUT/DELETE must send it in `X-CSRF-Token` (constant-time compare). Missing/wrong → 403.
- Login throttling: 5 failed attempts per (source IP, username) in 5 minutes → 429 for the rest of the window. Counted from `audit_logs`.
- Password hashing: Argon2id. Never log credentials.
- Headers on the admin app: CSP `default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.

| Capability | analyst | admin |
|---|:-:|:-:|
| Read everything except user list | ✓ | ✓ |
| Acknowledge/close alerts, status changes, notes | ✓ | ✓ |
| Approve/reject/release/extend response actions | ✓ | ✓ |
| Run AI Analyst, export report | ✓ | ✓ |
| Users, assets, threat indicators (write) | | ✓ |
| Allowlist, kill switch, Clear, Reset, settings | | ✓ |

Audit these actions at minimum: setup, login success/failure/lockout, logout, user/asset/indicator changes, alert and incident status changes, notes, every response proposal/approval/application/verification/release/expiry, kill switch, allowlist changes, Clear, Reset, report export, terms acknowledgement (version, timestamp, source IP).

## §12 Real-time

`GET /api/stream` (SSE, session required). Named messages, each `{id, generation, data}` with monotonic `id`: `event` (batched at most every 500 ms), `alert`, `incident`, `risk`, `response`, `block`, `graph`, `health`, `reset`. Heartbeat comment every 15 s. Client: initial REST load → subscribe → drop duplicate ids and old generations → on reconnect (exponential backoff 1, 2, 4, 8, max 15 s) reload authoritative REST state; after 2 failed attempts poll the relevant endpoint every 5 s. A header indicator shows `Live`, `Reconnecting`, `Polling` or `Offline` plus the time of the last message. Never replay history as new detections. Client buffers are bounded (`MAX_LIVE_FEED_ITEMS`).

## §13 API contract (implement exactly these routes; no duplicates)

**Lab (`/lab`, no auth):** `GET /lab/health`, `GET /lab/whoami` → `{source_ip, via, server_time, lab_enabled, blocked, block_expires_at}`, `GET /lab/ping`, `POST /lab/login` (always 401), `GET|POST /lab/search`, `GET /lab/api/items`, `GET /lab/api/items/{id}`, `GET /lab/{path:path}` (decoy).

**REDLAB (`/redlab/api`):** `GET /scenarios`, `GET /config`, `GET /status`, `POST /acknowledge`, `POST /runs`, `GET /runs`, `GET /runs/{id}`, `PATCH /runs/{id}`, `POST /runs/{id}/cancel`.

**Admin (`/api`, session + CSRF):**

| Area | Routes |
|---|---|
| auth/system | `GET /health` (public), `GET /auth/state`, `POST /auth/setup`, `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `GET /stream`, `GET /settings`, `GET /legal/{terms\|privacy}` (public) |
| overview | `GET /dashboard?range=15m\|1h\|24h\|7d`, `GET /events` (paginated, filters), `GET /network/summary?range=` |
| alerts | `GET /alerts`, `PATCH /alerts/{id}` |
| incidents | `GET /incidents`, `GET /incidents/{id}`, `GET /incidents/{id}/events`, `GET /incidents/{id}/log`, `PATCH /incidents/{id}`, `POST /incidents/{id}/notes`, `GET /incidents/{id}/report?format=json\|md` |
| response | `GET /response/actions`, `POST /response/actions`, `POST /response/actions/{id}/approve`, `POST /response/actions/{id}/reject`, `GET /response/blocks`, `POST /response/blocks/{ip}/release`, `POST /response/blocks/{ip}/extend` |
| lab control | `GET /lab-control/state`, `POST /lab-control/stop`, `POST /lab-control/start`, `GET\|PUT /lab-control/allowlist`, `POST /lab-control/clear/preview`, `POST /lab-control/clear`, `POST /lab-control/reset` |
| records | `GET\|POST /assets`, `PATCH\|DELETE /assets/{id}`, `GET\|POST /users`, `PATCH /users/{id}`, `GET /audit`, `GET /rules` |
| intelligence | `GET /attack/techniques`, `GET /attack/coverage`, `GET\|POST /threat-intel`, `GET /threat-intel/match?value=`, `GET /graph?range=`, `POST /analyst/investigate` |

Lab-control routes live under `/api/lab-control`, never under `/lab`, because `/lab/*` is the public decoy surface.

## §14 Defense Center UI

**Character:** an operations console, not a landing page. Restrained charcoal surfaces, compact density, one steel-teal accent. Define the tokens once in `src/styles/tokens.css` and map them in `tailwind.config.js`; components use tokens only.

| Token | Value | | Token | Value |
|---|---|---|---|---|
| bg | `#0E1116` | | accent | `#3FA7B5` |
| surface | `#151A21` | | critical | `#E5484D` |
| raised | `#1C232C` | | high | `#F0883E` |
| border | `#2A323D` | | medium | `#D9A441` |
| text | `#E6EAF0` | | low | `#4C9BD1` |
| muted | `#9AA5B1` | | info | `#7C8896` |

Type: IBM Plex Sans (UI), IBM Plex Mono (IPs, ids, hashes, logs), tabular numerals on every numeric column. 4 px spacing scale, 1 px borders, 4–6 px radius, flat surfaces, shadow only on drawers and dialogs. Green only for a verified positive outcome; red only for critical or destructive; amber for warning.

**Forbidden:** gradients (decorative or text), purple/violet/indigo, glassmorphism, orbs, animated grids, emoji as icons, marketing copy, identical oversized shadowed cards, sample numbers, stock avatars.

**UI improvements required over the previous build:**
1. A persistent top bar: product name, one **global time range** (15m / 1h / 24h / 7d) that drives every dashboard panel, health pills (API, MongoDB, stream state with last-message time), signed-in user and role.
2. Triage-first dashboard: the incident queue sits above the charts.
3. Every metric panel states its definition and window (for example "Occurrences, last 1 h"). Occurrences, event groups, alerts and incidents are never conflated.
4. Row detail opens in a right-hand **drawer** (Esc closes), so list context is not lost; full pages only for incident detail.
5. One `SeverityChip` (colour + icon + text), one `IpCell` (mono, copy button), one `TimeCell` (relative text, absolute on focus/hover and `title`), one `DataTable` (sticky header, sortable columns, server pagination, filter chips, keyboard focus, compact/comfortable toggle), one `EmptyState` (what is empty and the next action), one `ErrorState` (message + retry), one `StaleBanner`.
6. A new live row gets a highlight of at most 200 ms; reduced-motion disables it.
7. A print stylesheet for the incident report.

**Layout:** left sidebar (grouped: Monitor, Investigate, Respond, Administer), top bar, content with a 12-column grid and 16 px gutters.

**Dashboard panels (all from `/api/dashboard`, defined in §13):** KPI strip with six compact tiles (occurrences, event groups, open alerts split critical/high, open incidents, active blocks, detection latency median/p95 with sample count — hidden as "n = 0" when unmeasured); event volume stacked bar by severity (recharts); top rules; incident queue ordered by effective risk; active containment with live expiry countdown; live event feed (columns: time, source IP, type, endpoint, method, severity, rule, action, status); risk trend from stored `risk_history`.

**Pages** (a page not yet built is not in the nav): Dashboard · Incidents (list, detail) · Alerts · Assets · Users · Network (aggregations over `events`: top sources, endpoints, methods, status codes, timeline, filterable event table; no separate network collection) · Threat Intelligence · MITRE ATT&CK · Attack Graph · Detection Rules (read-only from `/api/rules`: id, category, active parameters, severity, techniques, test reference, 24 h trigger count) · AI Analyst · Response (proposals with Approve/Reject, active blocks with Release/Extend, history, kill-switch state) · Audit Logs · Settings (DB status, active limits, retention, lab state, allowlist, Clear/Reset dialogs with preview counts and typed confirmation) · Terms · Privacy · Login/Setup.

**Incident detail:** header (id, status control, severity chip, effective risk score with factor table showing points and detail), then sections: summary, timeline, alerts, paginated evidence, consolidated log (with the five separate totals), ATT&CK (or "no direct mapping" with reason), response history, notes, Report (opens a printable view). All attacker-controlled strings (user agent, path, marker, username) render as text; a test asserts a `<script>` marker appears literally.

**Every page:** loading skeleton, empty state, error state, stale/disconnected banner, keyboard-reachable controls, visible focus ring, WCAG AA contrast, `prefers-reduced-motion` respected.

**Copy:** short, specific, factual. No "AI-powered", "next-gen", "seamless", exclamation marks or hype.

## §15 REDLAB

**Character:** a terminal-driven cyber range. Glossy black surfaces, thin warm-red borders, restrained neon-red accents on active and critical controls only.

| Token | Value | | Token | Value |
|---|---|---|---|---|
| bg | `#090B11` | | neon red | `#F9103A` |
| surface | `#13151D` | | coral | `#F96246` |
| raised | `#1B1118` | | warm highlight | `#FFEBB9` |
| border | `#30232A` | | text / muted | `#F4F6FA` / `#A5A7B0` |

Gloss = `inset 0 1px 0 rgba(255,235,185,.06)` on raised surfaces plus a 1 px red-tinted border. Glow = `0 0 0 1px #F9103A, 0 0 12px rgba(249,16,58,.35)` on the one active control only. No purple, no gradient cards, no decorative grid or orbs, no emoji, no CDN.

**Desktop layout:** left column = scenario library (search, category chips with counts, scenario list); centre = scenario panel (purpose, expected defensive signal, target, bounded parameters, limits, pre-run review, Run / Stop); right = stage pipeline (real stage state and timestamps) above run history timeline; bottom = terminal (bounded to `MAX_TERMINAL_LINES`, repeated lines summarised). **Mobile (< 600 px):** one column with a bottom tab bar (Library · Scenario · Terminal · History), 48 px touch targets, no hover-only controls, status strip always visible (connection, source IP, last HTTP status, blocked?).

**Scenario library** — data-driven from `GET /redlab/api/scenarios` (definitions live once in `backend/app/scenarios.py`; the browser executes the plan and the backend tests execute the same plan). A definition holds: `id, category, title, purpose, expected_rules` (empty list for negative controls), `target_paths`, `params` (name, default, min, max), `plan` (ordered stages `{stage, method, path or paths[], count, delay_ms, headers?, body_template?}` with `{i}` / `{id}` placeholders), `limits`, `status`. Selecting a scenario only opens it; nothing runs until the user confirms Run.

| id | Category | Plan (defaults) | Expected |
|---|---|---|---|
| `auth-burst` | authentication | 8 × POST `/lab/login`, fake usernames, fixed fake password marker, 150 ms | `DET-AUTH` |
| `auth-below-threshold` | authentication (control) | 3 × same | none |
| `recon-probe` | reconnaissance | 8 decoy paths, 100 ms | `DET-RECON` |
| `recon-sensitive-paths` | reconnaissance | `.env`, `.git/config`, `backup`, `config.json` | `DET-RECON` |
| `recon-below-threshold` | reconnaissance (control) | 3 paths | none |
| `injection-sqli` / `-xss` / `-cmd` | injection | 3 / 2 / 1 inert marker requests to `/lab/search` | `DET-INJ` |
| `injection-all` | injection | all six markers | `DET-INJ` |
| `request-burst` | request rate | 60 × GET `/lab/ping`, 0 ms | `DET-RATE` |
| `request-below-threshold` | request rate (control) | 15 × GET | none |
| `suspicious-ua-sqlmap` / `-nikto` | user agent | 5 × GET `/lab/ping` with `X-Lab-Simulated-UA` | `DET-UA` |
| `api-enumeration` | API abuse | ids 1…15 on `/lab/api/items/{id}`, 100 ms | `DET-API` |
| `api-below-threshold` | API abuse (control) | ids 1…4 | none |
| `full-campaign` | multi-stage | auth 8, recon 8, injection 3, burst 60, UA 3, API 12, 3 s pauses (total 94 requests, within 200) | all above + `DET-MULTI` |

Negative controls prove the detector does not fire below threshold. Marker strings are inert text such as `SXLAB-SQLI-TEST-7f3a' OR '1'='1`, `<script>SXLAB-XSS-TEST-7f3a</script>`, `; SXLAB-CMD-TEST-7f3a`.

**Run flow (UI):** choose scenario → health check (`/lab/health`) → `/lab/whoami` shows the source IP the server sees → pre-run review (target, limits, expected rules) → first-time acknowledgement → explicit **Run**. The browser loop uses `fetch(url, {mode:"cors", credentials:"omit", cache:"no-store", signal})`, sends `X-Lab-Run-Id/-Scenario/-Step`, honours the plan's delays, runs strictly one request at a time (`LAB_MAX_CONCURRENCY=1`), treats 403/429 as results to display (not failures), stops on 409 `run_cancelled`/`run_budget_exceeded`, and **Stop** aborts the `AbortController` and calls the cancel route. After the plan, it reads the run record from the server and shows three separate lines: **Execution** (completed/failed/cancelled), **Detection** (rule ids, alert ids, incident id, or "no alert"), **Response** (blocked/rate-limited counts, verified or not). A control scenario that raises no alert is shown as a pass for the detector, not an error.

**Terminal** (pure parser in `src/lib/terminal.js`, unit-tested with vitest). Grammar, exact: `help`, `list [category]`, `show <id>`, `target <url>`, `configure <id> <param>=<value>…`, `run <id>`, `status`, `history`, `stop`. Unknown or malformed input prints a validation message and has no side effect. No shell, `eval`, `Function`, user scripts, or OS access. `target` accepts only `http(s)` URLs whose host is loopback, `localhost` or RFC1918 (the server enforces the same).

**Clear Lab Activity / Reset Lab Environment** are Defense Center admin functions (§10). REDLAB shows read-only status and a link to the Defense Center Settings; it never holds admin credentials, which keeps the admin API same-origin only.

## §16 Intelligence

**ATT&CK:** `scripts/build_attack_subset.py` downloads the official Enterprise STIX bundle (verify the current URL; the `mitre-attack/attack-stix-data` repository on GitHub is the usual source) and writes `backend/app/data/attack_techniques.json` with `attack_version`, `retrieved_on` and only the techniques the project maps. A test asserts every technique id and name used in code exists in that file. Candidate mappings to **validate against the dataset** (use the parent technique if a sub-technique is missing; "no direct mapping" is a valid result):

| Rule | Maps to | Only when |
|---|---|---|
| `DET-AUTH` | T1110 (T1110.001 one username repeated; T1110.003 ≥ 3 distinct usernames) | evidence condition holds |
| `DET-RECON` | T1595 (T1595.003 wordlist-style path probing) | always for this rule |
| `DET-INJ` | T1190 | marker hit on a `/lab` endpoint |
| `DET-RATE` | T1499 (parent only; no sub-technique asserted) | rate threshold crossed |
| `DET-UA` | T1595.002 | signature identifies a scanning tool |
| `DET-API`, `DET-MULTI` | none | show reason "no direct mapping" (`DET-MULTI` shows its constituent techniques) |

Coverage view lists only techniques covered by implemented, tested rules. UI shows version and retrieval date.

**Threat intelligence:** default provider is the local `threat_indicators.json` seeded into MongoDB. Seed only lab-authored indicators (marker patterns, scanner UA signatures) with `provenance:"lab-authored"`; admins may add indicators (for example a source IP) through the UI, stored with `provenance:"operator-added"`. No invented real-world indicators. Columns: indicator, type, source, provenance, confidence, first/last seen, tags. Private and loopback addresses are never sent anywhere; no outbound lookups exist in this build.

**Attack graph:** `GET /api/graph` derives nodes from stored records only: `source` (IP), `service` (decoy service), `api` (when API events exist), `asset`, `incident`; edges `requested` (source→service/api, with count), `triggered` (source→incident), `affected` (incident→asset). Layout is a deterministic left-to-right column layout in plain SVG (sources, services/APIs, incidents, assets) with pan/zoom (viewBox + wheel/drag), node detail panel with record ids, live refresh on `graph` messages. One source and four rule hits must look sparse and honest.

**AI Analyst:** `POST /api/analyst/investigate {incident_id}` retrieves the incident, alerts, event groups, asset, indicator matches, ATT&CK mappings and graph neighbours, then returns `observed[]` (`{text, refs[]}`), `interpretation[]` (`{text, confidence, basis_refs[], gaps[]}`) and `proposed_actions[]`. A validator drops or flags any `ref` not present in the retrieved set; a test covers a fabricated id. Deterministic templates, no LLM, works offline. Proposals become `response_actions` only after an authenticated Approve click (audited).

## §17 Reports, retention, legal

- **Report:** `GET /api/incidents/{id}/report?format=json|md`: summary, scope, time range, severity, risk with factors, major transitions, rules, ATT&CK, response and verification, the five totals, data gaps, at most `REPORT_MAX_EVIDENCE_ITEMS` evidence references; truncate to `REPORT_MAX_BYTES` and say so. A printable page renders the same data (browser "Save as PDF").
- **Retention:** TTL on `events` and `detection_windows` via `expires_at`; `scripts/purge.py` deletes audit records older than `RETENTION_DAYS_AUDIT` only with `--include-audit`; incidents, alerts-of-open-incidents and response history are not TTL'd. Test the purge.
- **Legal:** `legal/terms.md` and `legal/privacy.md` (front-matter `version`) rendered at `/terms` and `/privacy` in both apps with `react-markdown`. Operator, contact and governing law come from config; unset shows "Not configured". Footer links on every page. REDLAB requires the acceptable-use acknowledgement (own devices only, predefined simulated traffic only, no third-party targets) before the first run and again when the version changes; the Defense Center setup requires it before creating the admin. Write `docs/DATA-INVENTORY.md` from the actual code and fields first, then the policy text from it; claim nothing the code does not do; no legal-compliance claims; `docs/LEGAL-NOTES.md` states these are student-project templates, not legal advice.

## §18 Testing and quality gates

Backend (`pytest`, real MongoDB, frozen clock): each rule at threshold −1, threshold, threshold +1; scenario-alignment test (every plan fires its expected rules, controls fire none); risk vectors (§8); fingerprint grouping and counts; 20 similar requests → exact `occurrence_count`, one deduplicated alert, one incident, one log; distinct sources stay distinct; incident persistence across a re-created app; containment (block, 429, TTL expiry at request time, allowlist, `whoami` never blocked, verification on first blocked request); CORS allow/deny/preflight, and that 403/429/409 responses keep CORS headers; socket peer vs trusted-proxy XFF; body/header limits; target validation; run budget, cancel, cooldown, acknowledgement gate; auth setup-once, session absolute/idle expiry, CSRF, role denial, login lockout; Clear/Reset scope, permission, audit preserved, idempotent retry, fresh run afterwards; citation validator; ATT&CK dataset check; purge; report caps; escaping of hostile strings; MongoDB down → 503/degraded.

Frontend: `vitest` for the terminal parser and the SSE client (dedupe, generation, backoff), `npm run build` for both apps.

High-volume (bounded, in-process): 2 000 inert requests from one source → requests counted exactly, event groups bounded, one incident, one incident log, alerts bounded by rule count, rules fired at correct thresholds; report measured duration. Do not claim scalability.

End-to-end: REDLAB plan → `/lab/*` → event group → rule → alert → one incident → one log → risk factors → proposed action → approve → 403 on next request → verified → audit rows → dashboard API reflects each step → Clear → baseline verified → new run works.

Browser verification with Antigravity's browser agent (if available) or manual steps: both apps load, no console errors, screenshots captured from the running apps for the README. A phone/LAN test is reported as verified only if performed on a real phone; otherwise write the manual steps and mark it unverified.

## §19 Documents (required, real content only)

`README.md` (what it is, architecture diagram, stack, run, phone use, limits, screenshots, future work), `docs/BASELINE.md` (files read, conflicts, assumptions), `docs/TRACEABILITY.md` (every requirement → implementing file → test → `Not implemented | Implemented | Verified`, with evidence), `docs/ARCHITECTURE.md` (components, data flow, short threat model), `docs/DETECTION-RULES.md`, `docs/TESTING.md` (commands and real output), `docs/MOBILE-LAB-SETUP.md` (LAN IP, Private Wi-Fi profile, scoped firewall rule and its removal, guest-Wi-Fi/AP-isolation, VPN/mobile data, macOS/Linux notes), `docs/DEMO-GUIDE.md`, `docs/DATA-INVENTORY.md`, `docs/LEGAL-NOTES.md`. API reference is the generated OpenAPI at `/docs`. Windows firewall example: `New-NetFirewallRule -DisplayName "Sentinel-X Lab 8000/9000" -Direction Inbound -Protocol TCP -LocalPort 8000,9000 -Action Allow -Profile Private -RemoteAddress LocalSubnet`; removal: `Remove-NetFirewallRule -DisplayName "Sentinel-X Lab 8000/9000"`.

## §20 Pitfall checklist (the usual causes of a broken demo)

1. CORS middleware must be outermost; otherwise blocked/limited responses reach the phone without CORS headers.
2. `REDLAB_ALLOWED_ORIGINS` must contain the current LAN IP origin; generate it at start.
3. Run Uvicorn with `--no-proxy-headers`; otherwise a request from `127.0.0.1` can set its own source IP via `X-Forwarded-For`.
4. `MongoClient(..., tz_aware=True)`; naive datetimes break window maths and serialisation.
5. No PyMongo calls inside `async def`; one Uvicorn worker (the SSE hub is in-process).
6. Windows/macOS firewalls drop inbound 8000/9000; guest Wi-Fi and AP isolation block phone → laptop.
7. `0.0.0.0` is not a browsable address; use the printed LAN URL.
8. `/lab/whoami` and `/lab/health` are exempt from containment, so a blocked phone can still display "blocked".
9. Admin lab controls live under `/api/lab-control`, never `/lab`.
10. Thresholds, scenario defaults and expected rules come from one config and are covered by the alignment test.
11. The Vite dev proxy must pass SSE unbuffered; in production the API serves the built UI on the same origin.
12. Browsers cannot set `User-Agent`; use `X-Lab-Simulated-UA` on `/lab/*` only and record which field matched.
13. Event grouping must not reduce counting: every request increments a window.
14. Unique indexes (`alerts`, `incident_logs`, `blocked_sources`) plus a single retry on `DuplicateKeyError` prevent duplicate incidents under concurrent requests.
15. A blocked request is still an event; a 403 response is not proof of "verified" until a request actually received it.
16. Fonts and icons are bundled npm assets; verify no request leaves the machine in default mode.

## §21 Requirement checklist (seed `docs/TRACEABILITY.md` with these 24 rows plus one row per §0-§20 group)

1 Event ingestion including blocked requests · 2 Detection rules aligned to scenario thresholds · 3 Risk scoring · 4 Incident correlation with persisted state · 5 Containment with expiry and audit · 6 Live dashboard with SSE and polling fallback · 7 Incident investigation (timeline, linked alerts, risk reasons, evidence, response history) · 8 AI Analyst (database evidence, audited approvals) · 9 Network page · 10 Attack graph from real relationships · 11 Detection Rules page · 12 REDLAB browser-originated traffic · 13 Mobile/LAN support, CORS, source IP · 14 Threat intelligence · 15 ATT&CK mapping · 16 Reports · 17 Authentication and session expiry · 18 RBAC · 19 CSRF · 20 Audit logs · 21 Simulator safety enforced on the server · 22 Privacy and terms · 23 Automated tests · 24 Documentation.
