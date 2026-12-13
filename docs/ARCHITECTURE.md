# SENTINEL-X System Architecture & Threat Model

## 1. System Overview

SENTINEL-X is a local-first, self-contained Cyber Defense Platform and Intrusion Prevention System (IPS) paired with an isolated Red Team Simulator (**REDLAB**). It operates entirely offline without external dependencies, third-party cloud lookups, or telemetry.

```mermaid
flowchart TB
    subgraph Client Layer
        DC[Defense Center UI<br/>Port 8000 / Vite 5173]
        RL[REDLAB Simulator UI<br/>Port 9000]
        EXT[Attack Tools / Scripts / cURL]
    end

    subgraph Edge & Ingestion
        GW[Gate Middleware<br/>Path/Header/Body Caps]
        OG[Origin Guard Middleware<br/>CSRF / Same-Origin]
        SEC[Security Headers Middleware<br/>CSP / nosniff / Referrer]
        CORS[CORS Middleware<br/>RFC1918 / Localhost]
    end

    subgraph Core Processing Pipeline
        ING[Event Ingestion Engine<br/>app.ingest]
        DET[Pure Detection Rules<br/>app.rules]
        CORR[Incident Correlation Engine<br/>app.incidents]
        RISK[Deterministic Risk Scorer<br/>app.risk]
        RESP[Active Containment Engine<br/>app.response]
        AI[AI Analyst Engine<br/>app.analyst]
    end

    subgraph State & Persistence
        MDB[(MongoDB 7.0<br/>tz_aware=True)]
        SSE[Realtime SSE Broadcast Hub<br/>app.realtime]
    end

    EXT -->|HTTP/REST| CORS
    RL -->|Browser Requests| CORS
    DC -->|API / SSE| OG

    CORS --> SEC
    SEC --> OG
    OG --> GW
    GW -->|Lab Traffic /lab/*| ING

    ING -->|Fingerprint Aggregation| MDB
    ING -->|Evaluation Context| DET
    DET -->|Findings| CORR
    CORR -->|Risk Assessment| RISK
    RISK -->|Score & Vectors| CORR
    CORR -->|Persist Incident & Alerts| MDB
    CORR -->|Auto-containment / Proposals| RESP
    RESP -->|Enforce 403 / IP Block| GW
    AI -->|Grounded Evidence Query| MDB

    ING -.->|Live Event Push| SSE
    CORR -.->|Alert / Incident Push| SSE
    SSE -.->|Server-Sent Events| DC
```

---

## 2. Core Subsystems

### 2.1 Edge & Ingestion Pipeline (`app.main`, `app.ingest`, `app.lab`)
1. **Gate Middleware**:
   - Caps request paths at 200 characters and headers at 512 characters.
   - Enforces a maximum payload body limit (default: 64 KB).
   - Enforces the global kill switch (`lab_enabled`) and reset guard (`reset_in_progress`), rejecting non-exempt requests with `503 Service Unavailable`.
   - Resolves peer IP while respecting `TRUSTED_PROXIES` for `X-Forwarded-For`.
2. **Security Headers Middleware**:
   - Injects `Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
3. **Origin Guard**:
   - Strictly enforces same-origin restrictions on all `/api/*` endpoints except public health and legal documentation.
4. **CORS Middleware**:
   - Outermost layer permitting browser requests from configured REDLAB origins (`http://127.0.0.1:9000`, LAN IPs).
5. **Decoy Surface (`/lab/*`)**:
   - Realistic vulnerable decoy endpoints simulating administrative portals, sensitive files (`.env`, `.git/config`), user directories, and API endpoints.

---

### 2.2 Detection Engine (`app.rules`)
- **Stateless & Deterministic**: Detection logic is decoupled into pure functions accepting a `RuleContext` and returning typed `Finding` objects.
- **Sliding Windows**: Sliding time-window queries against the `detection_windows` collection track source IP behavior across configurable intervals (10s, 30s, 60s).
- **Rule Set**:
  - `DET-AUTH`: Authentication brute-force bursts (default: >= 5 failed attempts in 60s).
  - `DET-RECON`: Decoy probing and directory enumeration (default: >= 5 distinct decoy paths or >= 3 sensitive paths in 60s).
  - `DET-INJ`: Inert test injection markers (`SXLAB-SQLI-*`, `SXLAB-XSS-*`, `SXLAB-CMD-*`) or common exploit shapes.
  - `DET-RATE`: High-frequency traffic bursts (default: >= 40 requests in 10s to `/lab/*`).
  - `DET-UA`: Automated vulnerability scanner User-Agent signatures (`sqlmap`, `nikto`, `gobuster`, `hydra`, etc.).
  - `DET-API`: Decoy API enumeration and parameter scraping (default: >= 10 calls with >= 8 distinct IDs or >= 10 4xx responses).
  - `DET-MULTI`: Multi-stage attack campaigns spanning two or more distinct categories.

---

### 2.3 Incident Correlation & Risk Engine (`app.incidents`, `app.risk`)
- **Incident State Machine**: Incidents follow an atomic state transition model (`open` → `contained` → `resolved`).
- **Deduplication & Grouping**:
  - Raw HTTP requests are aggregated into bounded `events` groups keyed by SHA-1 fingerprint (`source_ip|endpoint|method|event_type|status_code|run_id|minute_bucket`).
  - Alerts are deduplicated per rule per open incident.
- **Deterministic Risk Scoring**:
  - Base category scores are combined with multi-stage multipliers, scanner penalties, decoy weighting, and repeat offender factors.
  - Risk scores range from 0 to 100 and map to discrete severity tiers (`low`, `medium`, `high`, `critical`).

---

### 2.4 Autonomous Response & Active Containment (`app.response`)
- **Containment Actions**:
  - `block_source`: Blocks source IP with a configurable Time-To-Live (default: 300s).
  - `rate_limit`: Throttles source IP with `429 Too Many Requests` and `Retry-After`.
- **Enforcement & Expiry**:
  - Active blocks are enforced at the ingestion gateway with `403 Forbidden` (`{"error":"source_blocked","incident_id":"..."}`).
  - Blocks expire automatically upon TTL expiration checked at request time.
  - `/lab/whoami` and `/lab/health` are exempt from containment, allowing clients to verify their blocked status.
- **Human-in-the-Loop & Auditability**:
  - Response actions can be proposed by the AI Analyst or detection rules and require human operator approval when configured.
  - Every state transition, proposal, approval, and release writes an immutable entry to `audit_logs`.

---

### 2.5 STIX ATT&CK & Attack Graph Engine (`app.intel`, `app.graph`)
- **STIX v20.0 Knowledge Base**: Offline embedded repository of enterprise ATT&CK techniques, tactics, and mitigation controls (`stix_attack.json`).
- **Deterministic SVG Attack Graph**:
  - Graph nodes (Source IP, Tools, Techniques, Assets) and directed edges are computed directly from MongoDB incident evidence.
  - Node coordinates are calculated deterministically across 4 hierarchical tiers without random layout jitter.

---

### 2.6 AI Analyst Subsystem (`app.analyst`)
- **Strict Evidence Grounding**:
  - Generates comprehensive investigation narratives, MITRE mapping, root cause analysis, and containment recommendations.
  - Every factual statement includes a verified citation tag (`[ALERT:...]`, `[EVENT:...]`, `[IOC:...]`, `[TECHNIQUE:...]`).
  - An internal citation validator cross-references citations against MongoDB to guarantee zero hallucinations.

---

### 2.7 REDLAB Adversary Simulator (`redlab/`, `app.scenarios`)
- **In-Browser & Standalone Execution**:
  - 16 curated adversary scenarios covering credential attacks, injection, reconnaissance, API scraping, and multi-stage sequences.
  - Strict safety constraints: rate-limited execution, pre-flight safety gates, run budget caps, and cooldown periods.
  - Peer IP validation ensures traffic targets only loopback or RFC1918 private networks.

---

## 3. Threat Model

### 3.1 Trust Boundaries
1. **Untrusted Adversary Surface (`/lab/*`)**: Open to simulated attacks from test browsers, mobile devices, and scripts on loopback or private LAN.
2. **SOC Defense API (`/api/*`)**: Restricted to authenticated SOC operators (via HTTP-only session cookies and CSRF tokens) and same-origin frontend calls.
3. **Database Layer (`MongoDB`)**: Internal to the host; accessible only by the backend application via parameterized PyMongo drivers.

### 3.2 Attacker Capabilities & Defenses

| Attacker Capability | System Defense | Evidence / Mechanism |
| :--- | :--- | :--- |
| **Volumetric Traffic / DoS** | Gate Middleware & Request Rate Rule | Rate capped at 40 req/10s (`DET-RATE`); requests aggregated by fingerprint; payloads capped at 64 KB. |
| **XSS & Injection Payloads** | Strict Input Sanitization & CSP | Input stored as inert text; Content-Security-Policy blocks inline script evaluation; React frontend auto-escapes DOM output. |
| **CSRF on Defense Controls** | Cryptographic CSRF Tokens | State-changing `/api/*` requests require `X-CSRF-Token` validated in constant-time against session secret. |
| **Brute Force on SOC Auth** | Lockout Policy & Argon2 Hashing | Account locks out after 5 consecutive failed attempts for 15 minutes; passwords hashed with PBKDF2/Argon2. |
| **Data Scraping / API Enumeration** | API Decoy Tracking (`DET-API`) | Tracks distinct ID access across `/lab/api/items*`; triggers alert and containment when threshold breached. |
| **Privilege Escalation** | Strict RBAC Enforcement | Endpoints enforce role hierarchy (`admin` > `analyst` > `viewer`); unprivileged access returns `403 Forbidden`. |
| **Egress / Data Exfiltration** | Complete Offline Isolation | Zero outbound network calls; all assets (fonts, icons, ATT&CK data) bundled locally. |

### 3.3 Non-Goals & Limitations
- **Production Gateway Replacement**: SENTINEL-X is designed as an educational, laboratory, and SOC demonstration platform, not an enterprise perimeter firewall.
- **Encrypted Payload Inspection**: The decoy lab processes plaintext HTTP; TLS termination is assumed to be handled upstream if deployed in HTTPS mode.
