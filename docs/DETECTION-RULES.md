# SENTINEL-X Detection Rules Specification

SENTINEL-X implements seven deterministic detection rules (§4, §7) evaluating incoming decoy traffic against sliding time windows and pattern signatures. All rules are pure functions that produce typed `Finding` objects without side effects.

---

## Detection Rules Catalog

### 1. `DET-AUTH` — Authentication Burst Detected
- **Rule ID**: `DET-AUTH`
- **Category**: `authentication`
- **Severity**: `high`
- **ATT&CK Mapping**: `T1110.001` (Brute Force: Password Guessing)
- **Threshold**: `>= 5` authentication failures (`auth_failed`) from the same source IP in `60s` (`DET_AUTH_WINDOW`).
- **Rationale**: Attackers automating credential guessing against `/lab/login` generate rapid burst failures. Single user typos do not reach the threshold.
- **REDLAB Scenario**: `SCN-AUTH-01` (Credential Spray), `SCN-MULTI-01` (Multi-stage Kill Chain).
- **Negative Control**: `SCN-CTRL-01` (Legitimate single login attempt) fires 0 alerts.

---

### 2. `DET-RECON` — Decoy Reconnaissance Probing Detected
- **Rule ID**: `DET-RECON`
- **Category**: `reconnaissance`
- **Severity**: `medium`
- **ATT&CK Mapping**: `T1595.002` (Active Scanning: Vulnerability Scanning), `T1083` (File and Directory Discovery)
- **Threshold**: `>= 5` distinct decoy paths probed in `60s`, OR `>= 3` sensitive path hits (`/lab/.env`, `/lab/.git/config`, `/lab/backup`, `/lab/config.json`, `/lab/admin`) in `60s`.
- **Rationale**: Automated directory brute-force tools (e.g., `gobuster`, `dirbuster`) access nonexistent decoy routes in rapid succession. Probing known sensitive filenames immediately signals hostile reconnaissance.
- **REDLAB Scenario**: `SCN-RECON-01` (Path Discovery Sweep), `SCN-RECON-02` (Sensitive File Harvest).
- **Negative Control**: `SCN-CTRL-02` (Legitimate static asset fetch) fires 0 alerts.

---

### 3. `DET-INJ` — Injection Marker Detected
- **Rule ID**: `DET-INJ`
- **Category**: `injection`
- **Severity**: `high`
- **ATT&CK Mapping**: `T1190` (Exploit Public-Facing Application), `T1059` (Command and Scripting Interpreter)
- **Threshold**: Any request parameter, query string, or body containing:
  - An inert test marker matching `SXLAB-(SQLI|XSS|CMD)-TEST-[0-9a-f]{4}` (case-insensitive), OR
  - Generic injection shapes (`' OR '1'='1`, `<script`, `; cat /etc/`, etc.).
- **Rationale**: Decoy lab endpoints accept test payloads. Identifying either the controlled lab marker or dangerous syntactic exploit shapes immediately flags injection attempts.
- **REDLAB Scenario**: `SCN-INJ-01` (SQL Injection Probe), `SCN-INJ-02` (XSS Vector Injection), `SCN-INJ-03` (Command Injection Syntax).
- **Negative Control**: `SCN-CTRL-03` (Standard search query with punctuation) fires 0 alerts.

---

### 4. `DET-RATE` — Request Rate Threshold Exceeded
- **Rule ID**: `DET-RATE`
- **Category**: `request rate`
- **Severity**: `medium`
- **ATT&CK Mapping**: `T1499.002` (Endpoint DoS: Service Exhaustion)
- **Threshold**: `>= 40` requests in `10s` (`DET_RATE_WINDOW`) from one source IP to any `/lab/*` endpoints (excluding `/lab/whoami` and `/lab/health`).
- **Rationale**: Automated scrapers, denial-of-service stress tests, and unthrottled fuzzers exceed human interaction speeds.
- **REDLAB Scenario**: `SCN-RATE-01` (High-Volume Burst Flood).
- **Negative Control**: `SCN-CTRL-04` (Human browsing cadence: 5 requests in 10s) fires 0 alerts.

---

### 5. `DET-UA` — Suspicious Scanner User-Agent
- **Rule ID**: `DET-UA`
- **Category**: `user agent`
- **Severity**: `low`
- **ATT&CK Mapping**: `T1595` (Active Scanning)
- **Threshold**: `User-Agent` or `X-Lab-Simulated-UA` contains any known automated scanner tool signature:
  - `sqlmap`, `nikto`, `nmap`, `masscan`, `gobuster`, `dirbuster`, `wfuzz`, `hydra`, `zgrab`.
- **Rationale**: Well-known security assessment and exploitation tools announce themselves in standard configurations. Because browsers cannot override native `User-Agent` headers in fetch requests, the lab also inspects `X-Lab-Simulated-UA`.
- **REDLAB Scenario**: `SCN-UA-01` (Vulnerability Scanner Signature).
- **Negative Control**: `SCN-CTRL-05` (Standard Chrome/Safari/Firefox UA) fires 0 alerts.

---

### 6. `DET-API` — API Decoy Abuse Detected
- **Rule ID**: `DET-API`
- **Category**: `api abuse`
- **Severity**: `medium`
- **ATT&CK Mapping**: `T1057` (Process Discovery / Object Enumeration), `T1119` (Automated Collection)
- **Threshold**:
  - `>= 10` calls to `/lab/api/items*` in `30s` with `>= 8` distinct item IDs enumerated, OR
  - `>= 10` client error (`4xx`) responses observed on API decoys in `30s`.
- **Rationale**: BOLA/IDOR enumeration scripts iterate systematically over integer or UUID identifier ranges, generating either rapid distinct ID requests or elevated 404/400 errors.
- **REDLAB Scenario**: `SCN-API-01` (BOLA / Item Identifier Enumeration).
- **Negative Control**: `SCN-CTRL-06` (Viewing 2 standard item pages) fires 0 alerts.

---

### 7. `DET-MULTI` — Multi-Stage Attack Campaign Correlated
- **Rule ID**: `DET-MULTI`
- **Category**: `multi-stage`
- **Severity**: `critical`
- **ATT&CK Mapping**: `T1589` (Gather Victim Identity Information), `T1110` (Brute Force), `T1190` (Exploit Public-Facing Application)
- **Threshold**: Incident already associates alerts spanning `>= 2` distinct categories (excluding `multi-stage`).
- **Rationale**: Advanced threat actors combine reconnaissance, credential testing, and injection attempts into structured multi-stage kill chains. Correlating multiple distinct attack modalities indicates high-intent active adversary operations.
- **REDLAB Scenario**: `SCN-MULTI-01` (Reconnaissance + Brute Force + Command Injection).
- **Negative Control**: Single-vector attacks fire their specific rule but never trigger `DET-MULTI`.

---

## Thresholds Configuration Table

All thresholds and sliding window intervals are defined in `backend/app/config.py` and are dynamically configurable via environment variables:

| Setting Key | Default Value | Window | Description |
| :--- | :--- | :--- | :--- |
| `DET_AUTH_THRESHOLD` | `5` failures | `60s` | Burst failed logins required to fire `DET-AUTH` |
| `DET_RECON_DISTINCT` | `5` paths | `60s` | Distinct decoy paths required for `DET-RECON` |
| `DET_RECON_SENSITIVE` | `3` paths | `60s` | Sensitive decoy files required for `DET-RECON` |
| `DET_RATE_THRESHOLD` | `40` requests | `10s` | Requests required to fire `DET-RATE` |
| `DET_API_CALLS` | `10` requests | `30s` | Minimum API calls to evaluate ID diversity |
| `DET_API_DISTINCT_IDS` | `8` distinct IDs | `30s` | Unique identifiers required for `DET-API` |
| `DET_API_4XX` | `10` errors | `30s` | Error count required to fire `DET-API` on 4xx flood |
| `DET_MULTISTAGE_CATEGORIES` | `2` categories | N/A | Distinct alert categories to trigger `DET-MULTI` |
