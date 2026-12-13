# SENTINEL-X Data Inventory

> Generated directly from actual codebase models and MongoDB collections per SPEC §17 and Phase 6.

This document describes all data elements collected, processed, and stored across the SENTINEL-X platform. SENTINEL-X is a local-only laboratory environment; no telemetry or administrative records are ever transmitted to external cloud endpoints.

---

## 1. MongoDB Collections & Field Inventory

### `events`
Stores aggregated HTTP decoy telemetry grouped by request fingerprint.
- **`_id`** (`str`): Unique SHA-256 fingerprint derived from normalized path, method, and source IP.
- **`source_ip`** (`str`): Client IPv4/IPv6 address.
- **`endpoint`** (`str`): Normalized destination path (e.g., `/lab/login`, `/lab/search`).
- **`method`** (`str`): HTTP method (e.g., `GET`, `POST`).
- **`status_code`** (`int`): Returned HTTP response code (e.g., `200`, `401`, `403`, `429`).
- **`first_seen`** (`datetime`): Timestamp of first request matching this fingerprint.
- **`last_seen`** (`datetime`): Timestamp of most recent request.
- **`occurrence_count`** (`int`): Total count of requests aggregated in this event group.
- **`incident_id`** (`str | null`): Linked incident campaign identifier.
- **`run_id`** (`str | null`): REDLAB simulation run ID if initiated from the simulator.
- **`rule_ids`** (`list[str]`): Detection rules matching this fingerprint.
- **`samples`** (`list[dict]`): Representative bounded samples (max 10) containing query parameters and headers.
- **`action`** (`str`): Ingestion outcome (`normal`, `blocked`, `rate_limited`, `rejected_budget`, `rejected_cancelled`).
- **`severity`** (`str`): Highest severity among triggered rules (`low`, `medium`, `high`, `critical`).
- **`flags`** (`list[str]`): Telemetry flags (`sqli_marker`, `sensitive_path`, `scanner_ua`, etc.).
- **`expires_at`** (`datetime`): Automatic TTL expiration timestamp (7 days retention).

### `detection_windows`
Stores in-memory aggregation buckets for threshold evaluation.
- **`source_ip`** (`str`): Client IP.
- **`rule_id`** (`str`): Evaluated detector rule ID.
- **`bucket_end`** (`datetime`): Time window expiration.
- **`count`** (`int`): Request count inside time window.
- **`distinct_keys`** (`list[str]`): Unique paths or usernames probed.
- **`expires_at`** (`datetime`): Automatic TTL expiration timestamp.

### `alerts`
Stores deduplicated security alerts.
- **`alert_id`** (`str`): Unique identifier (`ALT-XXXXXXXX`).
- **`incident_id`** (`str`): Associated incident key.
- **`rule_id`** (`str`): Detection rule that fired.
- **`category`** (`str`): Attack category.
- **`severity`** (`str`): Alert severity.
- **`status`** (`str`): Triage state (`new`, `acknowledged`, `closed`).
- **`source_ip`** (`str`): Offending source address.
- **`first_seen`** / **`last_seen`** (`datetime`): First and last trigger timestamps.
- **`occurrence_count`** (`int`): Number of times threshold was crossed/sustained.
- **`detection_latency_ms`** (`float`): Pure detector execution time.
- **`evidence_event_ids`** (`list[str]`): Bounded list of contributing event IDs.

### `incidents`
Correlated multi-stage security incident campaigns.
- **`incident_id`** (`str`): Unique identifier (`INC-XXXXXXXX`).
- **`source_ip`** (`str`): Source address of threat campaign.
- **`status`** (`str`): Incident lifecycle state (`open`, `investigating`, `contained`, `resolved`, `closed`).
- **`severity`** (`str`): Incident severity (`low`, `medium`, `high`, `critical`).
- **`risk_score`** (`int`): Raw additive risk score (0–100 cap).
- **`risk_factors`** (`list[dict]`): Deterministic factor breakdown with point values and evidence details.
- **`categories`** (`list[str]`): Set of distinct threat categories involved.
- **`rule_ids`** (`list[str]`): Rules triggered throughout campaign.
- **`technique_ids`** (`list[str]`): MITRE ATT&CK technique IDs derived via evidence conditions.
- **`run_ids`** (`list[str]`): Associated REDLAB run identifiers.
- **`asset_id`** (`str`): Targeted asset reference.
- **`first_seen`** / **`last_seen`** (`datetime`): Activity time boundaries.
- **`occurrence_total`** (`int`): Running total of all observed requests across campaign.
- **`notes`** (`list[dict]`): SOC analyst investigation notes.
- **`response_state`** (`str`): Current response state (`none`, `proposed`, `contained`, `released`).

### `incident_logs`
Consolidated immutable log per incident.
- **`incident_id`** (`str`): Unique index key.
- **`summary`** (`str`): Concise operational summary.
- **`totals`** (`dict`): Five separate operational counts (`observed`, `groups`, `samples`, `alerts`, `rejected`).
- **`risk_history`** (`list[dict]`): Historical risk score checkpoints.
- **`transitions`** (`list[dict]`): Lifecycle state transitions and audited approvals.
- **`truncated`** (`bool`): Flag indicating if history entries exceeded maximum limit (50).

### `response_actions`
Active and historical containment operations.
- **`action_id`** (`str`): Unique identifier (`ACT-XXXXXXXX`).
- **`incident_id`** (`str`): Incident reference.
- **`source_ip`** (`str`): Target address for containment.
- **`action_type`** (`str`): Action type (`block_source`, `rate_limit`).
- **`state`** (`str`): Lifecycle state (`proposed`, `applied`, `verified`, `released`, `expired`, `rejected`).
- **`created_at`** / **`expires_at`** (`datetime`): Validity window and TTL countdown.
- **`approved_by`** / **`rejected_by`** (`str | null`): Operator attribution.
- **`verified_event_id`** (`str | null`): Real event fingerprint confirming enforcement.

### `blocked_sources`
Enforced containment table for low-latency middleware checks.
- **`source_ip`** (`str`): Blocked IP address.
- **`expires_at`** (`datetime`): TTL expiration timestamp.
- **`incident_id`** / **`action_id`** (`str`): Originating records.

### `users`
SOC operator accounts.
- **`username`** (`str`): User handle.
- **`password_hash`** (`str`): Secure Argon2id password hash.
- **`role`** (`str`): RBAC role (`admin`, `analyst`).
- **`active`** (`bool`): Account active flag.
- **`created_at`** / **`last_login_at`** (`datetime`): Account timestamps.

### `sessions`
Active operator sessions.
- **`session_id`** (`str`): Cryptographically secure random 32-byte hex token.
- **`csrf_token`** (`str`): Session-bound CSRF token.
- **`created_at`** / **`last_active_at`** / **`expires_at`** (`datetime`): Session lifetime boundaries.

### `audit_logs`
Immutable append-only audit trail.
- **`ts`** (`datetime`): UTC event timestamp.
- **`actor`** (`str`): Authenticated user handle or system worker.
- **`action`** (`str`): Audited operation.
- **`target`** (`str`): Affected resource.
- **`outcome`** (`str`): Result status (`success`, `failed`, `denied`).
- **`detail`** (`dict`): Sanitized metadata with all credentials and secrets redacted.
- **`source_ip`** (`str`): Originating operator IP.

---

## 2. Explicit Non-Collection & Privacy Protections

1. **Decoy Passwords**: Decoy login endpoints evaluate user credentials strictly in memory; plaintext passwords entered during authentication burst testing are never written to any database, file, or log.
2. **Payload Sanitization**: Request bodies exceeding 16 KB are rejected outright (`413 Payload Too Large`); query markers are truncated to 120 characters before indexing.
3. **Sensitive Headers**: Client `Authorization` and `Cookie` headers are stripped from stored sample groups.
4. **Offline Isolation**: No user metadata, source IPs, or incident summaries are ever transmitted off the host machine.
