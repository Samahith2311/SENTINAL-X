---
version: "1.0"
title: "SENTINEL-X Telemetry and Data Privacy Policy"
updated: "2026-10-18"
---

# SENTINEL-X Privacy Policy

### 1. Telemetry Collection
SENTINEL-X collects HTTP request metadata for defensive security analysis, including:
- Client IP addresses (socket peer IP or trusted proxy header)
- HTTP methods, normalized URL paths, and status codes
- User-Agent strings and simulated testing headers (`X-Lab-*`)
- Sanitized input markers (truncated to a maximum of 120 characters)

### 2. Explicit Non-Collection & Data Safety
- Passwords entered into decoy forms are never persisted or logged.
- Full request bodies exceeding limits and Authorization headers/session cookies are stripped before storage.
- Private subnet IP addresses and local telemetry are never transmitted to external cloud services or third parties.

### 3. Data Retention
- Security telemetry events and detection windows are retained locally for 7 days before automated expiration.
- Audit logs and administrative records are retained for 90 days.
- Operators may clear or reset all synthetic lab telemetry at any time via the Defense Center Settings.

### 4. Contact and Administration
- **Operator Name:** {{OPERATOR_NAME}}
- **Contact:** {{CONTACT_EMAIL}}
- **Governing Law:** {{GOVERNING_LAW}}
