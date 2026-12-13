---
version: "1.0"
title: "SENTINEL-X Acceptable Use and Lab Terms"
updated: "2026-10-18"
---

# SENTINEL-X Acceptable Use Terms

### 1. Scope and Purpose
SENTINEL-X is an educational security telemetry monitoring console and controlled attack simulation environment (REDLAB). It is designed strictly for local demonstration, learning, and research on private, authorized hardware.

### 2. Authorized Targets Only
Simulated attack workflows (REDLAB) may only be executed against local loopback interfaces (`127.0.0.1`, `localhost`) or explicitly authorized RFC1918 private subnet devices under your direct administrative ownership and control. Targeting external, third-party, or unapproved network services is strictly prohibited.

### 3. Predefined Traffic Only
REDLAB generates only predefined synthetic test requests containing inert markers. Modification of traffic generators to target unconsenting third parties or inject malicious payloads is a violation of these terms.

### 4. Application-Level Containment Notice
Defensive containment actions (blocks and rate limits) executed by SENTINEL-X operate at the application and HTTP reverse proxy middleware layer. They do not alter operating system firewall rules, packet filters, or hardware routing tables.

### 5. Operator Information
- **Operator Name:** {{OPERATOR_NAME}}
- **Contact:** {{CONTACT_EMAIL}}
- **Governing Law:** {{GOVERNING_LAW}}
