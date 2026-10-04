"""
detection/rules.py — Detection rules as pure functions over events + sliding windows.

Each rule is an independent module function.  Parameters come from settings.
Rules return a DetectionResult (or None if no trigger).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from config.settings import settings


# ── Result type ───────────────────────────────────────────────────────────────

@dataclass
class DetectionResult:
    rule_name: str
    severity: str
    risk_score: int
    risk_factors: List[Dict[str, Any]]
    evidence: Dict[str, Any]
    dedup_key: str


# ── Sliding window helper ──────────────────────────────────────────────────────

def _in_window(events: List[Dict], window_seconds: int, now: datetime) -> List[Dict]:
    """Return only events within the sliding window."""
    cutoff = now.timestamp() - window_seconds
    return [e for e in events if e.get("ts", 0) >= cutoff]


# ── Known scanner/tool User-Agent patterns (documented list) ──────────────────

UA_SCANNER_PATTERNS: List[re.Pattern] = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"nikto",
        r"sqlmap",
        r"nmap",
        r"masscan",
        r"zgrab",
        r"gobuster",
        r"dirbuster",
        r"wfuzz",
        r"burpsuite",
        r"python-requests",
        r"go-http-client",
        r"curl/",
        r"wget/",
        r"nuclei",
        r"metasploit",
    ]
]

# ── Injection marker patterns (inert — never executed) ────────────────────────

INJECTION_MARKERS: List[re.Pattern] = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"SXLAB-SQLI-TEST-[0-9a-f]{4}",
        r"SXLAB-XSS-TEST-[0-9a-f]{4}",
        r"SXLAB-CMDI-TEST-[0-9a-f]{4}",
    ]
]

# ── Sensitive decoy paths ─────────────────────────────────────────────────────

SENSITIVE_PATHS: List[str] = [
    "/lab/admin",
    "/lab/backup",
    "/lab/.env",
    "/lab/config",
    "/lab/passwd",
    "/lab/shadow",
    "/lab/wp-login",
    "/lab/phpmyadmin",
    "/lab/.git",
    "/lab/api/v1/internal",
]


def _dedup_key(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:32]


# ── Rule 1: Authentication burst ──────────────────────────────────────────────

def check_auth_burst(
    source_ip: str,
    event: Dict,
    window_events: List[Dict],
    now: Optional[datetime] = None,
) -> Optional[DetectionResult]:
    """
    Rationale: Multiple failed login attempts from one source in a short window
    indicate a brute-force or credential-stuffing attack.
    Threshold: AUTH_BURST_COUNT attempts in AUTH_BURST_WINDOW_SECONDS.
    ATT&CK: T1110 (Brute Force).
    """
    if event.get("endpoint") != "/lab/login" or event.get("method") != "POST":
        return None
    now = now or datetime.now(timezone.utc)
    recent = _in_window(window_events, settings.auth_burst_window_seconds, now)
    login_attempts = [
        e for e in recent
        if e.get("endpoint") == "/lab/login" and e.get("method") == "POST"
    ]
    count = len(login_attempts) + 1  # +1 for current event
    if count < settings.auth_burst_count:
        return None
    factors = [
        {"factor": "auth_burst", "points": settings.risk_weight_auth_burst,
         "detail": f"+{settings.risk_weight_auth_burst} repeated authentication failures ({count} in {settings.auth_burst_window_seconds}s)"},
    ]
    return DetectionResult(
        rule_name="auth_burst",
        severity="high",
        risk_score=settings.risk_weight_auth_burst,
        risk_factors=factors,
        evidence={"attempt_count": count, "window_seconds": settings.auth_burst_window_seconds},
        dedup_key=_dedup_key(source_ip, "auth_burst", str(int(now.timestamp() // settings.auth_burst_window_seconds))),
    )


# ── Rule 2: Reconnaissance probe ──────────────────────────────────────────────

def check_recon(
    source_ip: str,
    event: Dict,
    window_events: List[Dict],
    now: Optional[datetime] = None,
) -> Optional[DetectionResult]:
    """
    Rationale: Sequential requests to multiple decoy paths indicate automated
    directory enumeration or resource discovery.
    Threshold: RECON_PATH_COUNT distinct paths in RECON_WINDOW_SECONDS, or
               any hit on the sensitive-path list.
    ATT&CK: T1595.002 (Active Scanning: Vulnerability Scanning).
    """
    now = now or datetime.now(timezone.utc)
    endpoint = event.get("endpoint", "")
    is_sensitive = endpoint in SENSITIVE_PATHS
    recent = _in_window(window_events, settings.recon_window_seconds, now)
    distinct_paths = {e.get("endpoint") for e in recent} | {endpoint}
    above_threshold = len(distinct_paths) >= settings.recon_path_count

    if not is_sensitive and not above_threshold:
        return None

    trigger = "sensitive_path" if is_sensitive else "path_count"
    factors = [
        {"factor": "recon", "points": settings.risk_weight_recon,
         "detail": f"+{settings.risk_weight_recon} reconnaissance ({trigger}, {len(distinct_paths)} distinct paths in {settings.recon_window_seconds}s)"},
    ]
    return DetectionResult(
        rule_name="recon",
        severity="medium" if not is_sensitive else "high",
        risk_score=settings.risk_weight_recon,
        risk_factors=factors,
        evidence={"distinct_paths": list(distinct_paths), "trigger": trigger},
        dedup_key=_dedup_key(source_ip, "recon", str(int(now.timestamp() // settings.recon_window_seconds))),
    )


# ── Rule 3: Injection marker ──────────────────────────────────────────────────

def check_injection_marker(
    source_ip: str,
    event: Dict,
    window_events: List[Dict],
    now: Optional[datetime] = None,
) -> Optional[DetectionResult]:
    """
    Rationale: Requests carrying the SXLAB lab marker strings indicate the
    injection test scenario.  Markers are inert strings — never executed.
    ATT&CK: T1190 (Exploit Public-Facing Application).
    """
    body = event.get("body_excerpt", "") or ""
    endpoint = event.get("endpoint", "")
    matched = [p.pattern for p in INJECTION_MARKERS if p.search(body) or p.search(endpoint)]
    if not matched:
        return None
    now = now or datetime.now(timezone.utc)
    factors = [
        {"factor": "injection_marker", "points": settings.risk_weight_injection,
         "detail": f"+{settings.risk_weight_injection} injection marker detected ({matched[0]})"},
    ]
    return DetectionResult(
        rule_name="injection_marker",
        severity="critical",
        risk_score=settings.risk_weight_injection,
        risk_factors=factors,
        evidence={"matched_patterns": matched, "endpoint": endpoint},
        dedup_key=_dedup_key(source_ip, "injection_marker", matched[0] if matched else ""),
    )


# ── Rule 4: Request-rate abuse ────────────────────────────────────────────────

def check_rate_abuse(
    source_ip: str,
    event: Dict,
    window_events: List[Dict],
    now: Optional[datetime] = None,
) -> Optional[DetectionResult]:
    """
    Rationale: High request volume from one source in a short window indicates
    denial-of-service or load-generation behaviour.
    Threshold: RATE_ABUSE_REQUESTS in RATE_ABUSE_WINDOW_SECONDS.
    ATT&CK: T1499.002 (Endpoint Denial of Service: Service Exhaustion Flood).
    """
    now = now or datetime.now(timezone.utc)
    recent = _in_window(window_events, settings.rate_abuse_window_seconds, now)
    count = len(recent) + 1
    if count < settings.rate_abuse_requests:
        return None
    factors = [
        {"factor": "rate_abuse", "points": settings.risk_weight_rate_abuse,
         "detail": f"+{settings.risk_weight_rate_abuse} request-rate abuse ({count} requests in {settings.rate_abuse_window_seconds}s)"},
    ]
    return DetectionResult(
        rule_name="rate_abuse",
        severity="high",
        risk_score=settings.risk_weight_rate_abuse,
        risk_factors=factors,
        evidence={"request_count": count, "window_seconds": settings.rate_abuse_window_seconds},
        dedup_key=_dedup_key(source_ip, "rate_abuse", str(int(now.timestamp() // settings.rate_abuse_window_seconds))),
    )


# ── Rule 5: Suspicious user-agent ─────────────────────────────────────────────

def check_suspicious_ua(
    source_ip: str,
    event: Dict,
    window_events: List[Dict],
    now: Optional[datetime] = None,
) -> Optional[DetectionResult]:
    """
    Rationale: Known scanner and tooling UA strings indicate automated probing.
    For /lab/ routes we also check X-Lab-Simulated-UA (because browsers cannot
    set User-Agent).  The event records which header triggered.
    ATT&CK: No direct mapping — scanner UA alone does not constitute a
    technique; mapped only if the UA identifies a specific tool used for
    a verifiable activity.  Marked unmapped with reason in DETECTION-RULES.md.
    """
    real_ua = event.get("user_agent", "") or ""
    sim_ua = event.get("simulated_ua", "") or ""

    triggered_header = None
    matched_pattern = None
    for p in UA_SCANNER_PATTERNS:
        if p.search(real_ua):
            triggered_header = "User-Agent"
            matched_pattern = p.pattern
            break
        if sim_ua and p.search(sim_ua):
            triggered_header = "X-Lab-Simulated-UA"
            matched_pattern = p.pattern
            break

    if not triggered_header:
        return None
    now = now or datetime.now(timezone.utc)
    factors = [
        {"factor": "suspicious_ua", "points": settings.risk_weight_ua_suspicious,
         "detail": f"+{settings.risk_weight_ua_suspicious} suspicious user-agent matched '{matched_pattern}' via {triggered_header}"},
    ]
    return DetectionResult(
        rule_name="suspicious_ua",
        severity="medium",
        risk_score=settings.risk_weight_ua_suspicious,
        risk_factors=factors,
        evidence={
            "triggered_header": triggered_header,
            "matched_pattern": matched_pattern,
            "real_ua_excerpt": real_ua[:128],
            "sim_ua_excerpt": sim_ua[:128],
        },
        dedup_key=_dedup_key(source_ip, "suspicious_ua", matched_pattern or ""),
    )


# ── Rule 6: API abuse ─────────────────────────────────────────────────────────

def check_api_abuse(
    source_ip: str,
    event: Dict,
    window_events: List[Dict],
    now: Optional[datetime] = None,
) -> Optional[DetectionResult]:
    """
    Rationale: Repeated calls to the decoy API with sequential ID enumeration or
    repeated 4xx responses indicate automated scraping or enumeration.
    Threshold: API_ABUSE_REQUESTS calls to /lab/api/* in API_ABUSE_WINDOW_SECONDS.
    ATT&CK: T1190 only when evidence shows exploitation of a public-facing
    application.  For pure enumeration, marked as T1595.002.
    """
    endpoint = event.get("endpoint", "")
    if not endpoint.startswith("/lab/api/"):
        return None
    now = now or datetime.now(timezone.utc)
    recent = _in_window(window_events, settings.api_abuse_window_seconds, now)
    api_calls = [e for e in recent if str(e.get("endpoint", "")).startswith("/lab/api/")]
    count = len(api_calls) + 1
    if count < settings.api_abuse_requests:
        return None
    factors = [
        {"factor": "api_abuse", "points": settings.risk_weight_api_abuse,
         "detail": f"+{settings.risk_weight_api_abuse} API abuse ({count} calls to /lab/api/* in {settings.api_abuse_window_seconds}s)"},
    ]
    return DetectionResult(
        rule_name="api_abuse",
        severity="high",
        risk_score=settings.risk_weight_api_abuse,
        risk_factors=factors,
        evidence={"api_call_count": count, "endpoint": endpoint, "window_seconds": settings.api_abuse_window_seconds},
        dedup_key=_dedup_key(source_ip, "api_abuse", str(int(now.timestamp() // settings.api_abuse_window_seconds))),
    )


# ── Rule 7: Multi-stage behaviour ─────────────────────────────────────────────

def check_multistage(
    source_ip: str,
    fired_rules_in_window: List[str],
    now: Optional[datetime] = None,
) -> Optional[DetectionResult]:
    """
    Rationale: Two or more different rule categories from one source inside the
    correlation window indicates a multi-stage attack campaign.
    ATT&CK: Composite — see individual rule mappings.
    """
    categories = set(fired_rules_in_window)
    if len(categories) < 2:
        return None
    now = now or datetime.now(timezone.utc)
    factors = [
        {"factor": "multistage_bonus", "points": settings.risk_weight_multistage_bonus,
         "detail": f"+{settings.risk_weight_multistage_bonus} multi-stage behaviour ({len(categories)} distinct attack types: {', '.join(sorted(categories))})"},
    ]
    return DetectionResult(
        rule_name="multistage",
        severity="critical",
        risk_score=settings.risk_weight_multistage_bonus,
        risk_factors=factors,
        evidence={"categories": sorted(categories)},
        dedup_key=_dedup_key(source_ip, "multistage", str(int(now.timestamp() // settings.correlation_window_seconds))),
    )
