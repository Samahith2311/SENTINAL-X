"""
services/ingest.py — Core event ingestion pipeline.

Receives a raw request event dict, runs all detection rules, scores risk,
persists everything, and fires SSE broadcasts.
"""
from __future__ import annotations

import html
import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from config.settings import settings
from detection.rules import (
    DetectionResult,
    check_auth_burst,
    check_recon,
    check_injection_marker,
    check_rate_abuse,
    check_suspicious_ua,
    check_api_abuse,
    check_multistage,
)
from models.tables import Event, Alert, Detection, BlockedSource, Incident
from services import event_bus
from services.risk_engine import compute_risk, risk_level
from services.correlation import correlate_event

logger = logging.getLogger(__name__)

# In-memory sliding window: source_ip → list of {ts, endpoint, method}
_source_windows: Dict[str, List[Dict]] = {}
# source_ip → list of rule names fired in correlation window
_fired_rules: Dict[str, List[str]] = {}


def _truncate(s: Optional[str], max_len: int = 512) -> Optional[str]:
    if s is None:
        return None
    return s[:max_len]


def _escape(s: Optional[str]) -> Optional[str]:
    if s is None:
        return None
    return html.escape(str(s))


def _get_window(source_ip: str) -> List[Dict]:
    return _source_windows.get(source_ip, [])


def _update_window(source_ip: str, entry: Dict) -> None:
    window = _source_windows.setdefault(source_ip, [])
    window.append(entry)
    # Prune entries older than the longest detection window
    max_window = max(
        settings.auth_burst_window_seconds,
        settings.recon_window_seconds,
        settings.rate_abuse_window_seconds,
        settings.api_abuse_window_seconds,
    )
    cutoff = time.time() - max_window
    _source_windows[source_ip] = [e for e in window if e.get("ts", 0) >= cutoff]


def _update_fired_rules(source_ip: str, rule_name: str) -> List[str]:
    fired = _fired_rules.setdefault(source_ip, [])
    fired.append(rule_name)
    cutoff = time.time() - settings.correlation_window_seconds
    _fired_rules[source_ip] = [r for r in fired if True]  # Rule names don't have timestamps here
    # Simplified: keep all rules fired per source, cleared on incident close
    return _fired_rules[source_ip]


async def ingest_event(raw: Dict[str, Any], db: Session) -> Dict[str, Any]:
    """
    Process one inbound lab event end-to-end.

    Returns a summary dict suitable for the SSE broadcast.
    """
    ingest_ts = datetime.now(timezone.utc)

    source_ip = _truncate(raw.get("source_ip", "0.0.0.0"), 45)
    endpoint = _truncate(raw.get("endpoint", "/"), 512)
    method = _truncate(raw.get("method", "GET"), 16)
    user_agent = _truncate(raw.get("user_agent"), 512)
    simulated_ua = _truncate(raw.get("simulated_ua"), 512)
    body_excerpt = _truncate(raw.get("body_excerpt"), 512)
    lab_run_id = _truncate(raw.get("lab_run_id"), 128)
    lab_scenario = _truncate(raw.get("lab_scenario"), 128)
    lab_step = _truncate(raw.get("lab_step"), 128)

    # Check if source is blocked
    blocked = db.query(BlockedSource).filter(
        BlockedSource.source_ip == source_ip,
        BlockedSource.is_active == True,
    ).first()

    if blocked:
        # Return 403 signal — caller enforces this
        return {
            "blocked": True,
            "source_ip": source_ip,
            "incident_id": blocked.incident_id,
        }

    event_dict = {
        "ts": ingest_ts.timestamp(),
        "endpoint": endpoint,
        "method": method,
        "user_agent": user_agent,
        "simulated_ua": simulated_ua,
        "body_excerpt": body_excerpt,
    }
    window = _get_window(source_ip)

    # Run all detection rules
    detections: List[DetectionResult] = []
    for check_fn in [
        lambda: check_auth_burst(source_ip, event_dict, window, ingest_ts),
        lambda: check_recon(source_ip, event_dict, window, ingest_ts),
        lambda: check_injection_marker(source_ip, event_dict, window, ingest_ts),
        lambda: check_rate_abuse(source_ip, event_dict, window, ingest_ts),
        lambda: check_suspicious_ua(source_ip, event_dict, window, ingest_ts),
        lambda: check_api_burst(source_ip, event_dict, window, ingest_ts) if False else None,  # placeholder
        lambda: check_api_abuse(source_ip, event_dict, window, ingest_ts),
    ]:
        result = check_fn()
        if result:
            detections.append(result)

    # Multi-stage check
    fired_rule_names = [d.rule_name for d in detections]
    if fired_rule_names:
        all_fired = _update_fired_rules(source_ip, fired_rule_names[0])
        ms = check_multistage(source_ip, all_fired, ingest_ts)
        if ms:
            detections.append(ms)

    # Compute combined risk
    total_risk = 0
    all_factors: List[Dict] = []
    for det in detections:
        total_risk += det.risk_score
        all_factors.extend(det.risk_factors)
    total_risk = min(total_risk, 100)
    severity = risk_level(total_risk)
    primary_rule = detections[0].rule_name if detections else None

    alert_committed_at = datetime.now(timezone.utc) if detections else None

    # Persist event
    event_row = Event(
        timestamp=ingest_ts,
        source_ip=source_ip,
        event_type=lab_scenario or "lab_request",
        endpoint=endpoint,
        method=method,
        user_agent=user_agent,
        simulated_ua=simulated_ua,
        severity=severity if detections else "info",
        risk_score=total_risk,
        detection_rule=primary_rule,
        action="blocked" if blocked else ("detected" if detections else "allowed"),
        lab_run_id=lab_run_id,
        lab_scenario=lab_scenario,
        lab_step=lab_step,
        body_excerpt=body_excerpt,
        metadata_={"detections": [d.rule_name for d in detections]},
        ingest_received_at=ingest_ts,
        alert_committed_at=alert_committed_at,
    )
    db.add(event_row)
    db.flush()

    detection_latency_ms = None
    if alert_committed_at and detections:
        detection_latency_ms = int(
            (alert_committed_at - ingest_ts).total_seconds() * 1000
        )

    # Persist detections and alerts
    alert_rows = []
    for det in detections:
        # Dedup: skip if same dedup_key exists within the window
        existing = db.query(Alert).filter(
            Alert.dedup_key == det.dedup_key,
            Alert.source_ip == source_ip,
        ).first()
        if existing:
            continue

        _, scored_factors = compute_risk(
            det.rule_name,
            det.severity,
            repeat_count=len(window),
        )
        alert_row = Alert(
            event_id=event_row.id,
            source_ip=source_ip,
            rule_name=det.rule_name,
            severity=det.severity,
            risk_score=det.risk_score,
            risk_factors=det.risk_factors,
            timestamp=ingest_ts,
            dedup_key=det.dedup_key,
        )
        db.add(alert_row)
        db.flush()
        alert_rows.append(alert_row)

        det_row = Detection(
            event_id=event_row.id,
            alert_id=alert_row.id,
            rule_name=det.rule_name,
            severity=det.severity,
            evidence=det.evidence,
            triggered_at=ingest_ts,
        )
        db.add(det_row)

    # Correlate into incident
    incident_id = None
    if alert_rows:
        incident_id = await correlate_event(source_ip, event_row, alert_rows, total_risk, all_factors, db)

    # Auto-block on critical risk or rate abuse
    should_block = any(d.rule_name in ("rate_abuse", "auth_burst") for d in detections) and total_risk >= 50
    if should_block and not blocked:
        from services.containment import apply_block
        await apply_block(source_ip, primary_rule, incident_id, db)

    db.commit()

    # Update sliding window
    _update_window(source_ip, event_dict)

    # Broadcast to SSE subscribers
    summary = {
        "event_id": event_row.id,
        "timestamp": ingest_ts.isoformat(),
        "source_ip": source_ip,
        "endpoint": endpoint,
        "method": method,
        "severity": severity if detections else "info",
        "detection_rule": primary_rule,
        "risk_score": total_risk,
        "action": event_row.action,
        "incident_id": incident_id,
        "detection_latency_ms": detection_latency_ms,
    }
    await event_bus.broadcast("event", summary)
    if alert_rows:
        await event_bus.broadcast("alert", summary)

    return summary
