"""
services/ingest.py — Core event ingestion pipeline.

Receives raw request metadata, evaluates detection rules against database-backed sliding windows,
computes explainable risk scores, correlates campaigns, persists events and network telemetry,
enforces containment, and broadcasts real-time SSE updates.
"""
from __future__ import annotations

import html
import logging
from datetime import datetime, timezone, timedelta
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
from models.tables import Event, NetworkEvent, Alert, Detection, BlockedSource, Incident
from services import event_bus
from services.risk_engine import compute_risk, risk_level
from services.correlation import correlate_event
from services.containment import is_blocked, apply_block

logger = logging.getLogger(__name__)


def _truncate(s: Optional[str], max_len: int = 512) -> Optional[str]:
    if s is None:
        return None
    return str(s)[:max_len]


def _escape(s: Optional[str]) -> Optional[str]:
    if s is None:
        return None
    return html.escape(str(s))


async def ingest_event(raw: Dict[str, Any], db: Session) -> Dict[str, Any]:
    """
    Process one inbound lab event end-to-end.
    Returns a summary dict suitable for caller responses and SSE broadcasts.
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

    protocol = _truncate(raw.get("protocol", "HTTP/1.1"), 16)
    dest_port = raw.get("dest_port", 8000)
    xff_header = _truncate(raw.get("xff_header"), 512)
    xff_trusted = bool(raw.get("xff_trusted", False))

    # 1. Check if source is blocked (with request-time TTL expiry verification)
    source_is_blocked = is_blocked(source_ip, db)

    if source_is_blocked:
        block_rec = db.query(BlockedSource).filter(
            BlockedSource.source_ip == source_ip,
            BlockedSource.is_active == True,
        ).first()

        status_code = 429 if (block_rec and block_rec.rule_name == "rate_abuse") else 403
        rule_name = block_rec.rule_name if block_rec else "containment"
        incident_id = block_rec.incident_id if block_rec else None

        # PRESERVE TELEMETRY: Record event for blocked request
        event_row = Event(
            timestamp=ingest_ts,
            source_ip=source_ip,
            event_type=lab_scenario or "lab_request",
            endpoint=endpoint,
            method=method,
            user_agent=user_agent,
            simulated_ua=simulated_ua,
            status_code=status_code,
            severity="high",
            risk_score=50,
            detection_rule=rule_name,
            action="blocked",
            lab_run_id=lab_run_id,
            lab_scenario=lab_scenario,
            lab_step=lab_step,
            body_excerpt=body_excerpt,
            metadata_={
                "blocked_reason": block_rec.reason if block_rec else "Contained source",
                "incident_id": incident_id,
            },
            ingest_received_at=ingest_ts,
            alert_committed_at=ingest_ts,
        )
        db.add(event_row)
        db.flush()

        # Network event record
        net_row = NetworkEvent(
            event_id=event_row.id,
            protocol=protocol,
            dest_port=dest_port,
            xff_header=xff_header,
            xff_trusted=xff_trusted,
            created_at=ingest_ts,
        )
        db.add(net_row)
        db.commit()

        summary = {
            "event_id": event_row.id,
            "timestamp": ingest_ts.isoformat(),
            "source_ip": source_ip,
            "endpoint": endpoint,
            "method": method,
            "severity": "high",
            "detection_rule": rule_name,
            "risk_score": 50,
            "action": "blocked",
            "incident_id": incident_id,
            "status_code": status_code,
            "blocked": True,
            "detection_latency_ms": 0,
        }
        await event_bus.broadcast("event", summary)
        await event_bus.broadcast("containment", summary)
        return summary

    # 2. Database-backed sliding window for pure detection rules
    max_window_sec = max(
        settings.auth_burst_window_seconds,
        settings.recon_window_seconds,
        settings.rate_abuse_window_seconds,
        settings.api_abuse_window_seconds,
    )
    window_cutoff = ingest_ts - timedelta(seconds=max_window_sec)
    past_events = db.query(Event).filter(
        Event.source_ip == source_ip,
        Event.timestamp >= window_cutoff,
    ).order_by(Event.timestamp.asc()).all()

    window: List[Dict[str, Any]] = []
    for e in past_events:
        ts = e.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        window.append({
            "ts": ts.timestamp(),
            "endpoint": e.endpoint,
            "method": e.method,
            "user_agent": e.user_agent,
            "simulated_ua": e.simulated_ua,
            "body_excerpt": e.body_excerpt,
        })

    event_dict = {
        "ts": ingest_ts.timestamp(),
        "endpoint": endpoint,
        "method": method,
        "user_agent": user_agent,
        "simulated_ua": simulated_ua,
        "body_excerpt": body_excerpt,
    }

    # 3. Evaluate independent detection rules
    detections: List[DetectionResult] = []
    for check_fn in [
        lambda: check_auth_burst(source_ip, event_dict, window, ingest_ts),
        lambda: check_recon(source_ip, event_dict, window, ingest_ts),
        lambda: check_injection_marker(source_ip, event_dict, window, ingest_ts),
        lambda: check_rate_abuse(source_ip, event_dict, window, ingest_ts),
        lambda: check_suspicious_ua(source_ip, event_dict, window, ingest_ts),
        lambda: check_api_abuse(source_ip, event_dict, window, ingest_ts),
    ]:
        res = check_fn()
        if res:
            detections.append(res)

    # 4. Multi-stage correlation evaluation (database-backed)
    fired_rule_names = [d.rule_name for d in detections]
    corr_cutoff = ingest_ts - timedelta(seconds=settings.correlation_window_seconds)
    past_alerts = db.query(Alert.rule_name).filter(
        Alert.source_ip == source_ip,
        Alert.timestamp >= corr_cutoff,
    ).distinct().all()

    all_active_categories = sorted(list(set([a[0] for a in past_alerts] + fired_rule_names)))
    ms_result = check_multistage(source_ip, all_active_categories, ingest_ts)
    if ms_result:
        detections.append(ms_result)

    # 5. Score risk and compute severity
    total_risk = 0
    all_factors: List[Dict] = []
    for det in detections:
        total_risk += det.risk_score
        all_factors.extend(det.risk_factors)
    total_risk = min(total_risk, 100)
    severity = risk_level(total_risk)
    primary_rule = detections[0].rule_name if detections else None

    # 6. Persist Event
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
        action="detected" if detections else "allowed",
        lab_run_id=lab_run_id,
        lab_scenario=lab_scenario,
        lab_step=lab_step,
        body_excerpt=body_excerpt,
        metadata_={
            "detections": [d.rule_name for d in detections],
            "factors": all_factors,
        },
        ingest_received_at=ingest_ts,
    )
    db.add(event_row)
    db.flush()

    # Network event record
    net_row = NetworkEvent(
        event_id=event_row.id,
        protocol=protocol,
        dest_port=dest_port,
        xff_header=xff_header,
        xff_trusted=xff_trusted,
        created_at=ingest_ts,
    )
    db.add(net_row)
    db.flush()

    # 7. Persist Alerts and Detections
    alert_rows: List[Alert] = []
    for det in detections:
        existing = db.query(Alert).filter(
            Alert.dedup_key == det.dedup_key,
            Alert.source_ip == source_ip,
        ).first()
        if existing:
            continue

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

    # 8. Correlate into authoritative campaign incident
    incident_id = None
    if alert_rows:
        incident_id = await correlate_event(
            source_ip, event_row, alert_rows, total_risk, all_factors, db
        )

    # 9. Auto-containment on high risk or rate abuse
    should_block = any(d.rule_name in ("rate_abuse", "auth_burst") for d in detections) and total_risk >= 50
    if should_block:
        await apply_block(source_ip, primary_rule, incident_id, db)

    # Commit transaction and record authoritative alert commit timestamp
    commit_ts = datetime.now(timezone.utc)
    if alert_rows:
        event_row.alert_committed_at = commit_ts
    db.commit()

    detection_latency_ms = None
    if alert_rows:
        detection_latency_ms = max(0, int((commit_ts - ingest_ts).total_seconds() * 1000))

    # 10. Broadcast via SSE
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
        "blocked": False,
    }
    await event_bus.broadcast("event", summary)
    if alert_rows:
        await event_bus.broadcast("alert", summary)

    return summary
