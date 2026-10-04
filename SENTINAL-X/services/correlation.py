"""
services/correlation.py — Event correlation and incident management.

Groups events from the same source within a configurable inactivity window
into one campaign (incident).  Updates the incident rather than duplicating.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from config.settings import settings
from models.tables import Alert, Event, Incident
from services import event_bus

logger = logging.getLogger(__name__)

# In-memory map: source_ip → (campaign_id, last_event_timestamp)
_active_campaigns: Dict[str, tuple[str, float]] = {}


async def correlate_event(
    source_ip: str,
    event: Event,
    alerts: List[Alert],
    risk_score: int,
    risk_factors: List[Dict],
    db: Session,
) -> Optional[str]:
    """
    Find or create an incident for this source IP.
    Returns the incident id.
    """
    now = datetime.now(timezone.utc)
    now_ts = now.timestamp()

    campaign_id = None
    if source_ip in _active_campaigns:
        cam_id, last_ts = _active_campaigns[source_ip]
        # If within inactivity window, continue the campaign
        if now_ts - last_ts < settings.correlation_window_seconds:
            campaign_id = cam_id

    if not campaign_id:
        campaign_id = str(uuid.uuid4())

    _active_campaigns[source_ip] = (campaign_id, now_ts)

    # Find or create incident
    incident = db.query(Incident).filter(
        Incident.campaign_id == campaign_id
    ).first()

    primary_rule = alerts[0].rule_name if alerts else "unknown"

    if not incident:
        incident = Incident(
            campaign_id=campaign_id,
            source_ip=source_ip,
            title=f"{primary_rule.replace('_', ' ').title()} from {source_ip}",
            status="open",
            severity=alerts[0].severity if alerts else "info",
            risk_score=risk_score,
            risk_factors=risk_factors,
            created_at=now,
            updated_at=now,
            last_event_at=now,
            stage_transitions=[{
                "stage": primary_rule,
                "action": "detected",
                "ts": now.isoformat(),
            }],
        )
        db.add(incident)
        db.flush()
        logger.info("New incident %s for source %s", incident.id, source_ip)
    else:
        # Update existing incident
        incident.risk_score = min(incident.risk_score + risk_score, 100)
        incident.updated_at = now
        incident.last_event_at = now
        transitions = incident.stage_transitions or []
        transitions.append({
            "stage": primary_rule,
            "action": "detected",
            "ts": now.isoformat(),
            "risk_score": risk_score,
        })
        incident.stage_transitions = transitions
        # Escalate severity if needed
        _escalate_severity(incident)

    # Link alerts to incident
    for alert in alerts:
        alert.incident_id = incident.id

    db.flush()

    await event_bus.broadcast("incident", {
        "incident_id": incident.id,
        "source_ip": source_ip,
        "status": incident.status,
        "severity": incident.severity,
        "risk_score": incident.risk_score,
        "updated_at": incident.updated_at.isoformat(),
    })

    return incident.id


def _escalate_severity(incident: Incident) -> None:
    order = ["low", "medium", "high", "critical"]
    from services.risk_engine import risk_level
    new_sev = risk_level(incident.risk_score)
    try:
        if order.index(new_sev) > order.index(incident.severity):
            incident.severity = new_sev
    except ValueError:
        incident.severity = new_sev


def close_campaign(source_ip: str) -> None:
    """Remove source from active campaigns (call on incident close)."""
    _active_campaigns.pop(source_ip, None)
