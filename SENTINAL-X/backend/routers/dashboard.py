"""
backend/routers/dashboard.py — Dashboard metrics API.

All numbers are computed from database queries.  No invented statistics.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone, timedelta
from typing import List

from fastapi import APIRouter, Depends
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from config.settings import settings
from models.database import get_db
from models.tables import Event, Alert, Incident, BlockedSource, Asset

router = APIRouter()


@router.get("")
@router.get("/metrics")
def get_metrics(db: Session = Depends(get_db)):
    """
    Return all dashboard metrics computed from the database.
    Never returns invented numbers.
    """
    # Alert counts by severity
    alert_counts = dict(
        db.query(Alert.severity, func.count(Alert.id))
        .group_by(Alert.severity)
        .all()
    )

    # Active incidents
    active_incidents = db.query(func.count(Incident.id)).filter(
        Incident.status.in_(["open", "investigating"])
    ).scalar() or 0

    # Blocked sources
    blocked_sources = db.query(func.count(BlockedSource.id)).filter(
        BlockedSource.is_active == True
    ).scalar() or 0

    # Total events received
    events_received = db.query(func.count(Event.id)).scalar() or 0

    # Detection latency: median and p95 (from events with both timestamps)
    latencies = db.query(
        Event.ingest_received_at, Event.alert_committed_at
    ).filter(
        Event.alert_committed_at != None
    ).order_by(Event.timestamp.desc()).limit(1000).all()

    latency_ms_list = [
        int((row.alert_committed_at - row.ingest_received_at).total_seconds() * 1000)
        for row in latencies
        if row.alert_committed_at and row.ingest_received_at
    ]

    latency_median = _percentile(latency_ms_list, 50)
    latency_p95 = _percentile(latency_ms_list, 95)
    latency_sample_count = len(latency_ms_list)

    # Current risk (max risk score among open incidents)
    max_risk = db.query(func.max(Incident.risk_score)).filter(
        Incident.status.in_(["open", "investigating"])
    ).scalar() or 0

    # Assets monitored
    assets_monitored = db.query(func.count(Asset.id)).filter(Asset.is_active == True).scalar() or 0

    from services.risk_engine import risk_level

    return {
        "critical_alerts": alert_counts.get("critical", 0),
        "high_alerts": alert_counts.get("high", 0),
        "medium_alerts": alert_counts.get("medium", 0),
        "low_alerts": alert_counts.get("low", 0),
        "active_incidents": active_incidents,
        "blocked_sources": blocked_sources,
        "events_received": events_received,
        "detection_latency": {
            "median_ms": latency_median,
            "p95_ms": latency_p95,
            "sample_count": latency_sample_count,
        },
        "current_risk_score": max_risk,
        "current_risk_level": risk_level(max_risk),
        "assets_monitored": assets_monitored,
        "computed_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/events/recent")
def get_recent_events(limit: int = 50, db: Session = Depends(get_db)):
    """Return the most recent events for the live event stream table."""
    rows = (
        db.query(Event)
        .order_by(Event.timestamp.desc())
        .limit(min(limit, 200))
        .all()
    )
    return [_serialize_event(e) for e in rows]


def _serialize_event(e: Event) -> dict:
    return {
        "id": e.id,
        "timestamp": e.timestamp.isoformat() if e.timestamp else None,
        "source_ip": e.source_ip,
        "event_type": e.event_type,
        "endpoint": e.endpoint,
        "method": e.method,
        "severity": e.severity,
        "detection_rule": e.detection_rule,
        "action": e.action,
        "risk_score": e.risk_score,
        "is_demo": e.is_demo,
    }


def _percentile(data: list, p: int):
    if not data:
        return None
    sorted_data = sorted(data)
    idx = int(len(sorted_data) * p / 100)
    idx = min(idx, len(sorted_data) - 1)
    return sorted_data[idx]
