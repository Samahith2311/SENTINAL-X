# Events API router per SPEC §13
from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, Depends, Query

from app.auth import require_analyst
from app.clock import now
from app.database import get_db

router = APIRouter(prefix="/api/events", tags=["events"])


def parse_time_range(range_str: Optional[str]):
    if not range_str:
        return None
    current = now()
    if range_str == "15m":
        return current - timedelta(minutes=15)
    elif range_str == "1h":
        return current - timedelta(hours=1)
    elif range_str == "7d":
        return current - timedelta(days=7)
    elif range_str == "24h":
        return current - timedelta(hours=24)
    return None


@router.get("")
def list_events(
    limit: int = Query(25, ge=1, le=100),
    skip: int = Query(0, ge=0),
    severity: Optional[str] = None,
    endpoint: Optional[str] = None,
    run_id: Optional[str] = None,
    incident_id: Optional[str] = None,
    source_ip: Optional[str] = None,
    action: Optional[str] = None,
    event_type: Optional[str] = None,
    rule_id: Optional[str] = None,
    range: Optional[str] = Query(None, pattern="^(15m|1h|24h|7d)$"),
    user: dict = Depends(require_analyst),
):
    db = get_db()
    filt = {}

    if severity:
        filt["severity"] = severity
    if endpoint:
        filt["endpoint"] = endpoint
    if run_id:
        filt["run_id"] = run_id
    if incident_id:
        filt["incident_id"] = incident_id
    if source_ip:
        filt["source_ip"] = source_ip
    if action:
        filt["action"] = action
    if event_type:
        filt["event_type"] = event_type
    if rule_id:
        filt["rule_ids"] = rule_id

    time_cutoff = parse_time_range(range)
    if time_cutoff:
        filt["last_seen"] = {"$gte": time_cutoff}

    total = db.events.count_documents(filt)
    cursor = db.events.find(filt).sort("last_seen", -1).skip(skip).limit(limit)

    results = []
    for doc in cursor:
        doc["fingerprint"] = doc.pop("_id")
        results.append(doc)

    return {
        "total": total,
        "limit": limit,
        "skip": skip,
        "events": results,
    }
