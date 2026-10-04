"""backend/routers/events.py - Event listing with pagination."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from sqlalchemy import desc
from models.database import get_db
from models.tables import Event

router = APIRouter()

@router.get("")
def list_events(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    source_ip: str = None,
    db: Session = Depends(get_db),
):
    q = db.query(Event)
    if source_ip:
        q = q.filter(Event.source_ip == source_ip[:45])
    total = q.count()
    rows = q.order_by(desc(Event.timestamp)).offset((page - 1) * page_size).limit(page_size).all()
    return {"total": total, "page": page, "page_size": page_size, "items": [_s(e) for e in rows]}

def _s(e):
    return {
        "id": e.id, "timestamp": e.timestamp.isoformat() if e.timestamp else None,
        "source_ip": e.source_ip, "event_type": e.event_type, "endpoint": e.endpoint,
        "method": e.method, "severity": e.severity, "detection_rule": e.detection_rule,
        "action": e.action, "risk_score": e.risk_score, "is_demo": e.is_demo,
    }