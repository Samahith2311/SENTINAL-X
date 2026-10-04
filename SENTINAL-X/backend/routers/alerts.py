"""backend/routers/alerts.py - Alert listing."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from sqlalchemy import desc
from models.database import get_db
from models.tables import Alert

router = APIRouter()

@router.get("")
def list_alerts(
    page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200),
    severity: str = None, db: Session = Depends(get_db),
):
    q = db.query(Alert)
    if severity:
        q = q.filter(Alert.severity == severity[:16])
    total = q.count()
    rows = q.order_by(desc(Alert.timestamp)).offset((page - 1) * page_size).limit(page_size).all()
    return {"total": total, "page": page, "page_size": page_size, "items": [_s(a) for a in rows]}

def _s(a):
    return {
        "id": a.id, "incident_id": a.incident_id, "source_ip": a.source_ip,
        "rule_name": a.rule_name, "severity": a.severity, "risk_score": a.risk_score,
        "risk_factors": a.risk_factors, "timestamp": a.timestamp.isoformat() if a.timestamp else None,
        "is_demo": a.is_demo,
    }