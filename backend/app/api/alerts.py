# Alerts API router per SPEC §13
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from app.audit import log_audit_event
from app.auth import require_analyst, verify_csrf
from app.clock import now
from app.database import get_db
from app.realtime import hub

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


class AlertUpdatePayload(BaseModel):
    status: str


@router.get("")
def list_alerts(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    incident_id: Optional[str] = None,
    rule_id: Optional[str] = None,
    limit: int = Query(50, ge=1, le=100),
    skip: int = Query(0, ge=0),
    user: dict = Depends(require_analyst),
):
    db = get_db()
    filt = {}
    if status:
        filt["status"] = status
    if severity:
        filt["severity"] = severity
    if incident_id:
        filt["incident_id"] = incident_id
    if rule_id:
        filt["rule_id"] = rule_id

    total = db.alerts.count_documents(filt)
    cursor = db.alerts.find(filt, {"_id": 0}).sort("last_seen", -1).skip(skip).limit(limit)

    return {
        "total": total,
        "limit": limit,
        "skip": skip,
        "alerts": list(cursor),
    }


@router.patch("/{alert_id}")
def update_alert(
    alert_id: str,
    request: Request,
    payload: AlertUpdatePayload,
    user: dict = Depends(require_analyst),
    _csrf: None = Depends(verify_csrf),
):
    if payload.status not in ("new", "acknowledged", "closed"):
        raise HTTPException(status_code=400, detail="invalid_status")

    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host
    current_time = now()

    alert = db.alerts.find_one({"alert_id": alert_id})
    if not alert:
        raise HTTPException(status_code=404, detail="alert_not_found")

    old_status = alert.get("status")
    db.alerts.update_one(
        {"alert_id": alert_id},
        {"$set": {"status": payload.status, "updated_at": current_time}},
    )

    log_audit_event(
        actor=user["username"],
        action="alert_status_change",
        target=alert_id,
        outcome="success",
        detail={"old_status": old_status, "new_status": payload.status, "incident_id": alert.get("incident_id")},
        source_ip=source_ip,
    )

    updated = db.alerts.find_one({"alert_id": alert_id}, {"_id": 0})
    hub.publish("alert", updated)
    return updated
