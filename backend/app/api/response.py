# Response actions and blocks API router per SPEC §10 and §13
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from app.auth import require_analyst, verify_csrf
from app.clock import now
from app.database import get_db
from app.realtime import hub
from app.response import (
    apply_action,
    expire_stale_actions,
    extend_block,
    propose_containment_action,
    reject_action,
    release_block,
)

router = APIRouter(prefix="/api/response", tags=["response"])


class ProposeActionPayload(BaseModel):
    incident_id: str
    source_ip: str
    reason: Optional[str] = None
    type: str = "block_source"


class RejectActionPayload(BaseModel):
    reason: Optional[str] = None


class ExtendBlockPayload(BaseModel):
    seconds: int = 300


@router.get("/actions")
def list_response_actions(user: dict = Depends(require_analyst)):
    expire_stale_actions()
    db = get_db()
    actions = list(db.response_actions.find({}, {"_id": 0}).sort("created_at", -1))
    return {"actions": actions}


@router.post("/actions")
def create_response_action(
    request: Request,
    payload: ProposeActionPayload,
    user: dict = Depends(require_analyst),
    _csrf: None = Depends(verify_csrf),
):
    db = get_db()
    incident = db.incidents.find_one({"incident_id": payload.incident_id})
    if not incident:
        raise HTTPException(status_code=404, detail="incident_not_found")

    if incident.get("source_ip") and incident.get("source_ip") != payload.source_ip:
        raise HTTPException(status_code=400, detail="source_ip_mismatch")

    risk_score = incident.get("risk_score", 75)
    action = propose_containment_action(
        incident_id=payload.incident_id,
        source_ip=payload.source_ip,
        risk_score=risk_score,
        proposed_by=user["username"],
    )
    if not action:
        raise HTTPException(status_code=400, detail="action_could_not_be_proposed")

    action_clean = {k: v for k, v in action.items() if k != "_id"}
    hub.publish("response", action_clean)
    return action_clean


@router.post("/actions/{action_id}/approve")
def approve_response_action(
    action_id: str,
    request: Request,
    user: dict = Depends(require_analyst),
    _csrf: None = Depends(verify_csrf),
):
    try:
        updated = apply_action(action_id=action_id, approved_by=user["username"], actor=user["username"])
        clean = {k: v for k, v in updated.items() if k != "_id"}
        hub.publish("response", clean)
        hub.publish("block", {"source_ip": clean.get("source_ip"), "action": "blocked"})
        return clean
    except ValueError as e:
        err_msg = str(e)
        if err_msg == "action_not_proposed":
            raise HTTPException(status_code=409, detail=err_msg)
        raise HTTPException(status_code=400, detail=err_msg)


@router.post("/actions/{action_id}/reject")
def reject_response_action(
    action_id: str,
    request: Request,
    payload: Optional[RejectActionPayload] = None,
    user: dict = Depends(require_analyst),
    _csrf: None = Depends(verify_csrf),
):
    reason = payload.reason if payload and payload.reason else "Declined by analyst"
    try:
        updated = reject_action(action_id=action_id, actor=user["username"], reason=reason)
        clean = {k: v for k, v in updated.items() if k != "_id"}
        hub.publish("response", clean)
        return clean
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/blocks")
def list_active_blocks(user: dict = Depends(require_analyst)):
    current_time = now()
    expire_stale_actions(current_time)
    db = get_db()
    blocks = list(
        db.blocked_sources.find(
            {"expires_at": {"$gt": current_time}},
            {"_id": 0},
        ).sort("expires_at", 1)
    )
    for b in blocks:
        b["remaining_seconds"] = max(0, int((b["expires_at"] - current_time).total_seconds()))
    return {"blocks": blocks}


@router.post("/blocks/{ip}/release")
def release_ip_block(
    ip: str,
    request: Request,
    user: dict = Depends(require_analyst),
    _csrf: None = Depends(verify_csrf),
):
    success = release_block(source_ip=ip, actor=user["username"])
    if not success:
        raise HTTPException(status_code=404, detail="block_not_found_or_already_released")

    hub.publish("block", {"source_ip": ip, "action": "released"})
    return {"status": "released", "source_ip": ip}


@router.post("/blocks/{ip}/extend")
def extend_ip_block(
    ip: str,
    request: Request,
    payload: ExtendBlockPayload,
    user: dict = Depends(require_analyst),
    _csrf: None = Depends(verify_csrf),
):
    try:
        updated = extend_block(source_ip=ip, additional_seconds=payload.seconds, actor=user["username"])
        clean = {k: v for k, v in updated.items() if k != "_id"}
        hub.publish("block", {"source_ip": ip, "action": "extended", "expires_at": clean.get("expires_at")})
        return clean
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
