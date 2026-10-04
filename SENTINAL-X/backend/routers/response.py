"""backend/routers/response.py - Analyst response actions."""
from __future__ import annotations
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session
from models.database import get_db
from models.tables import BlockedSource, Incident, AuditLog
from services.containment import apply_block, apply_unblock

router = APIRouter()

class BlockRequest(BaseModel):
    source_ip: str
    reason: str = "Manual block"
    ttl_seconds: int = 3600

class UnblockRequest(BaseModel):
    source_ip: str

class CloseRequest(BaseModel):
    incident_id: str

@router.get("/blocked")
def list_blocked(db: Session = Depends(get_db)):
    rows = db.query(BlockedSource).filter(BlockedSource.is_active==True).all()
    return {"total": len(rows), "items": [_s(b) for b in rows]}

@router.post("/block")
async def manual_block(body: BlockRequest, request: Request, db: Session = Depends(get_db)):
    block = await apply_block(body.source_ip[:45], "manual", None, db, ttl_seconds=body.ttl_seconds, triggered_by="analyst")
    db.commit()
    return {"blocked": True, "source_ip": body.source_ip}

@router.post("/unblock")
async def manual_unblock(body: UnblockRequest, request: Request, db: Session = Depends(get_db)):
    peer = request.client.host if request.client else None
    ok = await apply_unblock(body.source_ip[:45], db, analyst_ip=peer)
    db.commit()
    if not ok:
        raise HTTPException(404, "No active block for this IP")
    return {"unblocked": True}

@router.post("/close-incident")
def close_incident(body: CloseRequest, request: Request, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter(Incident.id == body.incident_id).first()
    if not inc:
        raise HTTPException(404, "Incident not found")
    inc.status = "closed"
    audit = AuditLog(action="close_incident", target_type="incident", target_id=inc.id,
                     source_ip=request.client.host if request.client else None)
    db.add(audit)
    db.commit()
    return {"closed": True, "incident_id": body.incident_id}

def _s(b):
    return {"id":b.id,"source_ip":b.source_ip,"reason":b.reason,"rule_name":b.rule_name,
            "incident_id":b.incident_id,"blocked_at":b.blocked_at.isoformat() if b.blocked_at else None,
            "expires_at":b.expires_at.isoformat() if b.expires_at else None}