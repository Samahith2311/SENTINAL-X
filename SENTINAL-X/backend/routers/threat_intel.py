"""backend/routers/threat_intel.py - Threat intelligence indicator listing."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from models.database import get_db
from models.tables import ThreatIndicator

router = APIRouter()

@router.get("")
def list_indicators(db: Session = Depends(get_db)):
    rows = db.query(ThreatIndicator).filter(ThreatIndicator.is_active==True).all()
    return {"total": len(rows), "items": [_s(i) for i in rows]}

def _s(i):
    return {"id":i.id,"indicator":i.indicator,"indicator_type":i.indicator_type,
            "source":i.source,"confidence":i.confidence,"tags":i.tags,
            "first_seen":i.first_seen.isoformat() if i.first_seen else None,
            "last_seen":i.last_seen.isoformat() if i.last_seen else None}