"""backend/routers/assets.py - Asset listing."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from models.database import get_db
from models.tables import Asset

router = APIRouter()

@router.get("")
def list_assets(db: Session = Depends(get_db)):
    rows = db.query(Asset).filter(Asset.is_active==True).all()
    return {"total": len(rows), "items": [_s(a) for a in rows]}

def _s(a):
    return {"id":a.id,"name":a.name,"asset_type":a.asset_type,"ip_address":a.ip_address,
            "hostname":a.hostname,"criticality":a.criticality,"description":a.description,
            "created_at":a.created_at.isoformat() if a.created_at else None}