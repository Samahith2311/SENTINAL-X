"""backend/routers/attack.py - ATT&CK technique listing from the local database."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from models.database import get_db
from models.tables import AttackTechnique

router = APIRouter()

@router.get("")
def list_techniques(db: Session = Depends(get_db)):
    rows = db.query(AttackTechnique).all()
    return {"total": len(rows), "items": [_s(t) for t in rows]}

def _s(t):
    return {"id":t.id,"technique_id":t.technique_id,"name":t.name,"tactic":t.tactic,
            "description":t.description,"url":t.url,
            "dataset_version":t.dataset_version,"dataset_date":t.dataset_date}