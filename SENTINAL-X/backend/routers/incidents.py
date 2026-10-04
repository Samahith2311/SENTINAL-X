"""backend/routers/incidents.py - Incident CRUD and details."""
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc
from models.database import get_db
from models.tables import Alert, Incident, IncidentTechnique

router = APIRouter()

class NoteRequest(BaseModel):
    note: str

@router.get("")
def list_incidents(page: int = Query(1,ge=1), page_size: int = Query(50,ge=1,le=200),
                   status: str = None, db: Session = Depends(get_db)):
    q = db.query(Incident)
    if status:
        q = q.filter(Incident.status == status[:32])
    total = q.count()
    rows = q.order_by(desc(Incident.created_at)).offset((page-1)*page_size).limit(page_size).all()
    return {"total": total, "page": page, "page_size": page_size, "items": [_s(i) for i in rows]}

@router.get("/{incident_id}")
def get_incident(incident_id: str, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(404, "Incident not found")
    alerts = db.query(Alert).filter(Alert.incident_id == incident_id).order_by(desc(Alert.timestamp)).limit(100).all()
    techniques = db.query(IncidentTechnique).filter(IncidentTechnique.incident_id == incident_id).all()
    return {
        **_s(inc),
        "alerts": [{"id":a.id,"rule_name":a.rule_name,"severity":a.severity,"timestamp":a.timestamp.isoformat() if a.timestamp else None,"risk_factors":a.risk_factors} for a in alerts],
        "techniques": [{"technique_id":t.technique_id,"detection_rule":t.detection_rule,"evidence":t.evidence} for t in techniques],
    }

@router.post("/{incident_id}/notes")
def add_note(incident_id: str, body: NoteRequest, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(404, "Incident not found")
    inc.analyst_notes = (inc.analyst_notes or "") + "\n" + body.note
    db.commit()
    return {"ok": True}

def _s(i):
    return {
        "id": i.id, "campaign_id": i.campaign_id, "source_ip": i.source_ip,
        "title": i.title, "status": i.status, "severity": i.severity,
        "risk_score": i.risk_score, "risk_factors": i.risk_factors,
        "created_at": i.created_at.isoformat() if i.created_at else None,
        "updated_at": i.updated_at.isoformat() if i.updated_at else None,
        "stage_transitions": i.stage_transitions, "analyst_notes": i.analyst_notes,
        "is_demo": i.is_demo,
    }