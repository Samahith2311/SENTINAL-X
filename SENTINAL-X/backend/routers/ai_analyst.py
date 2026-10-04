"""backend/routers/ai_analyst.py - Evidence-first AI Analyst (offline template mode)."""
from __future__ import annotations
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from models.database import get_db
from models.tables import Incident, Alert, Event, IncidentTechnique, ThreatIndicator

router = APIRouter()

class AnalyseRequest(BaseModel):
    incident_id: str

@router.post("/analyse")
def analyse_incident(body: AnalyseRequest, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter(Incident.id == body.incident_id).first()
    if not inc:
        raise HTTPException(404, "Incident not found")
    alerts = db.query(Alert).filter(Alert.incident_id == inc.id).all()
    events = db.query(Event).filter(Event.source_ip == inc.source_ip).order_by(Event.timestamp.desc()).limit(50).all()
    techniques = db.query(IncidentTechnique).filter(IncidentTechnique.incident_id == inc.id).all()
    ti_matches = db.query(ThreatIndicator).filter(ThreatIndicator.indicator == inc.source_ip).all()

    evidence_block = {
        "incident": {"id": inc.id, "title": inc.title, "source_ip": inc.source_ip, "status": inc.status, "severity": inc.severity, "risk_score": inc.risk_score},
        "alerts": [{"id": a.id, "rule_name": a.rule_name, "severity": a.severity, "timestamp": a.timestamp.isoformat() if a.timestamp else None} for a in alerts],
        "recent_events": [{"id": e.id, "endpoint": e.endpoint, "method": e.method, "timestamp": e.timestamp.isoformat() if e.timestamp else None} for e in events[:10]],
        "techniques": [{"technique_id": t.technique_id, "detection_rule": t.detection_rule} for t in techniques],
        "threat_intel": [{"indicator": t.indicator, "source": t.source, "confidence": t.confidence} for t in ti_matches],
    }

    interpretation = _template_analyse(inc, alerts, events, techniques, ti_matches)
    return {
        "observed_evidence": evidence_block,
        "interpretation": interpretation,
        "analyst_mode": "offline_template",
        "disclaimer": "Output from deterministic template analyst. Reflects only stored records. Treat interpretations as hypotheses requiring human review.",
    }

def _template_analyse(inc, alerts, events, techniques, ti_matches):
    rule_names = list({a.rule_name for a in alerts})
    text = "Source IP {} triggered {} alert(s) across {} rule category(ies): {}. ".format(
        inc.source_ip, len(alerts), len(rule_names), ", ".join(rule_names))
    text += "Risk score reached {}/100 (level: {}). ".format(inc.risk_score, inc.severity)
    if len(rule_names) >= 2:
        text += "Multiple attack categories detected from the same source, consistent with a multi-stage campaign. "
    if ti_matches:
        text += "Source IP matched {} threat intelligence indicator(s). ".format(len(ti_matches))
    else:
        text += "No threat intelligence match found for this source IP. "
    confidence = "high" if len(alerts) > 5 else "medium"
    text += "Confidence: {}. ".format(confidence)
    text += "Gaps: Asset criticality data may be absent if no assets are configured."
    return {"text": text, "confidence": confidence, "gaps": ["Asset data may be limited", "ATT&CK coverage depends on stored technique entries"]}