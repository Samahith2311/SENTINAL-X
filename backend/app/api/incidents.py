# Incidents API router per SPEC §9, §13, §17
import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel

from app.audit import log_audit_event
from app.auth import require_analyst, verify_csrf
from app.clock import now
from app.config import settings
from app.database import get_db
from app.incidents import update_incident_status
from app.realtime import hub
from app.risk import compute_effective_risk

router = APIRouter(prefix="/api/incidents", tags=["incidents"])


class IncidentStatusPayload(BaseModel):
    status: str
    detail: Optional[str] = None


class IncidentNotePayload(BaseModel):
    text: str


@router.get("")
def list_incidents(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    source_ip: Optional[str] = None,
    limit: int = Query(25, ge=1, le=100),
    skip: int = Query(0, ge=0),
    user: dict = Depends(require_analyst),
):
    db = get_db()
    current_time = now()
    filt = {}
    if status:
        filt["status"] = status
    if severity:
        filt["severity"] = severity
    if source_ip:
        filt["source_ip"] = source_ip

    total = db.incidents.count_documents(filt)
    cursor = db.incidents.find(filt, {"_id": 0}).sort("last_seen", -1).skip(skip).limit(limit)

    results = []
    for inc in cursor:
        inc["risk_effective"] = compute_effective_risk(
            raw_score=inc.get("risk_score", 0),
            last_seen=inc.get("last_seen", current_time),
            status=inc.get("status", "open"),
            as_of=current_time,
        )
        results.append(inc)

    return {
        "total": total,
        "limit": limit,
        "skip": skip,
        "incidents": results,
    }


@router.get("/{incident_id}")
def get_incident(
    incident_id: str,
    user: dict = Depends(require_analyst),
):
    db = get_db()
    current_time = now()
    inc = db.incidents.find_one({"incident_id": incident_id}, {"_id": 0})
    if not inc:
        raise HTTPException(status_code=404, detail="incident_not_found")

    inc["risk_effective"] = compute_effective_risk(
        raw_score=inc.get("risk_score", 0),
        last_seen=inc.get("last_seen", current_time),
        status=inc.get("status", "open"),
        as_of=current_time,
    )
    return inc


@router.get("/{incident_id}/events")
def get_incident_events(
    incident_id: str,
    limit: int = Query(25, ge=1, le=100),
    skip: int = Query(0, ge=0),
    user: dict = Depends(require_analyst),
):
    """Paginated evidence query for an incident per SPEC §9."""
    db = get_db()
    total = db.events.count_documents({"incident_id": incident_id})
    cursor = db.events.find({"incident_id": incident_id}).sort("last_seen", -1).skip(skip).limit(limit)

    events = []
    for ev in cursor:
        ev["fingerprint"] = ev.pop("_id")
        events.append(ev)

    return {
        "total": total,
        "limit": limit,
        "skip": skip,
        "events": events,
    }


@router.get("/{incident_id}/log")
def get_incident_log(
    incident_id: str,
    user: dict = Depends(require_analyst),
):
    """Fetch the consolidated incident log per SPEC §9."""
    db = get_db()
    log = db.incident_logs.find_one({"incident_id": incident_id}, {"_id": 0})
    if not log:
        raise HTTPException(status_code=404, detail="incident_log_not_found")
    return log


@router.patch("/{incident_id}")
def patch_incident_status(
    incident_id: str,
    request: Request,
    payload: IncidentStatusPayload,
    user: dict = Depends(require_analyst),
    _csrf: None = Depends(verify_csrf),
):
    """Transition incident status per SPEC §9."""
    valid_statuses = ("open", "investigating", "contained", "resolved", "closed")
    if payload.status not in valid_statuses:
        raise HTTPException(status_code=400, detail="invalid_status")

    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host

    inc = db.incidents.find_one({"incident_id": incident_id})
    if not inc:
        raise HTTPException(status_code=404, detail="incident_not_found")

    old_status = inc.get("status")
    updated = update_incident_status(
        incident_id=incident_id,
        new_status=payload.status,
        actor=user["username"],
        detail=payload.detail or f"Status changed from {old_status} to {payload.status}",
    )

    log_audit_event(
        actor=user["username"],
        action="incident_status_change",
        target=incident_id,
        outcome="success",
        detail={"old_status": old_status, "new_status": payload.status, "reason": payload.detail},
        source_ip=source_ip,
    )

    hub.publish("incident", updated)
    return db.incidents.find_one({"incident_id": incident_id}, {"_id": 0})


@router.post("/{incident_id}/notes")
def add_incident_note(
    incident_id: str,
    request: Request,
    payload: IncidentNotePayload,
    user: dict = Depends(require_analyst),
    _csrf: None = Depends(verify_csrf),
):
    """Add analyst note to incident (max 50 notes) per SPEC §9."""
    if not payload.text.strip():
        raise HTTPException(status_code=400, detail="empty_note")

    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host
    current_time = now()

    inc = db.incidents.find_one({"incident_id": incident_id})
    if not inc:
        raise HTTPException(status_code=404, detail="incident_not_found")

    note_entry = {
        "ts": current_time,
        "author": user["username"],
        "text": payload.text.strip()[:500],
    }

    db.incidents.update_one(
        {"incident_id": incident_id},
        {"$push": {"notes": {"$each": [note_entry], "$slice": -50}}},
    )

    log_audit_event(
        actor=user["username"],
        action="incident_note",
        target=incident_id,
        outcome="success",
        detail={"note_excerpt": note_entry["text"][:80]},
        source_ip=source_ip,
    )

    return {"status": "note_added", "note": note_entry}


@router.get("/{incident_id}/report")
def generate_incident_report(
    incident_id: str,
    format: str = Query("json", pattern="^(json|md)$"),
    user: dict = Depends(require_analyst),
):
    """Generate comprehensive incident report per SPEC §17."""
    db = get_db()
    current_time = now()

    inc = db.incidents.find_one({"incident_id": incident_id}, {"_id": 0})
    if not inc:
        raise HTTPException(status_code=404, detail="incident_not_found")

    log_doc = db.incident_logs.find_one({"incident_id": incident_id}, {"_id": 0}) or {}
    alerts = list(db.alerts.find({"incident_id": incident_id}, {"_id": 0}))
    actions = list(db.response_actions.find({"incident_id": incident_id}, {"_id": 0}))

    # Bounded evidence items per SPEC §17
    evidence_events = list(
        db.events.find({"incident_id": incident_id})
        .sort("last_seen", -1)
        .limit(settings.REPORT_MAX_EVIDENCE_ITEMS)
    )
    for ev in evidence_events:
        ev["fingerprint"] = ev.pop("_id")

    report_data = {
        "incident_id": incident_id,
        "summary": log_doc.get("summary", f"Incident report for {incident_id}"),
        "scope": "/lab/*",
        "source_ip": inc.get("source_ip"),
        "status": inc.get("status"),
        "severity": inc.get("severity"),
        "risk_score": inc.get("risk_score"),
        "risk_effective": compute_effective_risk(
            raw_score=inc.get("risk_score", 0),
            last_seen=inc.get("last_seen", current_time),
            status=inc.get("status", "open"),
            as_of=current_time,
        ),
        "risk_factors": inc.get("risk_factors", []),
        "first_seen": inc.get("first_seen").isoformat() if hasattr(inc.get("first_seen"), "isoformat") else str(inc.get("first_seen")),
        "last_seen": inc.get("last_seen").isoformat() if hasattr(inc.get("last_seen"), "isoformat") else str(inc.get("last_seen")),
        "totals": log_doc.get("totals", {}),
        "major_transitions": log_doc.get("transitions", []),
        "rules_fired": inc.get("rule_ids", []),
        "technique_ids": inc.get("technique_ids", []),
        "alerts": alerts,
        "response_actions": actions,
        "evidence_sample_count": len(evidence_events),
        "evidence_samples": evidence_events,
        "data_gaps": [
            "Containment is enforced at the application proxy/middleware layer, not the OS firewall or network router.",
            "Threat intelligence is sourced from local offline indicators only.",
        ],
        "generated_at": current_time.isoformat(),
    }

    if format == "json":
        json_str = json.dumps(report_data, default=str)
        if len(json_str.encode("utf-8")) > settings.REPORT_MAX_BYTES:
            report_data["truncated"] = True
            report_data["evidence_samples"] = report_data["evidence_samples"][:20]
            json_str = json.dumps(report_data, default=str)
        return report_data

    # Markdown format
    md_lines = [
        f"# Incident Report: {incident_id}",
        f"**Generated:** {current_time.isoformat()} | **Status:** {inc.get('status')} | **Severity:** {inc.get('severity')}",
        "",
        "## Summary",
        report_data["summary"],
        "",
        "## Risk & Threat Evaluation",
        f"- **Raw Risk Score:** {report_data['risk_score']} / 100",
        f"- **Effective Risk (decayed):** {report_data['risk_effective']} / 100",
        "",
        "### Risk Factors",
    ]
    for rf in report_data["risk_factors"]:
        md_lines.append(f"- **{rf.get('label')}:** +{rf.get('points')} pts ({rf.get('detail')})")

    md_lines.extend([
        "",
        "## Telemetry & Activity Totals",
        f"- Observed requests: {report_data['totals'].get('observed', 0)}",
        f"- Unique event groups: {report_data['totals'].get('groups', 0)}",
        f"- Representative samples: {report_data['totals'].get('samples', 0)}",
        f"- Total alerts: {report_data['totals'].get('alerts', 0)}",
        f"- Rejected/Over-budget: {report_data['totals'].get('rejected', 0)}",
        "",
        "## Detection Rules Fired",
        ", ".join(report_data["rules_fired"]) or "None",
        "",
        "## Response Actions & Containment",
    ])
    if actions:
        for a in actions:
            md_lines.append(f"- Action {a.get('action_id')} ({a.get('type')}): State = {a.get('state')}, Verified = {a.get('verified_at') is not None}")
    else:
        md_lines.append("No containment actions applied.")

    md_lines.extend([
        "",
        "## Known Data Gaps & Limitations",
        "- Application-level containment only.",
        "- Offline threat intelligence.",
    ])

    md_content = "\n".join(md_lines)
    if len(md_content.encode("utf-8")) > settings.REPORT_MAX_BYTES:
        md_content = md_content[:settings.REPORT_MAX_BYTES - 100] + "\n\n[TRUNCATED DUE TO SIZE LIMIT]"

    return Response(content=md_content, media_type="text/markdown")
