# Deterministic AI Analyst with strict citation validator per SPEC §16

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.auth import require_analyst
from app.clock import now
from app.database import get_db
from app.intel import map_incident_techniques

router = APIRouter(prefix="/api/analyst", tags=["analyst"])


class InvestigatePayload(BaseModel):
    incident_id: str


def validate_citations(refs: list[str], valid_record_ids: set[str]) -> tuple[list[str], list[str]]:
    """Strictly validates citation refs against the retrieved record IDs.
    Returns (valid_refs, dropped_or_flagged_refs).
    """
    valid = []
    dropped = []
    for ref in refs:
        if ref in valid_record_ids:
            valid.append(ref)
        else:
            dropped.append(ref)
    return valid, dropped


@router.post("/investigate")
def run_analyst_investigation(
    payload: InvestigatePayload,
    user: dict = Depends(require_analyst),
):
    """Deterministic, citation-backed investigation analysis without external LLMs per SPEC §16."""
    db = get_db()
    incident_id = payload.incident_id

    # 1. Retrieve records
    incident = db.incidents.find_one({"incident_id": incident_id}, {"_id": 0})
    if not incident:
        raise HTTPException(status_code=404, detail="incident_not_found")

    alerts = list(db.alerts.find({"incident_id": incident_id}, {"_id": 0}))
    events = list(db.events.find({"incident_id": incident_id}, {"_id": 0}).limit(100))
    asset = db.assets.find_one({"asset_id": incident.get("asset_id")}, {"_id": 0}) if incident.get("asset_id") else None

    # Track all valid record IDs in the retrieved context
    valid_record_ids = {incident_id}
    if incident.get("source_ip"):
        valid_record_ids.add(incident["source_ip"])
    for a in alerts:
        valid_record_ids.add(a["alert_id"])
        valid_record_ids.add(a["rule_id"])
    for ev in events:
        eid = ev.get("event_id") or ev.get("fingerprint") or str(ev.get("_id", ""))
        if eid:
            valid_record_ids.add(eid)
    if asset:
        valid_record_ids.add(asset["asset_id"])


    # 2. Derive mapped ATT&CK techniques
    techniques = map_incident_techniques(alerts, events)
    for t in techniques:
        valid_record_ids.add(t)

    # 3. Check threat indicator matches
    indicators = list(db.threat_indicators.find({}, {"_id": 0}))
    matched_indicators = []
    for ind in indicators:
        if ind["type"] == "ip" and ind["indicator"] == incident.get("source_ip"):
            matched_indicators.append(ind)
            valid_record_ids.add(ind["indicator_id"])
        elif ind["type"] == "user_agent_substring":
            for ev in events:
                ua = ev.get("user_agent", "")
                if ind["indicator"].lower() in ua.lower():
                    matched_indicators.append(ind)
                    valid_record_ids.add(ind["indicator_id"])
                    break

    # 4. Synthesize Observed Evidence (Structured factual statements with verified refs)
    observed = []

    # Evidence 1: Source and Scope
    source_ip = incident.get("source_ip", "Unknown")
    total_events = incident.get("occurrence_total", len(events))
    obs_1_refs, _ = validate_citations([incident_id, source_ip], valid_record_ids)
    observed.append({
        "text": f"Threat actor operating from source IP {source_ip} generated {total_events} requests across monitored decoy endpoints.",
        "refs": obs_1_refs,
    })

    # Evidence 2: Triggered Alert Rules
    for a in alerts:
        a_id = a["alert_id"]
        r_id = a["rule_id"]
        refs, _ = validate_citations([a_id, r_id, incident_id], valid_record_ids)
        observed.append({
            "text": f"Alert {a_id} ({a.get('rule_name', r_id)}) triggered with severity '{a.get('severity')}' over {a.get('occurrence_count', 1)} matching occurrences.",
            "refs": refs,
        })

    # Evidence 3: MITRE ATT&CK Mapping
    if techniques:
        tech_refs, _ = validate_citations(techniques + [incident_id], valid_record_ids)
        observed.append({
            "text": f"Technical attack patterns align to MITRE ATT&CK techniques: {', '.join(techniques)} based on observed rule telemetry.",
            "refs": tech_refs,
        })

    # Evidence 4: Threat Intelligence Match
    if matched_indicators:
        ind_refs, _ = validate_citations([m["indicator_id"] for m in matched_indicators] + [incident_id], valid_record_ids)
        ind_labels = [f"{m['indicator_id']} ({m['indicator']})" for m in matched_indicators]
        observed.append({
            "text": f"Telemetry matched local threat indicators: {', '.join(ind_labels)} with verified provenance.",
            "refs": ind_refs,
        })

    # 5. Synthesize Analytical Interpretation
    interpretation = []
    risk_score = incident.get("risk_score", 0)
    categories = incident.get("categories", [])

    if len(categories) >= 2:
        basis_refs, _ = validate_citations([incident_id] + [a["rule_id"] for a in alerts], valid_record_ids)
        interpretation.append({
            "text": f"Compound multi-stage campaign observed spanning {len(categories)} distinct threat categories ({', '.join(categories)}). Activity represents deliberate, structured enumeration progressing toward exploitation.",
            "confidence": "high",
            "basis_refs": basis_refs,
            "gaps": ["Post-exploitation staging undetected beyond perimeter decoys"],
        })
    elif "authentication" in categories:
        basis_refs, _ = validate_citations([incident_id, "DET-AUTH"], valid_record_ids)
        interpretation.append({
            "text": "Sustained authentication burst indicative of credential stuffing or dictionary attack targeting authentication endpoints.",
            "confidence": "high",
            "basis_refs": basis_refs,
            "gaps": ["Originating proxy chain or Tor exit node affiliation unconfirmed"],
        })
    elif "injection" in categories:
        basis_refs, _ = validate_citations([incident_id, "DET-INJ"], valid_record_ids)
        interpretation.append({
            "text": "Payload syntax indicates automated or interactive SQLi/XSS exploratory probe seeking injectable database parameters.",
            "confidence": "medium",
            "basis_refs": basis_refs,
            "gaps": ["Backend database error response leakage unobserved"],
        })
    else:
        basis_refs, _ = validate_citations([incident_id], valid_record_ids)
        interpretation.append({
            "text": f"Low-to-moderate velocity reconnaissance probes observed from source IP {source_ip}.",
            "confidence": "medium",
            "basis_refs": basis_refs,
            "gaps": ["Upstream scanner identity unconfirmed"],
        })

    # 6. Proposed Response Actions (Audited, requires manual operator approval)
    proposed_actions = []
    if risk_score >= 50 or incident.get("severity") in ("high", "critical"):
        # Check if already blocked or already proposed
        is_blocked = db.blocked_sources.find_one({"source_ip": source_ip, "expires_at": {"$gt": now()}})
        existing_action = db.response_actions.find_one({"incident_id": incident_id, "source_ip": source_ip, "state": "proposed"})

        if not is_blocked and not existing_action:
            proposed_actions.append({
                "action_type": "block_source",
                "target": source_ip,
                "ttl_seconds": 300,
                "rationale": f"High risk threat velocity (Risk Score: {risk_score}, Severity: {incident.get('severity')}) across {len(categories)} categories.",
                "requires_approval": True,
            })

    return {
        "incident_id": incident_id,
        "source_ip": source_ip,
        "risk_score": risk_score,
        "analyzed_at": now().isoformat(),
        "observed": observed,
        "interpretation": interpretation,
        "proposed_actions": proposed_actions,
        "valid_references_count": len(valid_record_ids),
    }
