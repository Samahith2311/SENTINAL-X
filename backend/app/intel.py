# ATT&CK and Threat Intelligence Module per SPEC §13, §16
import json
import os
import re
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from app.audit import log_audit_event
from app.auth import require_admin, require_analyst, verify_csrf
from app.clock import now
from app.database import get_db

router = APIRouter(prefix="/api", tags=["intel"])

DATA_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "data"))
TECHNIQUES_FILE = os.path.join(DATA_DIR, "attack_techniques.json")
INDICATORS_FILE = os.path.join(DATA_DIR, "threat_indicators.json")


def load_attack_techniques_file() -> dict:
    if not os.path.exists(TECHNIQUES_FILE):
        return {"attack_version": "v15.1", "retrieved_on": "", "techniques": []}
    with open(TECHNIQUES_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def init_threat_indicators(db):
    """Seed threat indicators from threat_indicators.json if collection is empty."""
    if db.threat_indicators.count_documents({}) == 0 and os.path.exists(INDICATORS_FILE):
        with open(INDICATORS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            current_time = now()
            for item in data:
                item["created_at"] = current_time
                item["last_seen"] = current_time
                item["match_count"] = 0
            if data:
                db.threat_indicators.insert_many(data)


# --- 1. MITRE ATT&CK Endpoints & Mapping Logic ---

@router.get("/attack/techniques")
def get_attack_techniques(user: dict = Depends(require_analyst)):
    """Return mapped ATT&CK techniques with version and retrieval metadata per SPEC §16."""
    data = load_attack_techniques_file()
    return data


@router.get("/attack/coverage")
def get_attack_coverage(user: dict = Depends(require_analyst)):
    """Return ATT&CK coverage analysis across implemented detection rules."""
    data = load_attack_techniques_file()
    all_techniques = {t["id"]: t for t in data.get("techniques", [])}

    db = get_db()
    # Find techniques observed in active or past incidents
    observed_pipeline = [
        {"$unwind": "$technique_ids"},
        {"$group": {"_id": "$technique_ids", "incident_count": {"$sum": 1}}},
    ]
    observed_counts = {r["_id"]: r["incident_count"] for r in db.incidents.aggregate(observed_pipeline)}

    coverage_map = [
        {
            "rule_id": "DET-AUTH",
            "rule_name": "Authentication Burst Detector",
            "technique_id": "T1110",
            "technique_name": all_techniques.get("T1110", {}).get("name", "Brute Force"),
            "subtechniques": ["T1110.001", "T1110.003"],
            "evidence_condition": "T1110.001 if single username repeated; T1110.003 if >= 3 distinct usernames",
            "incidents_observed": observed_counts.get("T1110", 0) + observed_counts.get("T1110.001", 0) + observed_counts.get("T1110.003", 0),
        },
        {
            "rule_id": "DET-RECON",
            "rule_name": "Path Probing & Reconnaissance",
            "technique_id": "T1595",
            "technique_name": all_techniques.get("T1595", {}).get("name", "Active Scanning"),
            "subtechniques": ["T1595.003"],
            "evidence_condition": "Always mapped on path probing and sensitive file discovery",
            "incidents_observed": observed_counts.get("T1595", 0) + observed_counts.get("T1595.003", 0),
        },
        {
            "rule_id": "DET-INJ",
            "rule_name": "Injection Marker & Syntax Detector",
            "technique_id": "T1190",
            "technique_name": all_techniques.get("T1190", {}).get("name", "Exploit Public-Facing Application"),
            "subtechniques": [],
            "evidence_condition": "Canary injection marker or SQLi/XSS/Command pattern on /lab endpoint",
            "incidents_observed": observed_counts.get("T1190", 0),
        },
        {
            "rule_id": "DET-RATE",
            "rule_name": "Request Rate Abuse Detector",
            "technique_id": "T1499",
            "technique_name": all_techniques.get("T1499", {}).get("name", "Endpoint Denial of Service"),
            "subtechniques": [],
            "evidence_condition": "Parent technique only; rate threshold crossed",
            "incidents_observed": observed_counts.get("T1499", 0),
        },
        {
            "rule_id": "DET-UA",
            "rule_name": "Automated Scanner Signature",
            "technique_id": "T1595.002",
            "technique_name": all_techniques.get("T1595.002", {}).get("name", "Vulnerability Scanning"),
            "subtechniques": [],
            "evidence_condition": "User-Agent signature matches known scanning tool (sqlmap, nikto, etc.)",
            "incidents_observed": observed_counts.get("T1595.002", 0),
        },
        {
            "rule_id": "DET-API",
            "rule_name": "API Enumeration & Object Scraping",
            "technique_id": None,
            "technique_name": "No direct mapping",
            "subtechniques": [],
            "evidence_condition": "Application-layer API scraping without explicit enterprise MITRE pattern",
            "incidents_observed": 0,
        },
        {
            "rule_id": "DET-MULTI",
            "rule_name": "Multi-Stage Attack Correlator",
            "technique_id": None,
            "technique_name": "Constituent techniques",
            "subtechniques": [],
            "evidence_condition": "Compound multi-stage activity inherits constituent technique IDs",
            "incidents_observed": 0,
        },
    ]

    return {
        "attack_version": data.get("attack_version", "v15.1"),
        "retrieved_on": data.get("retrieved_on", ""),
        "covered_techniques_count": len([c for c in coverage_map if c["technique_id"]]),
        "total_implemented_rules": len(coverage_map),
        "coverage": coverage_map,
    }


def map_incident_techniques(alerts: list, events: list) -> list[str]:
    """Evaluate evidence conditions from SPEC §16 and return justified ATT&CK technique IDs."""
    techniques = set()
    rule_ids = {a.get("rule_id") for a in alerts}

    # 1. DET-AUTH -> T1110; T1110.001 if one username repeated; T1110.003 if >= 3 distinct usernames
    if "DET-AUTH" in rule_ids:
        techniques.add("T1110")
        usernames = set()
        for ev in events:
            if ev.get("category") == "authentication" and ev.get("detail"):
                u = ev["detail"].get("username")
                if u:
                    usernames.add(u)
        if len(usernames) >= 3:
            techniques.add("T1110.003")
        elif len(usernames) == 1:
            techniques.add("T1110.001")

    # 2. DET-RECON -> T1595, T1595.003
    if "DET-RECON" in rule_ids:
        techniques.add("T1595")
        techniques.add("T1595.003")

    # 3. DET-INJ -> T1190
    if "DET-INJ" in rule_ids:
        techniques.add("T1190")

    # 4. DET-RATE -> T1499 (parent only)
    if "DET-RATE" in rule_ids:
        techniques.add("T1499")

    # 5. DET-UA -> T1595.002
    if "DET-UA" in rule_ids:
        techniques.add("T1595.002")

    return sorted(list(techniques))


# --- 2. Threat Intelligence Endpoints ---

class ThreatIndicatorCreatePayload(BaseModel):
    indicator: str
    type: str = "ip"  # ip, regex, user_agent_substring
    confidence: str = "medium"  # low, medium, high
    description: str
    tags: List[str] = []


class ThreatMatchPayload(BaseModel):
    source_ip: Optional[str] = None
    path: Optional[str] = None
    query: Optional[str] = None
    user_agent: Optional[str] = None
    body_text: Optional[str] = None


@router.get("/threat-intel")
def list_threat_indicators(
    type: Optional[str] = None,
    provenance: Optional[str] = None,
    q: Optional[str] = None,
    user: dict = Depends(require_analyst),
):
    """List threat indicators from local MongoDB repository per SPEC §16."""
    db = get_db()
    init_threat_indicators(db)

    filt = {}
    if type:
        filt["type"] = type
    if provenance:
        filt["provenance"] = provenance
    if q:
        filt["$or"] = [
            {"indicator": {"$regex": q, "$options": "i"}},
            {"description": {"$regex": q, "$options": "i"}},
            {"tags": {"$in": [q]}},
        ]

    indicators = list(db.threat_indicators.find(filt, {"_id": 0}).sort("created_at", -1))
    return {
        "total": len(indicators),
        "indicators": indicators,
    }


@router.post("/threat-intel")
def create_threat_indicator(
    request: Request,
    payload: ThreatIndicatorCreatePayload,
    user: dict = Depends(require_admin),
    _csrf: None = Depends(verify_csrf),
):
    """Admin adds an operator-added threat indicator per SPEC §16."""
    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host
    current_time = now()

    indicator_val = payload.indicator.strip()
    if not indicator_val:
        raise HTTPException(status_code=400, detail="indicator_cannot_be_empty")

    existing = db.threat_indicators.find_one({"indicator": indicator_val})
    if existing:
        raise HTTPException(status_code=409, detail="indicator_already_exists")

    indicator_id = f"TI-{db.threat_indicators.count_documents({}) + 1:03d}"
    doc = {
        "indicator_id": indicator_id,
        "indicator": indicator_val,
        "type": payload.type,
        "source": f"Operator ({user['username']})",
        "provenance": "operator-added",
        "confidence": payload.confidence,
        "description": payload.description,
        "tags": payload.tags,
        "created_at": current_time,
        "last_seen": current_time,
        "match_count": 0,
    }
    db.threat_indicators.insert_one(doc)

    log_audit_event(
        actor=user["username"],
        action="threat_intel_create",
        target=indicator_val,
        outcome="success",
        detail={"type": payload.type, "confidence": payload.confidence},
        source_ip=source_ip,
    )

    return {k: v for k, v in doc.items() if k != "_id"}


@router.post("/threat-intel/match")
def match_threat_indicators(payload: ThreatMatchPayload, user: dict = Depends(require_analyst)):
    """Check inputs against local threat indicators without outbound lookups per SPEC §16."""
    db = get_db()
    init_threat_indicators(db)

    matches = []
    indicators = list(db.threat_indicators.find({}, {"_id": 0}))

    for ind in indicators:
        matched = False
        match_context = ""

        if ind["type"] == "ip" and payload.source_ip:
            if ind["indicator"] == payload.source_ip:
                matched = True
                match_context = f"Source IP matches indicator: {payload.source_ip}"

        elif ind["type"] == "user_agent_substring" and payload.user_agent:
            if ind["indicator"].lower() in payload.user_agent.lower():
                matched = True
                match_context = f"User-Agent contains signature: '{ind['indicator']}'"

        elif ind["type"] == "regex":
            try:
                rx = re.compile(ind["indicator"])
                # Check path, query, body
                if payload.path and rx.search(payload.path):
                    matched = True
                    match_context = f"Path matched regex: {ind['indicator']}"
                elif payload.query and rx.search(payload.query):
                    matched = True
                    match_context = f"Query string matched regex: {ind['indicator']}"
                elif payload.body_text and rx.search(payload.body_text):
                    matched = True
                    match_context = f"Request body matched regex: {ind['indicator']}"
            except re.error:
                pass

        if matched:
            matches.append({
                "indicator_id": ind["indicator_id"],
                "indicator": ind["indicator"],
                "type": ind["type"],
                "confidence": ind["confidence"],
                "provenance": ind["provenance"],
                "context": match_context,
            })

    return {
        "matched": len(matches) > 0,
        "match_count": len(matches),
        "matches": matches,
    }
