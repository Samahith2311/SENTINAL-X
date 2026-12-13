# Incident correlation, lifecycle, and consolidated logs per SPEC §5, §8, §9
import logging
import secrets
import threading
from datetime import timedelta

from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from app.clock import now
from app.config import settings
from app.database import get_db
from app.risk import evaluate_risk, get_risk_level
from app.rules import Finding

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_incident_lock = threading.Lock()


def count_prior_incidents(source_ip: str, current_incident_id: str | None = None) -> int:
    """Count earlier closed or resolved incidents from the same source IP."""
    db = get_db()
    query: dict = {
        "source_ip": source_ip,
        "status": {"$in": ["resolved", "closed"]},
    }
    if current_incident_id:
        query["incident_id"] = {"$ne": current_incident_id}
    return db.incidents.count_documents(query)


def find_open_incident(source_ip: str, run_id: str | None = None) -> dict | None:
    """Find an active open/investigating/contained incident within CORRELATION_WINDOW_MINUTES.

    If found, increments occurrence_total and refreshes last_seen, then returns it.
    If not found, returns None without creating a new incident.
    """
    db = get_db()
    current_time = now()
    window_start = current_time - timedelta(minutes=settings.CORRELATION_WINDOW_MINUTES)

    incident = db.incidents.find_one({
        "source_ip": source_ip,
        "status": {"$in": ["open", "investigating", "contained"]},
        "last_seen": {"$gte": window_start},
    })

    if incident:
        update_fields: dict = {
            "$set": {"last_seen": current_time},
            "$inc": {"occurrence_total": 1},
        }
        if run_id:
            update_fields["$addToSet"] = {"run_ids": run_id}
        db.incidents.update_one({"_id": incident["_id"]}, update_fields)
        incident["last_seen"] = current_time
        return incident

    return None


def get_or_create_open_incident(source_ip: str, run_id: str | None = None) -> dict:
    """Find an active open/investigating/contained incident within CORRELATION_WINDOW_MINUTES,

    or create a new incident with full initialisation. Thread-safe.
    """
    with _incident_lock:
        db = get_db()
        current_time = now()

        existing = find_open_incident(source_ip, run_id)
        if existing:
            return existing

        incident_id = f"INC-{secrets.token_hex(4).upper()}"

        new_doc = {
            "incident_id": incident_id,
            "source_ip": source_ip,
            "status": "open",
            "severity": "low",
            "risk_score": 0,
            "risk_factors": [],
            "categories": [],
            "rule_ids": [],
            "run_ids": [run_id] if run_id else [],
            "technique_ids": [],
            "asset_id": settings.LAB_ASSET_ID,
            "first_seen": current_time,
            "last_seen": current_time,
            "occurrence_total": 1,
            "notes": [],
            "response_state": "none",
        }
        db.incidents.insert_one(new_doc)

        # Initialise consolidated incident log per SPEC §9
        init_incident_log(incident_id, current_time)
        return new_doc


def init_incident_log(incident_id: str, current_time) -> None:
    """Initialise unique incident_logs document."""
    db = get_db()
    log_doc = {
        "incident_id": incident_id,
        "summary": "Incident created",
        "totals": {
            "observed": 1,
            "groups": 0,
            "samples": 0,
            "alerts": 0,
            "rejected": 0,
        },
        "first_seen": current_time,
        "last_seen": current_time,
        "risk_history": [{"ts": current_time, "score": 0, "level": "low"}],
        "transitions": [{"ts": current_time, "type": "status_change", "actor": "system", "detail": "Incident opened"}],
        "truncated": False,
    }
    try:
        db.incident_logs.update_one(
            {"incident_id": incident_id},
            {"$setOnInsert": log_doc},
            upsert=True,
        )
    except DuplicateKeyError:
        pass


def compute_incident_totals(
    incident_id: str,
    source_ip: str,
    inc: dict | None = None,
    alerts_count: int | None = None,
) -> dict[str, int]:
    """Calculate the five separate totals per SPEC §9 via Mongo $group aggregation.

    Callers that already hold the incident doc or its alert count pass them to skip the re-read.
    """
    db = get_db()
    # 2. Event groups, 3. Samples, and occurrence counts via Mongo aggregation
    pipeline = [
        {"$match": {"incident_id": incident_id}},
        {
            "$group": {
                "_id": None,
                "groups_count": {"$sum": 1},
                "total_from_events": {"$sum": {"$ifNull": ["$occurrence_count", 1]}},
                "samples_count": {"$sum": {"$size": {"$ifNull": ["$samples", []]}}},
            }
        },
    ]
    agg_res = list(db.events.aggregate(pipeline))
    if agg_res:
        groups_count = agg_res[0].get("groups_count", 0)
        total_from_events = agg_res[0].get("total_from_events", 0)
        samples_count = agg_res[0].get("samples_count", 0)
    else:
        groups_count = 0
        total_from_events = 0
        samples_count = 0

    # 1. Observed total from incident
    if inc is None:
        inc = db.incidents.find_one({"incident_id": incident_id})
    observed_total = max(inc.get("occurrence_total", 0) if inc else 0, total_from_events)

    # 4. Alerts
    if alerts_count is None:
        alerts_count = db.alerts.count_documents({"incident_id": incident_id})

    # 5. Rejected requests from runs associated with this incident
    rejected_count = 0
    run_ids = inc.get("run_ids", []) if inc else []
    if run_ids:
        runs = list(db.lab_runs.find({"run_id": {"$in": run_ids}}))
        for r in runs:
            rejected_count += r.get("observed", {}).get("rejected", 0)

    return {
        "observed": observed_total,
        "groups": groups_count,
        "samples": samples_count,
        "alerts": alerts_count,
        "rejected": rejected_count,
    }


def refresh_incident_state(incident_id: str) -> dict:
    """Recompute risk, update incident document, and refresh consolidated log."""
    db = get_db()
    current_time = now()
    inc = db.incidents.find_one({"incident_id": incident_id})
    if not inc:
        return {}

    source_ip = inc["source_ip"]
    categories = inc.get("categories", [])
    highest_sev = inc.get("severity", "low")

    # Find max repetition across alerts
    alerts = list(db.alerts.find({"incident_id": incident_id}))
    max_count = 0
    threshold = 5
    for a in alerts:
        cnt = a.get("occurrence_count", 0)
        if cnt > max_count:
            max_count = cnt
            rid = a.get("rule_id")
            if rid == "DET-AUTH":
                threshold = settings.DET_AUTH_THRESHOLD
            elif rid == "DET-RATE":
                threshold = settings.DET_RATE_THRESHOLD
            elif rid == "DET-API":
                threshold = settings.DET_API_CALLS
            else:
                threshold = 5

    prior_count = count_prior_incidents(source_ip, incident_id)

    # Check threat intel
    intel_match = False
    # Indicators are stored under "indicator" (see intel.py / threat_indicators.json).
    indicators = db.threat_indicators.find_one({"type": "ip", "indicator": source_ip})
    if indicators:
        intel_match = True

    raw_risk, factors = evaluate_risk(
        categories=categories,
        highest_severity=highest_sev,
        max_repetition=(max_count, threshold) if max_count > 0 else None,
        earlier_incidents_count=prior_count,
        asset_criticality="medium",
        threat_intel_match=intel_match,
    )
    risk_lvl = get_risk_level(raw_risk)

    # Map MITRE ATT&CK techniques with evidence conditions per SPEC §16
    from app.intel import map_incident_techniques
    # Event docs are only read as DET-AUTH username evidence, so skip the query otherwise.
    needs_events = any(a.get("rule_id") == "DET-AUTH" for a in alerts)
    events = list(db.events.find({"incident_id": incident_id})) if needs_events else []
    technique_ids = map_incident_techniques(alerts, events)

    # Update incident doc
    db.incidents.update_one(
        {"incident_id": incident_id},
        {
            "$set": {
                "risk_score": raw_risk,
                "risk_factors": factors,
                "technique_ids": technique_ids,
                "last_seen": current_time,
            }
        },
    )


    # Refresh consolidated incident_logs doc
    totals = compute_incident_totals(incident_id, source_ip, inc=inc, alerts_count=len(alerts))
    risk_entry = {"ts": current_time, "score": raw_risk, "level": risk_lvl}

    log = db.incident_logs.find_one({"incident_id": incident_id})
    truncated = False
    risk_hist = (log.get("risk_history", []) if log else []) + [risk_entry]
    if len(risk_hist) > settings.MAX_INCIDENT_LOG_ENTRIES:
        risk_hist = risk_hist[-settings.MAX_INCIDENT_LOG_ENTRIES:]
        truncated = True

    db.incident_logs.update_one(
        {"incident_id": incident_id},
        {
            "$set": {
                "totals": totals,
                "last_seen": current_time,
                "risk_history": risk_hist,
                "truncated": truncated,
                "summary": f"Incident {incident_id} active with {len(categories)} categories, risk {raw_risk} ({risk_lvl})",
            }
        },
        upsert=True,
    )

    # Automatic response action proposal if high/critical
    if raw_risk >= 50 and inc.get("response_state") == "none":
        from app.response import propose_containment_action
        propose_containment_action(incident_id, source_ip, raw_risk)

    return db.incidents.find_one({"incident_id": incident_id})


def record_finding(
    incident: dict,
    finding: Finding,
    evidence_event_id: str,
    latency_ms: float = 0.0,
    run_id: str | None = None,
) -> dict:
    """Record or update alert with unique (incident_id, rule_id) constraint.

    Update incident categories, rule_ids, and severity if finding is higher.
    """
    db = get_db()
    current_time = now()
    incident_id = incident["incident_id"]
    source_ip = incident["source_ip"]

    alert_filter = {"incident_id": incident_id, "rule_id": finding.rule_id}
    add_to_set = {"evidence_event_ids": evidence_event_id}
    if run_id:
        add_to_set["run_ids"] = run_id

    def apply_alert_update(insert_if_missing: bool) -> dict | None:
        update = {
            "$set": {
                "last_seen": current_time,
                "detection_latency_ms": latency_ms,
            },
            "$inc": {"occurrence_count": 1},
            "$addToSet": add_to_set,
        }
        if insert_if_missing:
            update["$setOnInsert"] = {
                "alert_id": f"ALT-{secrets.token_hex(4).upper()}",
                "category": finding.category,
                "severity": finding.severity,
                "status": "new",
                "source_ip": source_ip,
                "first_seen": current_time,
            }
        return db.alerts.find_one_and_update(
            alert_filter, update, upsert=insert_if_missing, return_document=ReturnDocument.AFTER
        )

    try:
        alert_full = apply_alert_update(True)
    except DuplicateKeyError:
        alert_full = apply_alert_update(False)

    # Keep only the 20 most recent evidence ids; write the trim only once the cap is exceeded.
    evidence_ids = (alert_full or {}).get("evidence_event_ids", [])
    if len(evidence_ids) > 20:
        db.alerts.update_one(
            alert_filter,
            {"$push": {"evidence_event_ids": {"$each": [], "$slice": -20}}},
        )
        alert_full["evidence_event_ids"] = evidence_ids[-20:]
    alert_doc = {k: v for k, v in alert_full.items() if k != "_id"} if alert_full else None

    # Promote incident severity if finding is higher
    current_sev = incident.get("severity", "low")
    new_sev = finding.severity if SEVERITY_ORDER.get(finding.severity, 0) > SEVERITY_ORDER.get(current_sev, 0) else current_sev

    db.incidents.update_one(
        {"incident_id": incident_id},
        {
            "$addToSet": {
                "categories": finding.category,
                "rule_ids": finding.rule_id,
            },
            "$set": {
                "severity": new_sev,
                "last_seen": current_time,
            },
        },
    )

    # Recompute risk and refresh consolidated incident log
    updated_inc = refresh_incident_state(incident_id)

    if run_id and alert_doc and "alert_id" in alert_doc:
        db.lab_runs.update_one(
            {"run_id": run_id},
            {"$addToSet": {"touched_alert_ids": alert_doc["alert_id"]}},
        )

    # Publish SSE events per SPEC §6 step 8
    try:
        from app.realtime import hub
        if alert_doc:
            hub.publish("alert", alert_doc)
        if updated_inc:
            clean_inc = {k: v for k, v in updated_inc.items() if k != "_id"}
            hub.publish("incident", clean_inc)
            hub.publish("risk", {"incident_id": incident_id, "score": clean_inc.get("risk_score"), "factors": clean_inc.get("risk_factors")})
    except Exception:
        logger.exception("Failed to publish alert/incident/risk event to realtime hub")

    return alert_full


def update_incident_status(
    incident_id: str,
    new_status: str,
    actor: str = "system",
    detail: str = "",
) -> dict:
    """Transition incident status, record transition in incident_logs, and audit."""
    db = get_db()
    current_time = now()
    inc = db.incidents.find_one({"incident_id": incident_id})
    if not inc:
        return {}

    old_status = inc.get("status", "open")
    if old_status == new_status:
        return inc

    db.incidents.update_one(
        {"incident_id": incident_id},
        {"$set": {"status": new_status, "last_seen": current_time}},
    )

    transition = {
        "ts": current_time,
        "type": "status_change",
        "actor": actor,
        "detail": detail or f"Status changed from {old_status} to {new_status}",
    }

    log = db.incident_logs.find_one({"incident_id": incident_id})
    trans_list = (log.get("transitions", []) if log else []) + [transition]
    truncated = False
    if len(trans_list) > settings.MAX_INCIDENT_LOG_ENTRIES:
        trans_list = trans_list[-settings.MAX_INCIDENT_LOG_ENTRIES:]
        truncated = True

    db.incident_logs.update_one(
        {"incident_id": incident_id},
        {
            "$set": {
                "transitions": trans_list,
                "last_seen": current_time,
                "truncated": truncated,
            }
        },
    )

    return db.incidents.find_one({"incident_id": incident_id})
