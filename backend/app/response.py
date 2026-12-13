# Response actions, containment, and verification per SPEC §10
import ipaddress
import secrets
from datetime import timedelta

from app.clock import now
from app.config import settings
from app.database import get_db


def is_ip_allowlisted(source_ip: str) -> bool:
    """Check if IP is in the lab allowlist (supports exact IP and CIDR)."""
    db = get_db()
    lab_settings = db.settings.find_one({"_id": "lab"}) or {}
    allowlist = lab_settings.get("allowlist", [])
    try:
        src = ipaddress.ip_address(source_ip)
    except ValueError:
        return False

    for entry in allowlist:
        entry = str(entry).strip()
        if not entry:
            continue
        try:
            if "/" in entry:
                net = ipaddress.ip_network(entry, strict=False)
                if src in net:
                    return True
            else:
                if src == ipaddress.ip_address(entry):
                    return True
        except ValueError:
            continue
    return False


def expire_stale_actions(current_time=None) -> None:
    """Mark applied and verified actions as expired once their TTL expires_at passes."""
    db = get_db()
    current_time = current_time or now()
    stale = list(db.response_actions.find({
        "state": {"$in": ["applied", "verified"]},
        "expires_at": {"$lte": current_time},
    }))
    for act in stale:
        history_entry = {
            "ts": current_time,
            "state": "expired",
            "actor": "system",
            "note": "Block expired by TTL",
        }
        db.response_actions.update_one(
            {"action_id": act["action_id"]},
            {
                "$set": {"state": "expired"},
                "$push": {"history": {"$each": [history_entry], "$slice": -20}},
            },
        )
    db.blocked_sources.delete_many({"expires_at": {"$lte": current_time}})


def propose_containment_action(
    incident_id: str,
    source_ip: str,
    risk_score: int,
    proposed_by: str = "system",
) -> dict | None:
    """Create a proposed containment action for high or critical incidents."""
    current_time = now()
    expire_stale_actions(current_time)

    if is_ip_allowlisted(source_ip):
        return None

    db = get_db()
    inc = db.incidents.find_one({"incident_id": incident_id})
    if not inc:
        raise ValueError("incident_not_found")
    if inc.get("source_ip") != source_ip:
        raise ValueError("source_ip_mismatch")
    if inc.get("status") in ("resolved", "closed"):
        return None

    actual_score = inc.get("risk_score", risk_score)

    # Check if an active or proposed action already exists
    existing = db.response_actions.find_one({
        "source_ip": source_ip,
        "state": {"$in": ["proposed", "applied", "verified"]},
    })
    if existing:
        return existing

    action_id = f"ACT-{secrets.token_hex(4).upper()}"
    action_type = "block_source"

    # Fetch incident evidence
    evidence_events = list(db.events.find({"incident_id": incident_id}, {"_id": 1}).limit(10))
    evidence_ids = [e["_id"] for e in evidence_events]

    doc = {
        "action_id": action_id,
        "type": action_type,
        "incident_id": incident_id,
        "source_ip": source_ip,
        "scope": "/lab/*",
        "state": "proposed",
        "proposed_by": proposed_by,
        "approved_by": None,
        "reason": f"Automated recommendation: risk score {actual_score} reached containment threshold",
        "evidence_event_ids": evidence_ids,
        "ttl_seconds": settings.BLOCK_TTL_SECONDS,
        "created_at": current_time,
        "expires_at": None,
        "applied_at": None,
        "verified_at": None,
        "verified_event_id": None,
        "history": [
            {"ts": current_time, "state": "proposed", "actor": proposed_by, "note": "Action proposed"}
        ],
    }
    db.response_actions.insert_one(doc)

    db.incidents.update_one(
        {"incident_id": incident_id},
        {"$set": {"response_state": "proposed"}},
    )

    # If AUTO_CONTAIN is enabled, apply immediately
    if settings.AUTO_CONTAIN:
        apply_action(action_id, approved_by="system", actor="system")

    return db.response_actions.find_one({"action_id": action_id})


def apply_action(action_id: str, approved_by: str = "analyst", actor: str = "analyst") -> dict:
    """Approve and apply a response action, creating blocked_sources entry."""
    db = get_db()
    action = db.response_actions.find_one({"action_id": action_id})
    if not action:
        raise ValueError("action_not_found")

    # BUG-009: State guard: only allow approval from 'proposed'
    if action.get("state") != "proposed":
        raise ValueError("action_not_proposed")

    source_ip = action["source_ip"]
    if is_ip_allowlisted(source_ip):
        raise ValueError("ip_allowlisted")

    current_time = now()
    ttl = action.get("ttl_seconds", settings.BLOCK_TTL_SECONDS)
    expires_at = current_time + timedelta(seconds=ttl)

    # Upsert blocked_sources
    kind = "rate_limit" if action["type"] == "rate_limit" else "block"
    db.blocked_sources.update_one(
        {"source_ip": source_ip},
        {
            "$set": {
                "kind": kind,
                "action_id": action_id,
                "incident_id": action.get("incident_id"),
                "reason": action.get("reason"),
                "created_at": current_time,
                "expires_at": expires_at,
            }
        },
        upsert=True,
    )

    # Update response_action
    history_entry = {
        "ts": current_time,
        "state": "applied",
        "actor": actor,
        "note": f"Action applied with TTL {ttl}s",
    }
    db.response_actions.update_one(
        {"action_id": action_id},
        {
            "$set": {
                "state": "applied",
                "approved_by": approved_by,
                "applied_at": current_time,
                "expires_at": expires_at,
            },
            "$push": {"history": {"$each": [history_entry], "$slice": -20}},
        },
    )

    # Update incident state to contained only if currently open or investigating
    inc_id = action.get("incident_id")
    if inc_id:
        db.incidents.update_one(
            {"incident_id": inc_id, "status": {"$in": ["open", "investigating"]}},
            {"$set": {"status": "contained", "response_state": "applied"}},
        )

    # Write audit log
    from app.audit import log_audit_event
    log_audit_event(
        actor=actor,
        action="response_apply",
        target=source_ip,
        outcome="success",
        detail={"action_id": action_id, "type": action["type"], "ttl": ttl},
        source_ip=source_ip,
    )

    return db.response_actions.find_one({"action_id": action_id})


def reject_action(action_id: str, actor: str = "analyst", reason: str = "") -> dict:
    """Reject a proposed action."""
    db = get_db()
    current_time = now()
    action = db.response_actions.find_one({"action_id": action_id})
    if not action:
        raise ValueError("action_not_found")

    history_entry = {
        "ts": current_time,
        "state": "rejected",
        "actor": actor,
        "note": reason or "Action rejected by analyst",
    }
    db.response_actions.update_one(
        {"action_id": action_id},
        {
            "$set": {"state": "rejected"},
            "$push": {"history": {"$each": [history_entry], "$slice": -20}},
        },
    )

    inc_id = action.get("incident_id")
    if inc_id:
        db.incidents.update_one(
            {"incident_id": inc_id},
            {"$set": {"response_state": "rejected"}},
        )

    from app.audit import log_audit_event
    log_audit_event(
        actor=actor,
        action="response_reject",
        target=action["source_ip"],
        outcome="success",
        detail={"action_id": action_id, "reason": reason},
    )

    return db.response_actions.find_one({"action_id": action_id})


def release_block(source_ip: str, actor: str = "analyst") -> bool:
    """Release active containment for a source IP."""
    db = get_db()
    current_time = now()
    block = db.blocked_sources.find_one({"source_ip": source_ip})
    if not block:
        return False

    db.blocked_sources.delete_one({"source_ip": source_ip})

    action_id = block.get("action_id")
    if action_id:
        history_entry = {
            "ts": current_time,
            "state": "released",
            "actor": actor,
            "note": "Block released by analyst",
        }
        db.response_actions.update_one(
            {"action_id": action_id},
            {
                "$set": {"state": "released"},
                "$push": {"history": {"$each": [history_entry], "$slice": -20}},
            },
        )

    inc_id = block.get("incident_id")
    if inc_id:
        db.incidents.update_one(
            {"incident_id": inc_id},
            {"$set": {"response_state": "released"}},
        )

    from app.audit import log_audit_event
    log_audit_event(
        actor=actor,
        action="block_release",
        target=source_ip,
        outcome="success",
        detail={"source_ip": source_ip},
    )
    return True


def extend_block(source_ip: str, additional_seconds: int = 300, actor: str = "analyst") -> dict:
    """Extend the expiration time of an active block."""
    db = get_db()
    block = db.blocked_sources.find_one({"source_ip": source_ip})
    if not block:
        raise ValueError("block_not_found")

    current_time = now()
    base_exp = block.get("expires_at") or current_time
    if base_exp < current_time:
        base_exp = current_time

    new_expires = base_exp + timedelta(seconds=additional_seconds)
    db.blocked_sources.update_one(
        {"source_ip": source_ip},
        {"$set": {"expires_at": new_expires}},
    )

    action_id = block.get("action_id")
    if action_id:
        db.response_actions.update_one(
            {"action_id": action_id},
            {"$set": {"expires_at": new_expires}},
        )

    from app.audit import log_audit_event
    log_audit_event(
        actor=actor,
        action="block_extend",
        target=source_ip,
        outcome="success",
        detail={"additional_seconds": additional_seconds, "new_expires": new_expires.isoformat()},
    )
    return db.blocked_sources.find_one({"source_ip": source_ip})


def verify_containment_action(source_ip: str, event_fingerprint: str) -> None:
    """When a subsequent request is blocked, verify the applied action and record event id."""
    db = get_db()
    current_time = now()
    action = db.response_actions.find_one({
        "source_ip": source_ip,
        "state": "applied",
    })
    if action:
        history_entry = {
            "ts": current_time,
            "state": "verified",
            "actor": "system",
            "note": f"Verified via subsequent blocked request: {event_fingerprint}",
        }
        db.response_actions.update_one(
            {"action_id": action["action_id"]},
            {
                "$set": {
                    "state": "verified",
                    "verified_at": current_time,
                    "verified_event_id": event_fingerprint,
                },
                "$push": {"history": {"$each": [history_entry], "$slice": -20}},
            },
        )
        # Update incident response state
        inc_id = action.get("incident_id")
        if inc_id:
            db.incidents.update_one(
                {"incident_id": inc_id},
                {"$set": {"response_state": "verified"}},
            )
