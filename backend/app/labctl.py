import ipaddress
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from app.audit import log_audit_event
from app.auth import require_admin, require_analyst, verify_csrf
from app.clock import now
from app.database import get_db
from app.realtime import hub

router = APIRouter(prefix="/api/lab-control", tags=["lab-control"])

_in_flight_lock = threading.Lock()
_in_flight_count = 0


def inc_in_flight():
    global _in_flight_count
    with _in_flight_lock:
        _in_flight_count += 1


def dec_in_flight():
    global _in_flight_count
    with _in_flight_lock:
        _in_flight_count = max(0, _in_flight_count - 1)


def get_in_flight() -> int:
    with _in_flight_lock:
        return _in_flight_count


class AllowlistPayload(BaseModel):
    allowlist: list[str]


class ClearPreviewPayload(BaseModel):
    scope: str = "all"


class ClearPayload(BaseModel):
    confirm: str
    scope: str = "all"


class ResetPayload(BaseModel):
    confirm: str
    keep_run_history: bool = False


@router.get("/state")
def get_lab_state(user: dict = Depends(require_analyst)):
    db = get_db()
    current_time = now()
    lab_doc = db.settings.find_one({"_id": "lab"}) or {}

    active_runs = db.lab_runs.count_documents({"state": {"$in": ["ready", "running"]}})
    active_blocks = db.blocked_sources.count_documents({"expires_at": {"$gt": current_time}})

    return {
        "lab_enabled": lab_doc.get("lab_enabled", True),
        "reset_in_progress": lab_doc.get("reset_in_progress", False),
        "generation": lab_doc.get("generation", 1),
        "active_runs_count": active_runs,
        "active_blocks_count": active_blocks,
        "allowlist": lab_doc.get("allowlist", ["127.0.0.1", "::1"]),
    }


@router.post("/stop")
def stop_lab(
    request: Request,
    user: dict = Depends(require_admin),
    _csrf: None = Depends(verify_csrf),
):
    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host
    db.settings.update_one({"_id": "lab"}, {"$set": {"lab_enabled": False}}, upsert=True)

    log_audit_event(
        actor=user["username"],
        action="lab_stop",
        target="system",
        outcome="success",
        detail={"reason": "kill_switch_engaged"},
        source_ip=source_ip,
    )
    hub.publish("health", {"lab_enabled": False, "status": "stopped"})
    return {"status": "stopped", "lab_enabled": False}


@router.post("/start")
def start_lab(
    request: Request,
    user: dict = Depends(require_admin),
    _csrf: None = Depends(verify_csrf),
):
    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host
    db.settings.update_one({"_id": "lab"}, {"$set": {"lab_enabled": True}}, upsert=True)

    log_audit_event(
        actor=user["username"],
        action="lab_start",
        target="system",
        outcome="success",
        detail={"reason": "kill_switch_disengaged"},
        source_ip=source_ip,
    )
    hub.publish("health", {"lab_enabled": True, "status": "running"})
    return {"status": "started", "lab_enabled": True}


@router.get("/allowlist")
def get_allowlist(user: dict = Depends(require_admin)):
    db = get_db()
    lab_doc = db.settings.find_one({"_id": "lab"}) or {}
    return {"allowlist": lab_doc.get("allowlist", ["127.0.0.1", "::1"])}


@router.put("/allowlist")
def update_allowlist(
    request: Request,
    payload: AllowlistPayload,
    user: dict = Depends(require_admin),
    _csrf: None = Depends(verify_csrf),
):
    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host

    cleaned = []
    for item in payload.allowlist:
        raw = str(item).strip()
        if not raw:
            continue
        try:
            if "/" in raw:
                ipaddress.ip_network(raw, strict=False)
            else:
                ipaddress.ip_address(raw)
            cleaned.append(raw)
        except ValueError:
            raise HTTPException(status_code=422, detail=f"invalid_ip_or_cidr: {raw}")

    db.settings.update_one({"_id": "lab"}, {"$set": {"allowlist": cleaned}}, upsert=True)

    log_audit_event(
        actor=user["username"],
        action="allowlist_update",
        target="settings",
        outcome="success",
        detail={"allowlist": cleaned},
        source_ip=source_ip,
    )
    return {"status": "updated", "allowlist": cleaned}


def _build_scope_filter(scope: str) -> dict:
    if scope == "all":
        return {}
    if scope.startswith("run:"):
        run_id = scope[4:]
        return {"run_id": run_id}
    raise HTTPException(status_code=400, detail="invalid_scope")


def _partition_run_incidents(db, run_id: str) -> tuple[set[str], list[str]]:
    """Partition incidents affected by run_id into exclusive vs multi-run incidents."""
    run_events = list(db.events.find({"run_id": run_id}, {"_id": 1, "incident_id": 1}))
    cand_inc_ids = {e["incident_id"] for e in run_events if e.get("incident_id")}
    cand_inc_ids.update(db.incidents.distinct("incident_id", {"run_ids": run_id}))

    exclusive_incident_ids = set()
    multi_run_incident_ids = []

    for inc_id in cand_inc_ids:
        other_events = db.events.count_documents({"incident_id": inc_id, "run_id": {"$ne": run_id}})
        inc = db.incidents.find_one({"incident_id": inc_id})
        other_runs = [r for r in inc.get("run_ids", []) if r != run_id] if inc else []

        if other_events == 0 and not other_runs:
            exclusive_incident_ids.add(inc_id)
        else:
            multi_run_incident_ids.append(inc_id)

    return exclusive_incident_ids, multi_run_incident_ids


@router.post("/clear/preview")
def preview_clear(
    payload: ClearPreviewPayload,
    user: dict = Depends(require_admin),
):
    db = get_db()
    scope = payload.scope
    _build_scope_filter(scope)

    if scope == "all":
        counts = {
            "events": db.events.count_documents({}),
            "detection_windows": db.detection_windows.count_documents({}),
            "alerts": db.alerts.count_documents({}),
            "incidents": db.incidents.count_documents({}),
            "incident_logs": db.incident_logs.count_documents({}),
            "lab_runs": db.lab_runs.count_documents({}),
            "response_actions": db.response_actions.count_documents({}),
            "blocked_sources": db.blocked_sources.count_documents({}),
        }
        return {
            "scope": scope,
            "counts": counts,
            "total": sum(counts.values()),
        }
    else:
        run_id = scope[4:]
        exclusive_inc_ids, multi_run_inc_ids = _partition_run_incidents(db, run_id)
        run_doc = db.lab_runs.find_one({"run_id": run_id})
        source_ip = run_doc.get("source_ip") if run_doc else None

        counts = {
            "events": db.events.count_documents({"run_id": run_id}),
            "detection_windows": db.detection_windows.count_documents({"source_ip": source_ip}) if source_ip else 0,
            "alerts": db.alerts.count_documents({"incident_id": {"$in": list(exclusive_inc_ids)}}),
            "incidents": len(exclusive_inc_ids),
            "incident_logs": db.incident_logs.count_documents({"incident_id": {"$in": list(exclusive_inc_ids)}}),
            "lab_runs": db.lab_runs.count_documents({"run_id": run_id}),
            "response_actions": 0,
            "blocked_sources": 0,
        }
        return {
            "scope": scope,
            "counts": counts,
            "total": sum(counts.values()),
            "retained_multi_run_incidents": multi_run_inc_ids,
        }


@router.post("/clear")
def execute_clear(
    request: Request,
    payload: ClearPayload,
    user: dict = Depends(require_admin),
    _csrf: None = Depends(verify_csrf),
):
    """Scoped Clear of lab activity per SPEC §10. Preserves users, sessions, assets, settings, audit_logs."""
    if payload.confirm != "CLEAR":
        raise HTTPException(status_code=400, detail="confirmation_text_must_be_CLEAR")

    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host
    scope = payload.scope
    _build_scope_filter(scope)

    # 1. Record previous lab_enabled state
    lab_doc = db.settings.find_one({"_id": "lab"}) or {}
    prev_lab_enabled = lab_doc.get("lab_enabled", True)

    # Temporarily pause lab
    db.settings.update_one({"_id": "lab"}, {"$set": {"lab_enabled": False}}, upsert=True)

    # Poll in-flight count up to 5s until 0
    drain_start = time.monotonic()
    while time.monotonic() - drain_start < 5.0:
        if get_in_flight() == 0:
            break
        time.sleep(0.05)

    deleted_counts = {}
    target_collections = [
        "events",
        "detection_windows",
        "alerts",
        "incidents",
        "incident_logs",
        "lab_runs",
        "response_actions",
        "blocked_sources",
    ]

    verified = False
    retained_multi_run_incidents = []

    try:
        if scope == "all":
            for coll_name in target_collections:
                res = getattr(db, coll_name).delete_many({})
                deleted_counts[coll_name] = res.deleted_count

            # Verify recount in scope (all)
            for coll_name in target_collections:
                rem = getattr(db, coll_name).count_documents({})
                if rem > 0:
                    raise RuntimeError(f"Clear verification failed: {coll_name} has {rem} remaining docs")
        else:
            run_id = scope[4:]
            exclusive_inc_ids, multi_run_inc_ids = _partition_run_incidents(db, run_id)
            retained_multi_run_incidents = multi_run_inc_ids

            # Multi-run incidents: pull this run_id, do not delete incident
            if multi_run_inc_ids:
                db.incidents.update_many(
                    {"incident_id": {"$in": multi_run_inc_ids}},
                    {"$pull": {"run_ids": run_id}},
                )

            run_doc = db.lab_runs.find_one({"run_id": run_id})
            run_source_ip = run_doc.get("source_ip") if run_doc else None

            deleted_counts["events"] = db.events.delete_many({"run_id": run_id}).deleted_count
            deleted_counts["lab_runs"] = db.lab_runs.delete_many({"run_id": run_id}).deleted_count
            if run_source_ip:
                deleted_counts["detection_windows"] = db.detection_windows.delete_many({"source_ip": run_source_ip}).deleted_count
            else:
                deleted_counts["detection_windows"] = 0

            if exclusive_inc_ids:
                excl_list = list(exclusive_inc_ids)
                deleted_counts["alerts"] = db.alerts.delete_many({"incident_id": {"$in": excl_list}}).deleted_count
                deleted_counts["incidents"] = db.incidents.delete_many({"incident_id": {"$in": excl_list}}).deleted_count
                deleted_counts["incident_logs"] = db.incident_logs.delete_many({"incident_id": {"$in": excl_list}}).deleted_count
            else:
                deleted_counts["alerts"] = 0
                deleted_counts["incidents"] = 0
                deleted_counts["incident_logs"] = 0

            deleted_counts["response_actions"] = 0
            deleted_counts["blocked_sources"] = 0

            # Verify recount for run scope:
            rem_events = db.events.count_documents({"run_id": run_id})
            if rem_events > 0:
                raise RuntimeError(f"Clear verification failed: events has {rem_events} remaining docs for run {run_id}")
            rem_runs = db.lab_runs.count_documents({"run_id": run_id})
            if rem_runs > 0:
                raise RuntimeError(f"Clear verification failed: lab_runs has {rem_runs} remaining docs for run {run_id}")
            if exclusive_inc_ids:
                rem_inc = db.incidents.count_documents({"incident_id": {"$in": list(exclusive_inc_ids)}})
                if rem_inc > 0:
                    raise RuntimeError(f"Clear verification failed: incidents has {rem_inc} remaining docs")
                rem_alerts = db.alerts.count_documents({"incident_id": {"$in": list(exclusive_inc_ids)}})
                if rem_alerts > 0:
                    raise RuntimeError(f"Clear verification failed: alerts has {rem_alerts} remaining docs")
                rem_logs = db.incident_logs.count_documents({"incident_id": {"$in": list(exclusive_inc_ids)}})
                if rem_logs > 0:
                    raise RuntimeError(f"Clear verification failed: incident_logs has {rem_logs} remaining docs")

        verified = True

        # 3. Bump generation
        db.settings.update_one({"_id": "lab"}, {"$inc": {"generation": 1}}, upsert=True)
        updated_lab = db.settings.find_one({"_id": "lab"}) or {}
        new_gen = updated_lab.get("generation", 1)

    except Exception as exc:
        # Verification or deletion failed! Leave disabled, log audit failure
        db.settings.update_one({"_id": "lab"}, {"$set": {"lab_enabled": False}}, upsert=True)
        log_audit_event(
            actor=user["username"],
            action="clear_lab_activity",
            target="system",
            outcome="failure",
            detail={"scope": scope, "error": str(exc)},
            source_ip=source_ip,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": "clear_failed", "message": str(exc)},
        )
    finally:
        # Restore the previous lab_enabled ONLY IF verification succeeded
        if verified:
            db.settings.update_one({"_id": "lab"}, {"$set": {"lab_enabled": prev_lab_enabled}}, upsert=True)

    # 4. Audit
    log_audit_event(
        actor=user["username"],
        action="clear_lab_activity",
        target="system",
        outcome="success",
        detail={
            "scope": scope,
            "deleted_counts": deleted_counts,
            "generation": new_gen,
            "result": "verified_zero",
            "retained_multi_run_incidents": retained_multi_run_incidents,
        },
        source_ip=source_ip,
    )

    # 5. Emit SSE reset
    hub.publish("reset", {"scope": scope, "generation": new_gen})

    return {
        "status": "cleared",
        "scope": scope,
        "deleted_counts": deleted_counts,
        "generation": new_gen,
        "verified_zero": True,
        "retained_multi_run_incidents": retained_multi_run_incidents,
    }


@router.post("/reset")
def execute_reset(
    request: Request,
    payload: ResetPayload,
    user: dict = Depends(require_admin),
    _csrf: None = Depends(verify_csrf),
):
    """Reset Lab Environment with guard, cancellation, verification, and generation bump per SPEC §10."""
    if payload.confirm != "RESET":
        raise HTTPException(status_code=400, detail="confirmation_text_must_be_RESET")

    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host

    # Step 1: Set reset_in_progress=True (new runs refused)
    db.settings.update_one({"_id": "lab"}, {"$set": {"reset_in_progress": True}}, upsert=True)

    try:
        # Step 2: Cancel active runs
        db.lab_runs.update_many(
            {"state": {"$in": ["ready", "running"]}},
            {"$set": {"state": "cancelled", "cancel_requested": True}},
        )

        # Step 3: Run Clear scope all
        deleted_counts = {}
        target_colls = [
            "events",
            "detection_windows",
            "alerts",
            "incidents",
            "incident_logs",
            "response_actions",
            "blocked_sources",
        ]
        if not payload.keep_run_history:
            target_colls.append("lab_runs")

        for coll_name in target_colls:
            res = getattr(db, coll_name).delete_many({})
            deleted_counts[coll_name] = res.deleted_count

        # Step 4: Verify baseline
        for coll_name in target_colls:
            rem = getattr(db, coll_name).count_documents({})
            if rem > 0:
                raise RuntimeError(f"Reset baseline check failed: {coll_name} has {rem} remaining items")

        active_runs_rem = db.lab_runs.count_documents({"state": {"$in": ["ready", "running"]}})
        if active_runs_rem > 0:
            raise RuntimeError(f"Reset baseline check failed: {active_runs_rem} active runs remaining")

        # Step 5: Bump generation
        db.settings.update_one(
            {"_id": "lab"},
            {"$inc": {"generation": 1}, "$set": {"reset_in_progress": False, "lab_enabled": True}},
            upsert=True,
        )
        updated_lab = db.settings.find_one({"_id": "lab"}) or {}
        new_gen = updated_lab.get("generation", 1)

        # Step 6: Audit log
        log_audit_event(
            actor=user["username"],
            action="reset_lab_environment",
            target="system",
            outcome="success",
            detail={
                "keep_run_history": payload.keep_run_history,
                "deleted_counts": deleted_counts,
                "generation": new_gen,
                "result": "verified_baseline",
            },
            source_ip=source_ip,
        )

        # Step 7: SSE reset
        hub.publish("reset", {"generation": new_gen, "type": "full_reset"})

        return {
            "status": "reset",
            "generation": new_gen,
            "baseline_verified": True,
        }

    except Exception as exc:
        # Per SPEC §10: on failure leave reset_in_progress=True, report what failed and recovery step
        db.settings.update_one({"_id": "lab"}, {"$set": {"reset_in_progress": True}}, upsert=True)
        log_audit_event(
            actor=user["username"],
            action="reset_lab_environment",
            target="system",
            outcome="failure",
            detail={"error": str(exc)},
            source_ip=source_ip,
        )
        raise HTTPException(
            status_code=500,
            detail={
                "error": "reset_failed",
                "message": str(exc),
                "recovery_step": "Resolve database contention or collection locks, then retry POST /api/lab-control/reset",
            },
        )
