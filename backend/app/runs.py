# REDLAB Run Lifecycle and API routes per SPEC §3, §10, and §13
import ipaddress
import secrets
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.clock import as_utc, now
from app.config import settings
from app.database import get_db
from app.scenarios import SCENARIOS, get_scenario

router = APIRouter(prefix="/redlab/api", tags=["redlab"])


import os
import re

LEGAL_TERMS_FILE = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "legal", "terms.md")
)


def get_terms_version() -> str:
    """Read terms version from legal/terms.md front-matter."""
    if os.path.exists(LEGAL_TERMS_FILE):
        try:
            with open(LEGAL_TERMS_FILE, "r", encoding="utf-8") as f:
                content = f.read()
                m = re.search(r'^version:\s*["\']?([^"\'\n\r]+)["\']?', content, re.MULTILINE)
                if m:
                    return m.group(1).strip()
        except Exception:
            pass
    return "1.0"


def is_same_source(ip1: str, ip2: str) -> bool:
    """Check if two IP/host representations refer to the same source."""
    if ip1 == ip2:
        return True
    loopbacks = {"127.0.0.1", "localhost", "::1", "testclient", "testserver"}
    if ip1 in loopbacks and ip2 in loopbacks:
        return True
    return False


def is_private_or_loopback(host_str: str) -> bool:
    """Verify host or IP is localhost, loopback, or RFC1918."""
    host = host_str.split(":")[0].strip()
    if host in ("localhost", "127.0.0.1", "::1", "testserver", "testclient"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


class RunCreatePayload(BaseModel):
    scenario_id: str
    params: dict[str, Any] | None = None
    parameters: dict[str, Any] | None = None
    acknowledge: bool | None = None


class RunUpdatePayload(BaseModel):
    state: str | None = None
    stage: str | None = None
    sent: int | None = None
    last_status: int | None = None


class AcknowledgePayload(BaseModel):
    version: str | None = None
    accepted: bool = True


def expand_scenario_plan(sc: dict[str, Any], user_params: dict[str, Any]) -> list[dict[str, Any]]:
    """Expand scenario stages into an ordered, executable step sequence for the runner."""
    steps = []
    plan_stages = sc.get("plan", [])
    max_total = min(sc.get("limits", {}).get("max_requests", settings.LAB_MAX_REQUESTS_PER_RUN), settings.LAB_MAX_REQUESTS_PER_RUN)

    for stage in plan_stages:
        method = stage.get("method", "GET")
        delay_ms = int(user_params.get("delay_ms", stage.get("delay_ms", 50))) if "delay_ms" in stage else stage.get("delay_ms", 50)
        count = int(user_params.get("count", stage.get("count", 1))) if "count" in stage else stage.get("count", 1)
        stage_name = stage.get("stage", "")
        headers = dict(stage.get("headers", {}))

        if "paths" in stage:
            for p in stage["paths"]:
                if len(steps) >= max_total:
                    break
                step = {
                    "stage": stage_name,
                    "method": method,
                    "path": p,
                    "delay_ms": delay_ms,
                }
                if headers:
                    step["headers"] = headers
                if "X-Lab-Simulated-UA" in headers:
                    step["simulated_ua"] = headers["X-Lab-Simulated-UA"]
                steps.append(step)
        elif "path_template" in stage:
            for i in range(1, count + 1):
                if len(steps) >= max_total:
                    break
                p = stage["path_template"].replace("{id}", str(i)).replace("{i}", str(i))
                step = {
                    "stage": stage_name,
                    "method": method,
                    "path": p,
                    "delay_ms": delay_ms,
                }
                if headers:
                    step["headers"] = headers
                if "X-Lab-Simulated-UA" in headers:
                    step["simulated_ua"] = headers["X-Lab-Simulated-UA"]
                steps.append(step)
        else:
            base_p = stage.get("path", "/lab/ping")
            for i in range(1, count + 1):
                if len(steps) >= max_total:
                    break
                body = None
                if "body_template" in stage:
                    body = {
                        k: v.replace("{i}", str(i)) if isinstance(v, str) else v
                        for k, v in stage["body_template"].items()
                    }
                elif "body" in stage:
                    body = stage["body"]

                step = {
                    "stage": stage_name,
                    "method": method,
                    "path": base_p,
                    "delay_ms": delay_ms,
                }
                if body is not None:
                    step["body"] = body
                if headers:
                    step["headers"] = headers
                if "X-Lab-Simulated-UA" in headers:
                    step["simulated_ua"] = headers["X-Lab-Simulated-UA"]
                steps.append(step)

    return steps[:max_total]


# --- Catalog & Status ---

@router.get("/scenarios")
def list_scenarios():
    return {"scenarios": SCENARIOS, "count": len(SCENARIOS)}


@router.get("/config")
def get_lab_config():
    return {
        "max_requests_per_run": settings.LAB_MAX_REQUESTS_PER_RUN,
        "max_concurrency": settings.LAB_MAX_CONCURRENCY,
        "max_duration_seconds": settings.LAB_MAX_DURATION_SECONDS,
        "cooldown_seconds": settings.LAB_COOLDOWN_SECONDS,
        "max_payload_bytes": settings.LAB_MAX_PAYLOAD_BYTES,
        "det_auth_threshold": settings.DET_AUTH_THRESHOLD,
        "det_recon_distinct": settings.DET_RECON_DISTINCT,
        "det_rate_threshold": settings.DET_RATE_THRESHOLD,
        "det_api_calls": settings.DET_API_CALLS,
        "det_multistage_categories": settings.DET_MULTISTAGE_CATEGORIES,
    }


@router.get("/status")
def get_lab_status(request: Request):
    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host

    lab_settings = db.settings.find_one({"_id": "lab"}) or {}
    lab_enabled = lab_settings.get("lab_enabled", True)
    reset_in_progress = lab_settings.get("reset_in_progress", False)

    # Check caller acknowledgement
    terms_version = get_terms_version()
    ack = db.acknowledgements.find_one({"source_ip": source_ip, "version": terms_version})

    # Check active run for caller
    active_run = db.lab_runs.find_one(
        {"source_ip": source_ip, "state": {"$in": ["ready", "running"]}},
        sort=[("created_at", -1)],
    )

    return {
        "lab_enabled": lab_enabled,
        "reset_in_progress": reset_in_progress,
        "acknowledged": bool(ack and ack.get("accepted")),
        "terms_version": terms_version,
        "active_run_id": active_run["run_id"] if active_run else None,
        "time": now().isoformat(),
    }


# --- Acknowledgement Gate ---

@router.post("/acknowledge")
def acknowledge_terms(request: Request, payload: AcknowledgePayload):
    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host
    current_time = now()
    terms_ver = payload.version or get_terms_version()

    db.acknowledgements.update_one(
        {"source_ip": source_ip, "version": terms_ver},
        {
            "$set": {
                "accepted": payload.accepted,
                "acknowledged_at": current_time,
            }
        },
        upsert=True,
    )
    return {"status": "ok", "version": terms_ver, "accepted": payload.accepted}


# --- Run Lifecycle ---

@router.post("/runs")
def create_run(request: Request, payload: RunCreatePayload):
    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host
    current_time = as_utc(now())

    # 1. Target validation (server-side, §3)
    if not settings.LAB_ALLOW_NON_PRIVATE_TARGETS:
        host_header = request.headers.get("host", "127.0.0.1")
        if not is_private_or_loopback(source_ip) or not is_private_or_loopback(host_header):
            raise HTTPException(status_code=400, detail="non_private_target_rejected")

    # 2. Acknowledgement check
    terms_version = get_terms_version()
    ack = db.acknowledgements.find_one({"source_ip": source_ip, "version": terms_version})
    if not ack or not ack.get("accepted"):
        raise HTTPException(
            status_code=428,
            detail="terms_acknowledgement_required",
        )

    # 3. Validate scenario
    sc = get_scenario(payload.scenario_id)
    if not sc:
        raise HTTPException(status_code=404, detail="scenario_not_found")

    # 4. Validate parameters against scenario min/max per BUG-013
    user_params = payload.params or payload.parameters or {}
    sc_params = sc.get("params", {})
    validated_params = {}
    for k, v in user_params.items():
        if k in sc_params:
            try:
                iv = int(v)
            except (ValueError, TypeError):
                raise HTTPException(status_code=422, detail=f"param_{k}_invalid_integer")
            spec = sc_params[k]
            min_v = spec.get("min")
            max_v = spec.get("max")
            if min_v is not None and iv < min_v:
                raise HTTPException(status_code=422, detail=f"param_{k}_out_of_range")
            if max_v is not None and iv > max_v:
                raise HTTPException(status_code=422, detail=f"param_{k}_out_of_range")
            validated_params[k] = iv
        else:
            validated_params[k] = v

    # 5. Check active run for this source
    active = db.lab_runs.find_one({
        "source_ip": source_ip,
        "state": {"$in": ["ready", "running"]},
    })
    if active:
        # Check watchdog expiration
        created_at = as_utc(active.get("created_at", current_time))
        if (current_time - created_at).total_seconds() > settings.LAB_MAX_DURATION_SECONDS:
            db.lab_runs.update_one(
                {"_id": active["_id"]},
                {"$set": {"state": "failed", "ended_at": current_time, "fail_reason": "timeout"}},
            )
            store_final_outcome(active["run_id"])
        else:
            raise HTTPException(status_code=409, detail="active_run_exists")

    # 6. Cooldown check
    last_run = db.lab_runs.find_one(
        {"source_ip": source_ip, "state": {"$in": ["completed", "failed", "cancelled"]}},
        sort=[("ended_at", -1)],
    )
    if last_run and last_run.get("ended_at"):
        ended_at = as_utc(last_run["ended_at"])
        elapsed = (current_time - ended_at).total_seconds()
        if elapsed < settings.LAB_COOLDOWN_SECONDS:
            remaining = int(settings.LAB_COOLDOWN_SECONDS - elapsed)
            raise HTTPException(
                status_code=429,
                detail=f"cooldown_active_{remaining}s",
                headers={"Retry-After": str(remaining)},
            )

    # 7. Create run document and expanded plan
    run_id = f"RUN-{secrets.token_hex(8).upper()}"
    limits = {
        "max_requests": sc["limits"].get("max_requests", settings.LAB_MAX_REQUESTS_PER_RUN),
        "timeout_seconds": sc["limits"].get("timeout_seconds", settings.LAB_MAX_DURATION_SECONDS),
    }
    expires_at = current_time + timedelta(seconds=limits["timeout_seconds"])
    expanded_plan = expand_scenario_plan(sc, validated_params)

    run_doc = {
        "run_id": run_id,
        "scenario_id": payload.scenario_id,
        "source_ip": source_ip,
        "params": validated_params,
        "limits": limits,
        "plan": expanded_plan,
        "state": "ready",
        "created_at": current_time,
        "started_at": None,
        "ended_at": None,
        "cancel_requested": False,
        "touched_alert_ids": [],
        "client_reported": {
            "sent": 0,
            "last_status": None,
            "stage": None,
        },
        "observed": {
            "requests": 0,
            "rejected": 0,
            "blocked": 0,
            "rate_limited": 0,
        },
        "outcome": {
            "execution": "pending",
            "detection": {
                "rule_ids": [],
                "alert_ids": [],
                "incident_id": None,
            },
            "response": {
                "blocked": 0,
                "rate_limited": 0,
                "verified": False,
            },
        },
    }
    db.lab_runs.insert_one(run_doc)

    return {
        "run_id": run_id,
        "scenario_id": payload.scenario_id,
        "limits": limits,
        "expires_at": expires_at.isoformat(),
        "state": "ready",
        "plan": expanded_plan,
    }


@router.get("/runs")
def list_runs(request: Request):
    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host

    runs = list(
        db.lab_runs.find(
            {"source_ip": source_ip},
            {"_id": 0},
            sort=[("created_at", -1)],
            limit=50,
        )
    )
    for run in runs:
        outcome = run.get("outcome") or {}
        if run.get("state") not in FINAL_STATES:
            outcome = evaluate_run_outcome(run)
        elif outcome.get("execution") in (None, "pending"):
            # Finished before outcomes were stored (or ended by a lab reset): store it now.
            outcome = store_final_outcome(run["run_id"]) or evaluate_run_outcome(run)
        add_run_summary(run, outcome)
    return {"runs": runs, "count": len(runs)}


def evaluate_run_outcome(run: dict) -> dict:
    """Compute honest evaluation of run results directly from MongoDB."""
    db = get_db()
    run_id = run["run_id"]
    source_ip = run["source_ip"]

    touched_ids = run.get("touched_alert_ids", [])
    if touched_ids:
        alerts = list(db.alerts.find({"alert_id": {"$in": touched_ids}}))
    else:
        alerts = list(db.alerts.find({"run_ids": run_id}))
    rule_ids = sorted(list({a["rule_id"] for a in alerts}))
    alert_ids = sorted(list({a["alert_id"] for a in alerts}))

    incident_id = alerts[0]["incident_id"] if alerts else None
    if not incident_id:
        inc = db.incidents.find_one({"source_ip": source_ip, "run_ids": run_id})
        if inc:
            incident_id = inc["incident_id"]

    observed = run.get("observed", {})
    blocked = observed.get("blocked", 0)
    rate_limited = observed.get("rate_limited", 0)

    # Check verified status from response_actions
    verified_act = db.response_actions.find_one({
        "source_ip": source_ip,
        "state": "verified",
        "created_at": {"$gte": run.get("created_at")},
    })
    verified = bool(verified_act)

    return {
        "execution": run.get("state", "completed"),
        "detection": {
            "rule_ids": rule_ids,
            "alert_ids": alert_ids,
            "incident_id": incident_id,
        },
        "response": {
            "blocked": blocked,
            "rate_limited": rate_limited,
            "verified": verified,
        },
    }


FINAL_STATES = ("completed", "failed", "cancelled")


def add_run_summary(run: dict, outcome: dict) -> dict:
    """Fields the run list and run detail views read, derived from the outcome."""
    detection = outcome.get("detection", {})
    run["outcome"] = outcome
    run["status"] = run.get("state")
    run["observed_requests"] = run.get("observed", {}).get("requests", 0)
    run["rules_fired"] = detection.get("rule_ids", [])
    run["alerts_count"] = len(detection.get("alert_ids", []))

    # Scenario details per BUG-017
    sc = get_scenario(run.get("scenario_id"))
    run["expected_rules"] = sc.get("expected_rules", []) if sc else []
    run["is_control"] = bool(sc and (sc.get("is_control") or len(sc.get("expected_rules", [])) == 0 or "control" in sc.get("id", "").lower()))
    return run


def store_final_outcome(run_id: str) -> dict | None:
    """Evaluate a finished run once and keep the result on the run document.

    Without this the stored outcome stayed the placeholder written at creation,
    and the run list showed every run as undetected.
    """
    db = get_db()
    run = db.lab_runs.find_one({"run_id": run_id})
    if not run or run.get("state") not in FINAL_STATES:
        return None
    outcome = evaluate_run_outcome(run)
    db.lab_runs.update_one({"run_id": run_id}, {"$set": {"outcome": outcome}})
    return outcome


@router.get("/runs/{run_id}")
def get_run_detail(run_id: str, request: Request):
    db = get_db()
    run = db.lab_runs.find_one({"run_id": run_id}, {"_id": 0})
    if not run:
        raise HTTPException(status_code=404, detail="run_not_found")

    caller_ip = request.state.source_ip if hasattr(request.state, "source_ip") else (request.client.host if request.client else "127.0.0.1")
    if not is_same_source(caller_ip, run.get("source_ip", "")):
        raise HTTPException(status_code=403, detail="access_denied_not_run_owner")

    # Watchdog timeout check
    current_time = as_utc(now())

    if run.get("state") == "running":
        started = as_utc(run.get("started_at") or run.get("created_at"))
        timeout_sec = run.get("limits", {}).get("timeout_seconds", settings.LAB_MAX_DURATION_SECONDS)
        if started and (current_time - started).total_seconds() > timeout_sec:
            db.lab_runs.update_one(
                {"run_id": run_id},
                {"$set": {"state": "failed", "ended_at": current_time, "fail_reason": "timeout"}},
            )
            run["state"] = "failed"
            run["fail_reason"] = "timeout"
            store_final_outcome(run_id)

    add_run_summary(run, evaluate_run_outcome(run))

    # Containment details derived from response_actions
    actions = list(db.response_actions.find({
        "source_ip": run.get("source_ip"),
        "created_at": {"$gte": run.get("created_at")},
    }))
    run["containment_proposed"] = any(a.get("state") in ("proposed", "approved", "applied", "verified") for a in actions)
    run["containment_applied"] = any(a.get("state") in ("applied", "verified") for a in actions)
    run["containment_verified"] = any(a.get("state") == "verified" for a in actions)
    return run


@router.patch("/runs/{run_id}")
def update_run_progress(run_id: str, payload: RunUpdatePayload, request: Request):
    db = get_db()
    run = db.lab_runs.find_one({"run_id": run_id})
    if not run:
        raise HTTPException(status_code=404, detail="run_not_found")

    caller_ip = request.state.source_ip if hasattr(request.state, "source_ip") else (request.client.host if request.client else "127.0.0.1")
    if not is_same_source(caller_ip, run.get("source_ip", "")):
        raise HTTPException(status_code=403, detail="access_denied_not_run_owner")

    current_state = run.get("state", "ready")
    if payload.state:
        allowed = {
            "ready": {"running", "cancelled"},
            "running": {"completed", "failed", "cancelled"},
            "completed": set(),
            "failed": set(),
            "cancelled": set(),
        }
        if payload.state != current_state:
            if payload.state not in allowed.get(current_state, set()):
                raise HTTPException(
                    status_code=400,
                    detail=f"invalid_state_transition_{current_state}_to_{payload.state}",
                )

    current_time = now()
    updates: dict = {}
    set_fields: dict = {}

    if payload.state:
        set_fields["state"] = payload.state
        if payload.state == "running" and not run.get("started_at"):
            set_fields["started_at"] = current_time
        elif payload.state in ("completed", "failed", "cancelled"):
            set_fields["ended_at"] = current_time

    if payload.stage is not None:
        set_fields["client_reported.stage"] = payload.stage
    if payload.sent is not None:
        set_fields["client_reported.sent"] = payload.sent
    if payload.last_status is not None:
        set_fields["client_reported.last_status"] = payload.last_status

    if set_fields:
        updates["$set"] = set_fields
        db.lab_runs.update_one({"run_id": run_id}, updates)

    updated = db.lab_runs.find_one({"run_id": run_id}, {"_id": 0})
    if updated.get("state") in FINAL_STATES and current_state not in FINAL_STATES:
        updated["outcome"] = store_final_outcome(run_id)
    else:
        updated["outcome"] = evaluate_run_outcome(updated)
    return updated


@router.post("/runs/{run_id}/cancel")
def cancel_run(run_id: str, request: Request):
    db = get_db()
    run = db.lab_runs.find_one({"run_id": run_id})
    if not run:
        raise HTTPException(status_code=404, detail="run_not_found")

    caller_ip = request.state.source_ip if hasattr(request.state, "source_ip") else (request.client.host if request.client else "127.0.0.1")
    if not is_same_source(caller_ip, run.get("source_ip", "")):
        raise HTTPException(status_code=403, detail="access_denied_not_run_owner")

    current_state = run.get("state", "ready")
    if current_state in ("completed", "failed", "cancelled"):
        return {"status": current_state, "run_id": run_id, "message": "run_already_finished"}

    current_time = now()
    db.lab_runs.update_one(
        {"run_id": run_id},
        {
            "$set": {
                "cancel_requested": True,
                "state": "cancelled",
                "ended_at": current_time,
            }
        },
    )
    store_final_outcome(run_id)
    return {"status": "cancelled", "run_id": run_id}
