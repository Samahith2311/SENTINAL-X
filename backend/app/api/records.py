# Records, assets, users, audit, rules, settings, and legal API router per SPEC §11, §13, §14, §17
import os
import secrets
from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from app.audit import log_audit_event, verify_audit_chain
from app.auth import (
    hash_password,
    require_admin,
    require_analyst,
    verify_csrf,
)
from app.clock import now
from app.config import settings
from app.database import get_db, ping_mongo

router = APIRouter(prefix="/api", tags=["records"])


# --- Asset Models & Routes ---

class AssetCreatePayload(BaseModel):
    asset_id: Optional[str] = None
    name: str
    kind: str = "service"
    address: str
    criticality: str = "medium"


class AssetUpdatePayload(BaseModel):
    name: Optional[str] = None
    kind: Optional[str] = None
    address: Optional[str] = None
    criticality: Optional[str] = None


@router.get("/assets")
def list_assets(user: dict = Depends(require_analyst)):
    db = get_db()
    assets = list(db.assets.find({}, {"_id": 0}))
    return {"assets": assets}


@router.post("/assets")
def create_asset(
    request: Request,
    payload: AssetCreatePayload,
    user: dict = Depends(require_admin),
    _csrf: None = Depends(verify_csrf),
):
    db = get_db()
    current_time = now()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host
    asset_id = payload.asset_id or f"asset-{secrets.token_hex(4)}"

    existing = db.assets.find_one({"asset_id": asset_id})
    if existing:
        raise HTTPException(status_code=409, detail="asset_already_exists")

    doc = {
        "asset_id": asset_id,
        "name": payload.name,
        "kind": payload.kind,
        "address": payload.address,
        "criticality": payload.criticality,
        "created_by": user["username"],
        "created_at": current_time,
    }
    db.assets.insert_one(doc)

    log_audit_event(
        actor=user["username"],
        action="asset_create",
        target=asset_id,
        outcome="success",
        detail={"name": payload.name, "criticality": payload.criticality},
        source_ip=source_ip,
    )
    return {k: v for k, v in doc.items() if k != "_id"}


@router.patch("/assets/{asset_id}")
def update_asset(
    asset_id: str,
    request: Request,
    payload: AssetUpdatePayload,
    user: dict = Depends(require_admin),
    _csrf: None = Depends(verify_csrf),
):
    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host
    asset = db.assets.find_one({"asset_id": asset_id})
    if not asset:
        raise HTTPException(status_code=404, detail="asset_not_found")

    updates = {}
    if payload.name is not None:
        updates["name"] = payload.name
    if payload.kind is not None:
        updates["kind"] = payload.kind
    if payload.address is not None:
        updates["address"] = payload.address
    if payload.criticality is not None:
        updates["criticality"] = payload.criticality

    if updates:
        db.assets.update_one({"asset_id": asset_id}, {"$set": updates})
        log_audit_event(
            actor=user["username"],
            action="asset_update",
            target=asset_id,
            outcome="success",
            detail=updates,
            source_ip=source_ip,
        )

    return db.assets.find_one({"asset_id": asset_id}, {"_id": 0})


@router.delete("/assets/{asset_id}")
def delete_asset(
    asset_id: str,
    request: Request,
    user: dict = Depends(require_admin),
    _csrf: None = Depends(verify_csrf),
):
    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host
    asset = db.assets.find_one({"asset_id": asset_id})
    if not asset:
        raise HTTPException(status_code=404, detail="asset_not_found")

    # Check if asset is referenced by incidents per BUG-033
    if db.incidents.count_documents({"asset_id": asset_id}) > 0:
        raise HTTPException(status_code=409, detail="asset_referenced_by_incidents")

    db.assets.delete_one({"asset_id": asset_id})
    log_audit_event(
        actor=user["username"],
        action="asset_delete",
        target=asset_id,
        outcome="success",
        detail={"name": asset.get("name")},
        source_ip=source_ip,
    )
    return {"status": "deleted", "asset_id": asset_id}


# --- User Models & Routes (Admin only per SPEC §11) ---

class UserCreatePayload(BaseModel):
    username: str
    password: str
    role: str = "analyst"


class UserUpdatePayload(BaseModel):
    role: Optional[str] = None
    active: Optional[bool] = None
    password: Optional[str] = None


@router.get("/users")
def list_users(user: dict = Depends(require_admin)):
    """List users (Admin only per SPEC §11). Analysts are forbidden."""
    db = get_db()
    cursor = db.users.find({}, {"_id": 0, "password_hash": 0})
    return {"users": list(cursor)}


@router.post("/users")
def create_user(
    request: Request,
    payload: UserCreatePayload,
    user: dict = Depends(require_admin),
    _csrf: None = Depends(verify_csrf),
):
    db = get_db()
    current_time = now()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host

    username = payload.username.strip()
    if len(username) < 3:
        raise HTTPException(status_code=400, detail="username_too_short")
    if len(payload.password) < 12:
        raise HTTPException(status_code=400, detail="password_minimum_12_chars_required")
    if payload.role not in ("admin", "analyst"):
        raise HTTPException(status_code=400, detail="invalid_role")

    existing = db.users.find_one({"username": username})
    if existing:
        raise HTTPException(status_code=409, detail="username_already_exists")

    pwd_hash = hash_password(payload.password)
    user_doc = {
        "username": username,
        "password_hash": pwd_hash,
        "role": payload.role,
        "active": True,
        "created_at": current_time,
        "last_login_at": None,
    }
    db.users.insert_one(user_doc)

    log_audit_event(
        actor=user["username"],
        action="user_create",
        target=username,
        outcome="success",
        detail={"role": payload.role},
        source_ip=source_ip,
    )

    return {
        "username": username,
        "role": payload.role,
        "active": True,
        "created_at": current_time.isoformat(),
    }


@router.patch("/users/{username}")
def update_user(
    username: str,
    request: Request,
    payload: UserUpdatePayload,
    user: dict = Depends(require_admin),
    _csrf: None = Depends(verify_csrf),
):
    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host

    target_user = db.users.find_one({"username": username})
    if not target_user:
        raise HTTPException(status_code=404, detail="user_not_found")

    updates = {}
    if payload.role is not None:
        if payload.role not in ("admin", "analyst"):
            raise HTTPException(status_code=400, detail="invalid_role")
        # Protect reserved administrator from demotion
        if target_user.get("is_reserved") and payload.role != "admin":
            raise HTTPException(status_code=403, detail="cannot_demote_reserved_admin")
        # Prevent demoting the last active admin per BUG-014
        if payload.role != "admin" and target_user.get("role") == "admin" and target_user.get("active", True):
            admin_count = db.users.count_documents({"role": "admin", "active": True})
            if admin_count <= 1:
                raise HTTPException(status_code=400, detail="cannot_demote_last_active_admin")
        updates["role"] = payload.role

    if payload.active is not None:
        # Protect reserved administrator from deactivation
        if target_user.get("is_reserved") and payload.active is False:
            raise HTTPException(status_code=403, detail="cannot_deactivate_reserved_admin")
        # Prevent deactivating the last active admin
        if not payload.active and target_user.get("role") == "admin":
            admin_count = db.users.count_documents({"role": "admin", "active": True})
            if admin_count <= 1:
                raise HTTPException(status_code=400, detail="cannot_deactivate_last_active_admin")
        updates["active"] = payload.active

    if payload.password is not None:
        if len(payload.password) < 12:
            raise HTTPException(status_code=400, detail="password_minimum_12_chars_required")
        updates["password_hash"] = hash_password(payload.password)
        # BUG-033: Revoke all existing sessions for this user on password change
        db.sessions.delete_many({"user_id": username})

    if updates:
        db.users.update_one({"username": username}, {"$set": updates})
        log_audit_event(
            actor=user["username"],
            action="user_update",
            target=username,
            outcome="success",
            detail={k: v for k, v in updates.items() if k != "password_hash"},
            source_ip=source_ip,
        )

    return db.users.find_one({"username": username}, {"_id": 0, "password_hash": 0})


@router.delete("/users/{username}")
def delete_user(
    username: str,
    request: Request,
    user: dict = Depends(require_admin),
    _csrf: None = Depends(verify_csrf),
):
    """Delete a user (Admin only). Protects reserved admin and last active admin."""
    db = get_db()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host

    target_user = db.users.find_one({"username": username})
    if not target_user:
        raise HTTPException(status_code=404, detail="user_not_found")

    if target_user.get("is_reserved"):
        raise HTTPException(status_code=403, detail="cannot_delete_reserved_admin")

    if target_user.get("role") == "admin" and target_user.get("active", True):
        admin_count = db.users.count_documents({"role": "admin", "active": True})
        if admin_count <= 1:
            raise HTTPException(status_code=400, detail="cannot_delete_last_active_admin")

    db.users.delete_one({"username": username})
    db.sessions.delete_many({"user_id": username})

    log_audit_event(
        actor=user["username"],
        action="user_delete",
        target=username,
        outcome="success",
        detail={"role": target_user.get("role")},
        source_ip=source_ip,
    )
    return {"status": "deleted", "username": username}


# --- Audit Logs Route per SPEC §11 and §13 ---

@router.get("/audit/verify")
def get_audit_verification(user: dict = Depends(require_analyst)):
    """Verify cryptographic SHA-256 hash chain of all audit records."""
    db = get_db()
    return verify_audit_chain(db)


@router.get("/audit")
def list_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    skip: int = Query(0, ge=0),
    action: Optional[str] = None,
    actor: Optional[str] = None,
    target: Optional[str] = None,
    user: dict = Depends(require_analyst),
):
    db = get_db()
    filt = {}
    if action:
        filt["action"] = action
    if actor:
        filt["actor"] = actor
    if target:
        filt["target"] = target

    total = db.audit_logs.count_documents(filt)
    cursor = db.audit_logs.find(filt, {"_id": 0}).sort("ts", -1).skip(skip).limit(limit)

    return {
        "total": total,
        "limit": limit,
        "skip": skip,
        "logs": list(cursor),
    }


# --- Rules Route per SPEC §14 and §13 ---

@router.get("/rules")
def get_detection_rules(user: dict = Depends(require_analyst)):
    """Read-only detection rule metadata with 24h trigger counts per SPEC §14."""
    db = get_db()
    one_day_ago = now() - timedelta(hours=24)

    # 24h trigger count
    pipeline = [
        {"$match": {"last_seen": {"$gte": one_day_ago}}},
        {"$group": {"_id": "$rule_id", "count": {"$sum": "$occurrence_count"}}},
    ]
    counts = {r["_id"]: r["count"] for r in db.alerts.aggregate(pipeline)}

    rules_meta = [
        {
            "id": "DET-AUTH",
            "name": "Authentication Burst Detector",
            "category": "authentication",
            "severity": "high",
            "parameters": {"threshold": settings.DET_AUTH_THRESHOLD, "window_seconds": 60},
            "techniques": ["T1110", "T1110.001", "T1110.003"],
            "test_reference": "test_auth_burst",
            "trigger_count_24h": counts.get("DET-AUTH", 0),
            "description": "Fires when ≥ 5 authentication failures are observed from a single source within 60s.",
        },
        {
            "id": "DET-RECON",
            "name": "Path Probing & Reconnaissance Detector",
            "category": "reconnaissance",
            "severity": "medium",
            "parameters": {
                "distinct_paths": settings.DET_RECON_DISTINCT,
                "sensitive_paths": settings.DET_RECON_SENSITIVE,
                "window_seconds": 60,
            },
            "techniques": ["T1595", "T1595.003"],
            "test_reference": "test_recon_probe",
            "trigger_count_24h": counts.get("DET-RECON", 0),
            "description": "Fires on ≥ 5 distinct decoy paths or ≥ 3 sensitive path probes (.env, .git, backup, admin) within 60s.",
        },
        {
            "id": "DET-INJ",
            "name": "Injection Marker & Syntax Detector",
            "category": "injection",
            "severity": "high",
            "parameters": {"regex_marker": "SXLAB-(SQLI|XSS|CMD)-TEST-[0-9a-f]{4}"},
            "techniques": ["T1190"],
            "test_reference": "test_injection_sqli",
            "trigger_count_24h": counts.get("DET-INJ", 0),
            "description": "Fires when query, header, or body fields contain lab test markers or generic SQLi/XSS/Command patterns.",
        },
        {
            "id": "DET-RATE",
            "name": "Request Rate Abuse Detector",
            "category": "request rate",
            "severity": "medium",
            "parameters": {"threshold": settings.DET_RATE_THRESHOLD, "window_seconds": 10},
            "techniques": ["T1499"],
            "test_reference": "test_request_burst",
            "trigger_count_24h": counts.get("DET-RATE", 0),
            "description": "Fires when ≥ 40 requests are received from one source in 10s (excluding whoami/health).",
        },
        {
            "id": "DET-UA",
            "name": "Automated Scanner Signature Detector",
            "category": "user agent",
            "severity": "low",
            "parameters": {"signatures": ["sqlmap", "nikto", "nmap", "gobuster", "wfuzz", "hydra"]},
            "techniques": ["T1595.002"],
            "test_reference": "test_suspicious_ua",
            "trigger_count_24h": counts.get("DET-UA", 0),
            "description": "Fires when User-Agent or X-Lab-Simulated-UA matches automated vulnerability scanner signatures.",
        },
        {
            "id": "DET-API",
            "name": "API Enumeration & Object Scraping Detector",
            "category": "api abuse",
            "severity": "medium",
            "parameters": {
                "calls_threshold": settings.DET_API_CALLS,
                "distinct_ids": settings.DET_API_DISTINCT_IDS,
                "window_seconds": 30,
            },
            "techniques": [],
            "test_reference": "test_api_enumeration",
            "trigger_count_24h": counts.get("DET-API", 0),
            "description": "Fires when ≥ 10 calls to /lab/api/items with ≥ 8 distinct item IDs are detected in 30s.",
        },
        {
            "id": "DET-MULTI",
            "name": "Multi-Stage Attack Correlator",
            "category": "multi-stage",
            "severity": "critical",
            "parameters": {"min_categories": settings.DET_MULTISTAGE_CATEGORIES},
            "techniques": [],
            "test_reference": "test_multi_stage_detection",
            "trigger_count_24h": counts.get("DET-MULTI", 0),
            "description": "Fires when an active incident exhibits findings across ≥ 2 distinct threat categories.",
        },
    ]

    return {"rules": rules_meta}


# --- Settings Route per SPEC §4 and §13 ---

@router.get("/settings")
def get_system_settings(user: dict = Depends(require_analyst)):
    """System settings, database status, retention, and lab parameters per SPEC §4."""
    db = get_db()
    lab_doc = db.settings.find_one({"_id": "lab"}) or {}
    mongo_ok = ping_mongo()

    return {
        "database": {
            "status": "connected" if mongo_ok else "disconnected",
            "name": settings.MONGODB_DATABASE,
            "uri_configured": bool(settings.MONGODB_URI),
        },
        "lab": {
            "lab_enabled": lab_doc.get("lab_enabled", True),
            "reset_in_progress": lab_doc.get("reset_in_progress", False),
            "generation": lab_doc.get("generation", 1),
            "allowlist": lab_doc.get("allowlist", ["127.0.0.1", "::1"]),
            "auto_contain": settings.AUTO_CONTAIN,
            "block_ttl_seconds": settings.BLOCK_TTL_SECONDS,
            "rate_limit_per_10s": settings.RATE_LIMIT_PER_10S,
        },
        "limits": {
            "max_requests_per_run": settings.LAB_MAX_REQUESTS_PER_RUN,
            "max_duration_seconds": settings.LAB_MAX_DURATION_SECONDS,
            "cooldown_seconds": settings.LAB_COOLDOWN_SECONDS,
            "max_payload_bytes": settings.LAB_MAX_PAYLOAD_BYTES,
        },
        "detection_thresholds": {
            "auth_burst_threshold": settings.DET_AUTH_THRESHOLD,
            "recon_distinct_paths": settings.DET_RECON_DISTINCT,
            "recon_sensitive_paths": settings.DET_RECON_SENSITIVE,
            "rate_limit_threshold": settings.DET_RATE_THRESHOLD,
            "api_calls_threshold": settings.DET_API_CALLS,
            "api_distinct_ids": settings.DET_API_DISTINCT_IDS,
            "multistage_categories": settings.DET_MULTISTAGE_CATEGORIES,
            "correlation_window_minutes": settings.CORRELATION_WINDOW_MINUTES,
            "risk_half_life_minutes": settings.RISK_HALF_LIFE_MINUTES,
        },
        "retention": {
            "events_days": settings.RETENTION_DAYS_EVENTS,
            "audit_days": settings.RETENTION_DAYS_AUDIT,
        },
        "session": {
            "absolute_hours": settings.SESSION_ABSOLUTE_HOURS,
            "idle_minutes": settings.SESSION_IDLE_MINUTES,
            "https": settings.HTTPS,
        },
    }


# --- Legal Routes per SPEC §13 and §17 (Public) ---

@router.get("/legal/{doc_name}")
def get_legal_document(doc_name: str):
    """Serve legal documents (terms or privacy) with configured operator metadata."""
    if doc_name not in ("terms", "privacy"):
        raise HTTPException(status_code=404, detail="document_not_found")

    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "legal"))
    filepath = os.path.join(base_dir, f"{doc_name}.md")

    if not os.path.exists(filepath):
        raise HTTPException(status_code=404, detail="legal_file_missing")

    with open(filepath, "r", encoding="utf-8") as f:
        content = f.read()

    # Replace operator placeholders per SPEC §17 (unset shows "Not configured")
    op_name = settings.LEGAL_OPERATOR_NAME.strip() if settings.LEGAL_OPERATOR_NAME else "Not configured"
    contact = settings.LEGAL_CONTACT_EMAIL.strip() if settings.LEGAL_CONTACT_EMAIL else "Not configured"
    gov_law = settings.LEGAL_GOVERNING_LAW.strip() if settings.LEGAL_GOVERNING_LAW else "Not configured"

    content = content.replace("{{OPERATOR_NAME}}", op_name)
    content = content.replace("{{CONTACT_EMAIL}}", contact)
    content = content.replace("{{GOVERNING_LAW}}", gov_law)

    return {
        "document": doc_name,
        "version": "1.0",
        "operator": op_name,
        "contact": contact,
        "governing_law": gov_law,
        "markdown": content,
    }

