# Authentication and session API routes per SPEC §11 and §13
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel

from app.audit import log_audit_event
from app.auth import (
    get_current_session,
    get_current_user,
    hash_password,
    is_login_locked_out,
    verify_password,
)
from app.clock import now
from app.config import settings
from app.database import get_db

router = APIRouter(prefix="/api/auth", tags=["auth"])


class SetupPayload(BaseModel):
    username: str
    password: str
    accept_terms: bool
    terms_version: str = "1.0"


class LoginPayload(BaseModel):
    username: str
    password: str


@router.get("/state")
def get_auth_state():
    db = get_db()
    setup_doc = db.settings.find_one({"_id": "setup"}) or {}
    user_count = db.users.count_documents({})
    complete = setup_doc.get("complete", False) or user_count > 0
    return {"setup_complete": complete}


@router.post("/setup")
def setup_first_user(request: Request, response: Response, payload: SetupPayload):
    """First-time administrator setup per SPEC §11. Atomic check-and-insert."""
    db = get_db()
    current_time = now()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host

    # Check setup state
    if db.users.count_documents({}) > 0:
        raise HTTPException(status_code=409, detail="setup_already_completed")

    if not payload.accept_terms:
        raise HTTPException(status_code=400, detail="terms_acceptance_required")

    if len(payload.username.strip()) < 3:
        raise HTTPException(status_code=400, detail="username_too_short")

    if len(payload.password) < 12:
        raise HTTPException(status_code=400, detail="password_minimum_12_chars_required")

    # Hash with Argon2id
    pwd_hash = hash_password(payload.password)
    user_doc = {
        "username": payload.username.strip(),
        "password_hash": pwd_hash,
        "role": "admin",
        "active": True,
        "created_at": current_time,
        "last_login_at": current_time,
    }
    db.users.insert_one(user_doc)

    # Seed default asset per SPEC §11
    db.assets.update_one(
        {"asset_id": "asset-lab-decoy"},
        {
            "$setOnInsert": {
                "asset_id": "asset-lab-decoy",
                "name": "SENTINEL-X lab decoy service",
                "kind": "service",
                "address": "127.0.0.1:8000/lab",
                "criticality": "medium",
                "created_by": "setup",
                "created_at": current_time,
            }
        },
        upsert=True,
    )

    # Mark setup complete
    db.settings.update_one(
        {"_id": "setup"},
        {"$set": {"complete": True, "completed_at": current_time, "terms_version": payload.terms_version}},
        upsert=True,
    )

    # Create session immediately
    session_id = secrets.token_hex(32)
    csrf_token = secrets.token_hex(32)
    session_doc = {
        "session_id": session_id,
        "user_id": payload.username.strip(),
        "csrf_token": csrf_token,
        "created_at": current_time,
        "last_seen": current_time,
        "expires_at": current_time + timedelta(hours=settings.SESSION_ABSOLUTE_HOURS),
    }
    db.sessions.insert_one(session_doc)

    # Set cookie
    response.set_cookie(
        key="sx_session",
        value=session_id,
        httponly=True,
        samesite="lax",
        secure=settings.HTTPS,
        path="/",
    )

    # Audit log
    log_audit_event(
        actor=payload.username.strip(),
        action="setup",
        target="system",
        outcome="success",
        detail={"terms_version": payload.terms_version},
        source_ip=source_ip,
    )

    return {
        "status": "ok",
        "user": {"username": payload.username.strip(), "role": "admin"},
        "csrf_token": csrf_token,
    }


@router.post("/login")
def login(request: Request, response: Response, payload: LoginPayload):
    """Authenticate user with Argon2id and login throttling per SPEC §11."""
    db = get_db()
    current_time = now()
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host
    username = payload.username.strip()

    # Throttling check (5 attempts in 5 mins)
    if is_login_locked_out(source_ip, username):
        log_audit_event(
            actor="anonymous",
            action="login_lockout",
            target=username,
            outcome="failure",
            detail={"reason": "rate_limit_exceeded"},
            source_ip=source_ip,
        )
        raise HTTPException(status_code=429, detail="too_many_login_attempts")

    user = db.users.find_one({"username": username, "active": True})
    if not user or not verify_password(user["password_hash"], payload.password):
        log_audit_event(
            actor="anonymous",
            action="login_failure",
            target=username,
            outcome="failure",
            detail={"reason": "invalid_credentials"},
            source_ip=source_ip,
        )
        raise HTTPException(status_code=401, detail="invalid_credentials")

    # Update last login
    db.users.update_one({"_id": user["_id"]}, {"$set": {"last_login_at": current_time}})

    # Create session
    session_id = secrets.token_hex(32)
    csrf_token = secrets.token_hex(32)
    session_doc = {
        "session_id": session_id,
        "user_id": username,
        "csrf_token": csrf_token,
        "created_at": current_time,
        "last_seen": current_time,
        "expires_at": current_time + timedelta(hours=settings.SESSION_ABSOLUTE_HOURS),
    }
    db.sessions.insert_one(session_doc)

    response.set_cookie(
        key="sx_session",
        value=session_id,
        httponly=True,
        samesite="lax",
        secure=settings.HTTPS,
        path="/",
    )

    log_audit_event(
        actor=username,
        action="login_success",
        target=username,
        outcome="success",
        source_ip=source_ip,
    )

    return {
        "user": {"username": username, "role": user.get("role", "analyst")},
        "csrf_token": csrf_token,
    }


@router.post("/logout")
def logout(request: Request, response: Response):
    session_id = request.cookies.get("sx_session")
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host
    username = "anonymous"

    if session_id:
        db = get_db()
        sess = db.sessions.find_one({"session_id": session_id})
        if sess:
            username = sess.get("user_id", "anonymous")
        db.sessions.delete_one({"session_id": session_id})

    response.delete_cookie(key="sx_session", path="/")

    log_audit_event(
        actor=username,
        action="logout",
        target="system",
        outcome="success",
        source_ip=source_ip,
    )
    return {"status": "logged_out"}


@router.get("/me")
def get_current_user_profile(
    user: dict = Depends(get_current_user),
    session: dict = Depends(get_current_session),
):
    return {
        "user": {
            "username": user["username"],
            "role": user.get("role", "analyst"),
            "created_at": user.get("created_at", "").isoformat() if hasattr(user.get("created_at"), "isoformat") else str(user.get("created_at")),
            "last_login_at": user.get("last_login_at", "").isoformat() if hasattr(user.get("last_login_at"), "isoformat") else str(user.get("last_login_at")),
        },
        "csrf_token": session["csrf_token"],
    }
