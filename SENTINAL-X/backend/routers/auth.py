"""backend/routers/auth.py - Login, logout, session management."""
from __future__ import annotations
from typing import Optional
from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session
from models.database import get_db
from models.tables import User, AuditLog
from services.auth import hash_password, verify_password, check_login_rate_limit, generate_session_token, generate_csrf_token
from config.settings import settings
from datetime import datetime, timezone

router = APIRouter()
_sessions: dict = {}

class LoginRequest(BaseModel):
    username: str
    password: str

class SetupRequest(BaseModel):
    username: str
    password: str
    email: Optional[str] = None

def get_current_user(request: Request, sx_session: Optional[str] = Cookie(None), db: Session = Depends(get_db)) -> User:
    token = sx_session or request.headers.get("x-session-token")
    if not token or token not in _sessions:
        raise HTTPException(status_code=401, detail="Not authenticated")
    user_id = _sessions[token]
    user = db.query(User).filter(User.id == user_id, User.is_active == True).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user

@router.get("/status")
def auth_status(request: Request, sx_session: Optional[str] = Cookie(None), db: Session = Depends(get_db)):
    has_admin = db.query(User).filter(User.role == "admin").first() is not None
    token = sx_session or request.headers.get("x-session-token")
    authenticated = bool(token and token in _sessions)
    return {"has_admin": has_admin, "authenticated": authenticated}

@router.post("/setup")
def first_run_setup(body: SetupRequest, request: Request, db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.role == "admin").first()
    if existing:
        raise HTTPException(status_code=409, detail="Admin account already exists.")
    user = User(username=body.username[:64], email=body.email[:255] if body.email else None,
                password_hash=hash_password(body.password), role="admin")
    db.add(user)
    db.flush()
    audit = AuditLog(action="setup_admin", target_type="user", target_id=user.id,
                     source_ip=request.client.host if request.client else None)
    db.add(audit)
    db.commit()
    return {"created": True, "username": user.username}

@router.post("/login")
def login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    peer = request.client.host if request.client else "0.0.0.0"
    if not check_login_rate_limit(peer):
        raise HTTPException(status_code=429, detail="Too many login attempts.")
    user = db.query(User).filter(User.username == body.username, User.is_active == True).first()
    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials.")
    token = generate_session_token()
    csrf = generate_csrf_token()
    _sessions[token] = user.id
    user.last_login = datetime.now(timezone.utc)
    audit = AuditLog(user_id=user.id, action="login", source_ip=peer)
    db.add(audit)
    db.commit()
    response.set_cookie("sx_session", token, httponly=True, samesite="strict", max_age=settings.session_ttl_seconds)
    response.set_cookie("sx_csrf", csrf, httponly=False, samesite="strict", max_age=settings.session_ttl_seconds)
    return {"authenticated": True, "username": user.username, "role": user.role}

@router.post("/logout")
def logout(request: Request, response: Response, sx_session: Optional[str] = Cookie(None)):
    token = sx_session or request.headers.get("x-session-token")
    if token:
        _sessions.pop(token, None)
    response.delete_cookie("sx_session")
    response.delete_cookie("sx_csrf")
    return {"logged_out": True}