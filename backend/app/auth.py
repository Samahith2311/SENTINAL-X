# Authentication, session management, CSRF, and RBAC per SPEC §5, §11, §13
import hmac
from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, Request

from app.clock import as_utc, now
from app.config import settings
from app.database import get_db

hasher = PasswordHasher()


ensure_aware = as_utc


def hash_password(password: str) -> str:
    return hasher.hash(password)


def verify_password(hash_val: str, password: str) -> bool:
    try:
        return hasher.verify(hash_val, password)
    except (VerifyMismatchError, Exception):
        return False


def get_current_session(request: Request) -> dict:
    """Validate session cookie against sessions collection, enforcing idle and absolute expiry."""
    session_id = request.cookies.get("sx_session")
    if not session_id:
        raise HTTPException(status_code=401, detail="unauthenticated")

    db = get_db()
    current_time = ensure_aware(now())
    session = db.sessions.find_one({"session_id": session_id})
    if not session:
        raise HTTPException(status_code=401, detail="invalid_session")

    # Check absolute expiry
    created_at = ensure_aware(session.get("created_at"))
    abs_limit = timedelta(hours=settings.SESSION_ABSOLUTE_HOURS)
    if not created_at or (current_time - created_at) > abs_limit:
        db.sessions.delete_one({"session_id": session_id})
        raise HTTPException(status_code=401, detail="session_expired_absolute")

    # Check idle expiry
    last_seen = ensure_aware(session.get("last_seen"))
    idle_limit = timedelta(minutes=settings.SESSION_IDLE_MINUTES)
    if not last_seen or (current_time - last_seen) > idle_limit:
        db.sessions.delete_one({"session_id": session_id})
        raise HTTPException(status_code=401, detail="session_expired_idle")

    # Refresh last_seen
    db.sessions.update_one({"session_id": session_id}, {"$set": {"last_seen": current_time}})
    return session


def get_current_user(session: dict = Depends(get_current_session)) -> dict:
    """Fetch the authenticated user from session user_id."""
    db = get_db()
    user_id = session.get("user_id")
    user = db.users.find_one({"username": user_id, "active": True})
    if not user:
        raise HTTPException(status_code=401, detail="user_disabled_or_missing")
    return user


def require_role(allowed_roles: list[str]):
    """RBAC dependency ensuring user has one of the allowed roles."""
    def dependency(user: dict = Depends(get_current_user)):
        if user.get("role") not in allowed_roles:
            raise HTTPException(status_code=403, detail="forbidden_insufficient_privileges")
        return user
    return dependency


def require_admin(user: dict = Depends(require_role(["admin"]))):
    return user


def require_analyst(user: dict = Depends(require_role(["admin", "analyst"]))):
    return user


def verify_csrf(request: Request, session: dict = Depends(get_current_session)):
    """Enforce CSRF token header check on state-changing requests per SPEC §11."""
    if request.method in ("POST", "PATCH", "PUT", "DELETE"):
        # Login and Setup are unauthenticated and do not require session CSRF
        if request.url.path in ("/api/auth/login", "/api/auth/setup"):
            return

        token = request.headers.get("x-csrf-token")
        expected = session.get("csrf_token")
        if not token or not expected or not hmac.compare_digest(token, expected):
            raise HTTPException(status_code=403, detail="csrf_token_invalid")


def is_login_locked_out(source_ip: str, username: str) -> bool:
    """Count failed login attempts for (source_ip, username) in last 5 minutes (threshold: 5)."""
    db = get_db()
    five_min_ago = now() - timedelta(minutes=5)
    failed_count = db.audit_logs.count_documents({
        "action": "login_failure",
        "source_ip": source_ip,
        "target": username,
        "ts": {"$gte": five_min_ago},
    })
    return failed_count >= 5
