"""
services/auth.py — Authentication helpers: password hashing, session tokens, CSRF.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import time
from datetime import datetime, timezone, timedelta
from typing import Optional

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

from config.settings import settings

_ph = PasswordHasher()

# Simple in-memory rate limiter for login attempts: ip → (count, window_start)
_login_attempts: dict[str, tuple[int, float]] = {}


def hash_password(password: str) -> str:
    """Hash a password with Argon2id."""
    return _ph.hash(password)


def verify_password(password: str, hash_: str) -> bool:
    """Verify a password against an Argon2id hash."""
    try:
        return _ph.verify(hash_, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def check_login_rate_limit(ip: str) -> bool:
    """
    Return True if the IP is allowed to attempt a login.
    Rejects if more than LOGIN_RATE_LIMIT_ATTEMPTS in the window.
    """
    now = time.time()
    window = settings.login_rate_limit_window_seconds
    limit = settings.login_rate_limit_attempts

    if ip in _login_attempts:
        count, start = _login_attempts[ip]
        if now - start > window:
            _login_attempts[ip] = (1, now)
            return True
        if count >= limit:
            return False
        _login_attempts[ip] = (count + 1, start)
    else:
        _login_attempts[ip] = (1, now)
    return True


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)
