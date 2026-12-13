"""Optional site-wide HTTP Basic auth (SITE_USER / SITE_PASSWORD).

Covers every HTTP and WebSocket request (API, /lab decoys, /redlab/api and
static files) except the public /api/health probe. Disabled when both
settings are empty.

After a good Basic login the response also sets a signed, expiring session
cookie, and later requests may use either. Browsers (Chrome) drop their cached
Basic credentials once a request that carried them gets a 401, and the /lab/login
decoy always answers 401; without the cookie the next request would go out
unauthenticated and the browser would show its sign-in popup again.
"""

import base64
import binascii
import hashlib
import hmac
import secrets
import time

from starlette.requests import cookie_parser

from app.config import settings

EXEMPT_PATHS = frozenset({"/api/health"})
REALM = "SENTINEL-X"

SITE_COOKIE_NAME = "sx_site"
SITE_COOKIE_MAX_AGE = 8 * 60 * 60  # seconds

# Per-process secret: a restart (or a new SITE_USER / SITE_PASSWORD) invalidates
# every cookie, and the browser falls back to Basic auth once.
_PROCESS_KEY = secrets.token_bytes(32)


class SiteAuthConfigError(RuntimeError):
    pass


def validate_site_auth_settings(site_user: str, site_password: str, https: bool) -> None:
    """Refuse unsafe configurations at startup."""
    if bool(site_user) != bool(site_password):
        raise SiteAuthConfigError("SITE_USER and SITE_PASSWORD must be set together (or both left empty).")
    if https and not site_user:
        raise SiteAuthConfigError(
            "HTTPS=true requires SITE_USER and SITE_PASSWORD so the public deployment is not left open."
        )


def site_auth_enabled() -> bool:
    return bool(settings.SITE_USER and settings.SITE_PASSWORD)


def credentials_valid(authorization: str | None) -> bool:
    if not authorization:
        return False
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "basic" or not token:
        return False
    try:
        decoded = base64.b64decode(token.strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return False
    user, sep, password = decoded.partition(":")
    if not sep:
        return False
    # Compare both fields every time so timing does not reveal which one was wrong.
    user_ok = secrets.compare_digest(user.encode(), settings.SITE_USER.encode())
    password_ok = secrets.compare_digest(password.encode(), settings.SITE_PASSWORD.encode())
    return user_ok and password_ok


def _signing_key() -> bytes:
    # Derived from the credentials, so the cookie dies when either changes.
    # Only an HMAC of the password goes into the key; the cookie never holds it.
    material = settings.SITE_USER.encode() + b"\0" + settings.SITE_PASSWORD.encode()
    return hmac.new(_PROCESS_KEY, material, hashlib.sha256).digest()


def _cookie_signature(expires: int) -> str:
    message = f"v1|{settings.SITE_USER}|{expires}".encode()
    digest = hmac.new(_signing_key(), message, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def issue_site_cookie(now: float | None = None) -> str:
    """Cookie value: '<expiry unix seconds>.<HMAC-SHA256 signature>'."""
    expires = int(now if now is not None else time.time()) + SITE_COOKIE_MAX_AGE
    return f"{expires}.{_cookie_signature(expires)}"


def site_cookie_valid(value: str | None, now: float | None = None) -> bool:
    if not value:
        return False
    expires_text, sep, signature = value.partition(".")
    if not sep or not expires_text.isdigit() or not signature:
        return False
    expires = int(expires_text)
    current = time.time() if now is None else now
    if expires <= current or expires > current + SITE_COOKIE_MAX_AGE:
        return False
    return secrets.compare_digest(signature.encode(), _cookie_signature(expires).encode())


def _site_cookie_header() -> bytes:
    parts = [
        f"{SITE_COOKIE_NAME}={issue_site_cookie()}",
        "Path=/",
        f"Max-Age={SITE_COOKIE_MAX_AGE}",
        "HttpOnly",
        "SameSite=Strict",
    ]
    if settings.HTTPS:
        parts.append("Secure")
    return "; ".join(parts).encode("latin-1")


class SiteBasicAuthMiddleware:
    """Pure ASGI middleware, so streaming responses (SSE) are not buffered."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket") or not site_auth_enabled():
            return await self.app(scope, receive, send)

        if scope["path"] in EXEMPT_PATHS:
            return await self.app(scope, receive, send)

        authorization = None
        cookie_header = ""
        for name, value in scope.get("headers", []):
            if name == b"authorization" and authorization is None:
                authorization = value.decode("latin-1")
            elif name == b"cookie":
                cookie_header = value.decode("latin-1")

        if site_cookie_valid(cookie_parser(cookie_header).get(SITE_COOKIE_NAME)):
            return await self.app(scope, receive, send)

        if credentials_valid(authorization):
            if scope["type"] == "websocket":
                return await self.app(scope, receive, send)

            set_cookie = _site_cookie_header()

            async def send_with_cookie(message):
                if message["type"] == "http.response.start":
                    message = {**message, "headers": [*message.get("headers", []), (b"set-cookie", set_cookie)]}
                await send(message)

            return await self.app(scope, receive, send_with_cookie)

        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return

        body = b'{"error":"authentication_required"}'
        await send({
            "type": "http.response.start",
            "status": 401,
            "headers": [
                (b"www-authenticate", f'Basic realm="{REALM}", charset="UTF-8"'.encode()),
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"cache-control", b"no-store"),
            ],
        })
        await send({"type": "http.response.body", "body": body})
