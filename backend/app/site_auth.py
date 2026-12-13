"""Optional site-wide HTTP Basic auth (SITE_USER / SITE_PASSWORD).

Covers every HTTP and WebSocket request (API, /lab decoys, /redlab/api and
static files) except the public /api/health probe. Disabled when both
settings are empty.
"""

import base64
import binascii
import secrets

from app.config import settings

EXEMPT_PATHS = frozenset({"/api/health"})
REALM = "SENTINEL-X"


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
        for name, value in scope.get("headers", []):
            if name == b"authorization":
                authorization = value.decode("latin-1")
                break

        if credentials_valid(authorization):
            return await self.app(scope, receive, send)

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
