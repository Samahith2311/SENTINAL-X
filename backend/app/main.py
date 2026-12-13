import ipaddress
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pymongo.errors import PyMongoError
from starlette.middleware.base import BaseHTTPMiddleware

from app.clock import now
from app.config import settings
from app.database import get_db, init_db, ping_mongo
from app.lab import router as lab_router
from app.runs import router as runs_router
from app.site_auth import SiteBasicAuthMiddleware, validate_site_auth_settings


class PayloadTooLargeError(Exception):
    pass


# --- Source IP resolution per SPEC §3 ---

def _normalise_ip(value: str) -> str:
    value = value.strip()
    # Normalise IPv4-mapped IPv6
    if value.lower().startswith("::ffff:"):
        value = value[7:]
    return value


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def resolve_source_ip(request: Request) -> str:
    """Return the client IP.

    1. CLIENT_IP_HEADER set (e.g. CF-Connecting-IP on Render): use that header
       when it holds a valid IP, else the socket peer.
    2. Otherwise X-Forwarded-For is honoured only when the peer is in
       TRUSTED_PROXIES, walking right to left past trusted hops. The leftmost
       entry is client-controlled and is never trusted on its own.
    """
    peer = _normalise_ip(request.client.host if request.client else "127.0.0.1")

    if settings.CLIENT_IP_HEADER:
        header_ip = _normalise_ip(request.headers.get(settings.CLIENT_IP_HEADER.strip(), ""))
        return header_ip if _valid_ip(header_ip) else peer

    trusted = {p.strip() for p in settings.TRUSTED_PROXIES.split(",") if p.strip()}
    if not trusted or peer not in trusted:
        return peer

    xff = request.headers.get("x-forwarded-for")
    if not xff:
        return peer

    client = peer
    for hop in reversed(xff.split(",")):
        hop = _normalise_ip(hop)
        if not _valid_ip(hop):
            break
        client = hop
        if hop not in trusted:
            break
    return client


def _check_lab_gate() -> tuple[bool, bool]:
    db = get_db()
    lab_settings = db.settings.find_one({"_id": "lab"}) or {}
    return lab_settings.get("lab_enabled", True), lab_settings.get("reset_in_progress", False)


# --- Gate Middleware per SPEC §6 step 1 ---

class GateMiddleware(BaseHTTPMiddleware):
    """Enforces body/path/header caps, kill switch, reset guard, and attaches source IP."""

    async def dispatch(self, request: Request, call_next):
        # 1. Attach resolved source_ip to request.state
        request.state.source_ip = resolve_source_ip(request)

        # 2. Path limit: max 200 chars
        if len(request.url.path) > 200:
            return Response(
                content='{"error":"header_or_path_too_large"}',
                status_code=400,
                media_type="application/json",
            )

        # 3. Header limits: max 512 chars per header value
        for _, value in request.headers.items():
            if len(value) > 512:
                return Response(
                    content='{"error":"header_or_path_too_large"}',
                    status_code=400,
                    media_type="application/json",
                )

        # 4. Body size limit - BUG-023: apply to /lab and /redlab/api only, enforce while reading
        raw_path = request.url.path
        if raw_path.startswith("/lab") or raw_path.startswith("/redlab/api"):
            content_length = request.headers.get("content-length")
            if content_length:
                try:
                    if int(content_length) > settings.LAB_MAX_PAYLOAD_BYTES:
                        return Response(
                            content='{"error":"payload_too_large"}',
                            status_code=413,
                            media_type="application/json",
                        )
                except ValueError:
                    pass

            # If chunked transfer encoding or streaming body without content-length
            if request.headers.get("transfer-encoding") == "chunked" or (
                request.method in ("POST", "PUT", "PATCH") and not content_length
            ):
                total_bytes = 0
                body_chunks = []
                async for chunk in request.stream():
                    total_bytes += len(chunk)
                    if total_bytes > settings.LAB_MAX_PAYLOAD_BYTES:
                        return Response(
                            content='{"error":"payload_too_large"}',
                            status_code=413,
                            media_type="application/json",
                        )
                    body_chunks.append(chunk)
                request._body = b"".join(body_chunks)

        # 5. Kill switch and reset guard on /lab/* (excluding /lab/whoami and /lab/health)
        clean_path = raw_path.rstrip("/")
        if clean_path.startswith("/lab") and clean_path not in ("/lab/whoami", "/lab/health"):
            try:
                from starlette.concurrency import run_in_threadpool
                lab_enabled, reset_in_progress = await run_in_threadpool(_check_lab_gate)

                if not lab_enabled or reset_in_progress:
                    return Response(
                        content='{"error":"lab_disabled"}',
                        status_code=503,
                        media_type="application/json",
                    )
            except PyMongoError:
                return Response(
                    content='{"error":"database_unavailable","detail":"Database unavailable"}',
                    status_code=503,
                    media_type="application/json",
                )

        return await call_next(request)


# --- Origin guard middleware per SPEC §3 (blocks cross-origin requests to /api) ---

class OriginGuardMiddleware(BaseHTTPMiddleware):
    """Reject /api requests whose Origin header indicates a different site.

    Per SPEC §3: /api is same-origin only. An Origin header present and not
    matching the request's own host (or the Vite dev origin) is rejected.
    """

    async def dispatch(self, request: Request, call_next):
        # /api/health and /api/legal/* are public per SPEC §13
        if request.url.path.startswith("/api") and not (
            request.url.path == "/api/health" or request.url.path.startswith("/api/legal/")
        ):
            origin = request.headers.get("origin")
            if origin:
                host = request.headers.get("host", "")
                scheme = "https" if settings.HTTPS else "http"
                own_origin = f"{scheme}://{host}"
                norm_origin = origin.replace("localhost", "127.0.0.1")
                norm_own = own_origin.replace("localhost", "127.0.0.1")
                vite_dev_origins = {
                    f"{scheme}://localhost:5173",
                    f"{scheme}://127.0.0.1:5173",
                }
                if settings.LAN_IP:
                    vite_dev_origins.add(f"{scheme}://{settings.LAN_IP}:5173")

                is_vite = origin in vite_dev_origins or norm_origin in {v.replace("localhost", "127.0.0.1") for v in vite_dev_origins}
                if norm_origin != norm_own and not is_vite:
                    return Response(
                        content='{"error":"origin_rejected"}',
                        status_code=403,
                        media_type="application/json",
                    )
        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Adds security headers per SPEC §11 to all HTTP responses."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; font-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response


# --- Lifespan ---

@asynccontextmanager
async def lifespan(app: FastAPI):
    validate_site_auth_settings(settings.SITE_USER, settings.SITE_PASSWORD, settings.HTTPS)
    init_db()
    yield


# --- App ---

app = FastAPI(title="SENTINEL-X", lifespan=lifespan)


@app.exception_handler(PyMongoError)
async def pymongo_exception_handler(request: Request, exc: PyMongoError):
    return JSONResponse(
        status_code=503,
        content={"error": "database_unavailable", "detail": "Database unavailable"},
    )


@app.exception_handler(PayloadTooLargeError)
async def payload_too_large_exception_handler(request: Request, exc: PayloadTooLargeError):
    return JSONResponse(
        status_code=413,
        content={"error": "payload_too_large"},
    )

# Middleware stack (last added is outermost):
# request -> SiteBasicAuthMiddleware -> CORSMiddleware -> SecurityHeadersMiddleware -> OriginGuardMiddleware -> GateMiddleware -> router
app.add_middleware(GateMiddleware)
app.add_middleware(OriginGuardMiddleware)
app.add_middleware(SecurityHeadersMiddleware)

# CORS outermost per SPEC §3 / §20 pitfall 1
redlab_origins = [
    o.strip()
    for o in settings.REDLAB_ALLOWED_ORIGINS.split(",")
    if o.strip()
] if settings.REDLAB_ALLOWED_ORIGINS else [
    "http://127.0.0.1:9000",
    "http://localhost:9000",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=redlab_origins,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Content-Type", "X-Lab-Run-Id", "X-Lab-Scenario", "X-Lab-Step", "X-Lab-Simulated-UA"],
    expose_headers=["X-Lab-Event", "Retry-After"],
    allow_credentials=False,
)

# Site-wide Basic auth is outermost so nothing (API, /lab, /redlab/api, static mounts) bypasses it.
app.add_middleware(SiteBasicAuthMiddleware)

# Register routers
from app.api.alerts import router as alerts_router
from app.api.auth import router as auth_router
from app.api.dashboard import router as dashboard_router
from app.api.events import router as events_router
from app.api.incidents import router as incidents_router
from app.api.network import router as network_router
from app.api.records import router as records_router
from app.api.response import router as response_router
from app.labctl import router as labctl_router
from app.realtime import router as realtime_router
from app.intel import router as intel_router
from app.graph import router as graph_router
from app.analyst import router as analyst_router

app.include_router(lab_router)
app.include_router(runs_router)
app.include_router(auth_router)
app.include_router(dashboard_router)
app.include_router(events_router)
app.include_router(network_router)
app.include_router(alerts_router)
app.include_router(incidents_router)
app.include_router(response_router)
app.include_router(records_router)
app.include_router(labctl_router)
app.include_router(realtime_router)
app.include_router(intel_router)
app.include_router(graph_router)
app.include_router(analyst_router)


# --- Health endpoint (public) ---

@app.get("/api/health")
def health():
    mongo_ok = ping_mongo()
    lab_enabled = True
    reset_in_progress = False
    if mongo_ok:
        try:
            db = get_db()
            lab_doc = db.settings.find_one({"_id": "lab"}) or {}
            lab_enabled = lab_doc.get("lab_enabled", True)
            reset_in_progress = lab_doc.get("reset_in_progress", False)
        except Exception:
            pass
    return {
        "api": "ok",
        "mongo": "ok" if mongo_ok else "down",
        "lab_enabled": lab_enabled,
        "reset_in_progress": reset_in_progress,
        "time": now().isoformat(),
    }



# --- Serve built Defense Center if dist exists (production mode per SPEC §3) ---
class SPAStaticFiles(StaticFiles):
    """Serve static files, falling back to index.html for client-side SPA routing."""

    async def get_response(self, path: str, scope):
        # Don't intercept API, Lab, or REDLAB routes
        if path.startswith("api/") or path.startswith("lab/") or path.startswith("redlab/"):
            return Response(content='{"detail":"Not Found"}', status_code=404, media_type="application/json")
        try:
            response = await super().get_response(path, scope)
            if response.status_code == 404:
                # If requesting an asset with a file extension, return 404 (do not send HTML for missing CSS/JS)
                if "." in os.path.basename(path):
                    return response
                return await super().get_response("index.html", scope)
            return response
        except Exception:
            if "." in os.path.basename(path):
                raise
            return await super().get_response("index.html", scope)


# --- Serve REDLAB built with REDLAB_BASE_PATH=/attack/ (single-origin deploy). Mounted before "/". ---
redlab_attack_dist = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "redlab", "dist-attack"))
if os.path.exists(redlab_attack_dist):
    @app.get("/attack", include_in_schema=False)
    def redirect_attack_root():
        return RedirectResponse(url="/attack/", status_code=307)

    app.mount("/attack", SPAStaticFiles(directory=redlab_attack_dist, html=True), name="redlab_attack")


dc_dist = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "defense-center", "dist"))
if os.path.exists(dc_dist):
    app.mount("/", SPAStaticFiles(directory=dc_dist, html=True), name="defense_center")
