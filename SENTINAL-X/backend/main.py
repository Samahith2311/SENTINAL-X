"""
backend/main.py — Sentinel-X Defense Center FastAPI application.

Port 8000. Binds to 0.0.0.0.
"""
from __future__ import annotations

import logging
import os
import socket
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv

# Load .env before importing settings
_env_file = Path(__file__).parent.parent / ".env"
if _env_file.exists():
    load_dotenv(_env_file)
else:
    load_dotenv(Path(__file__).parent.parent / ".env.example")

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from config.settings import settings
from models.database import Base, engine
from backend.routers import (
    lab,
    events,
    alerts,
    incidents,
    assets,
    users,
    auth as auth_router,
    dashboard,
    stream,
    response as response_router,
    threat_intel,
    attack,
    ai_analyst,
    audit,
    settings_router,
    health,
)

logging.basicConfig(
    level=getattr(logging, settings.log_level, logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("sentinel_x")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create tables
    Base.metadata.create_all(bind=engine)
    logger.info("Database tables created/verified")

    # Print LAN IP at startup
    lan_ip = _detect_lan_ip()
    logger.info("=" * 60)
    logger.info("Sentinel-X Defense Center")
    logger.info("  Local:  http://127.0.0.1:8000")
    logger.info("  LAN:    http://%s:8000", lan_ip)
    logger.info("  API docs: http://127.0.0.1:8000/docs")
    logger.info("=" * 60)

    yield

    logger.info("Sentinel-X shutting down")


def _detect_lan_ip() -> str:
    if settings.lan_ip_override:
        return settings.lan_ip_override
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


app = FastAPI(
    title="Sentinel-X Defense Center",
    description="SOC-style detection, correlation, incident and response console.",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# ── CORS — only REDLAB origins, explicit methods/headers ─────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.redlab_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=[
        "Content-Type",
        "X-Lab-Run-Id",
        "X-Lab-Scenario",
        "X-Lab-Step",
        "X-Lab-Simulated-UA",
        "X-Forwarded-For",
    ],
    expose_headers=["X-Request-Id"],
)

# ── Security headers middleware ───────────────────────────────────────────────
@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "0"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    # CSP allows vendored local assets only
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "font-src 'self'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none';"
    )
    return response


# ── Static files ──────────────────────────────────────────────────────────────
_static_dir = Path(__file__).parent.parent / "frontend" / "defense" / "static"
if _static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(_static_dir)), name="static")

# ── Routers ───────────────────────────────────────────────────────────────────
app.include_router(health.router, prefix="/health", tags=["health"])
app.include_router(auth_router.router, prefix="/auth", tags=["auth"])
app.include_router(lab.router, prefix="/lab", tags=["lab"])
app.include_router(stream.router, prefix="/stream", tags=["stream"])
app.include_router(dashboard.router, prefix="/api/dashboard", tags=["dashboard"])
app.include_router(events.router, prefix="/api/events", tags=["events"])
app.include_router(alerts.router, prefix="/api/alerts", tags=["alerts"])
app.include_router(incidents.router, prefix="/api/incidents", tags=["incidents"])
app.include_router(assets.router, prefix="/api/assets", tags=["assets"])
app.include_router(users.router, prefix="/api/users", tags=["users"])
app.include_router(response_router.router, prefix="/api/response", tags=["response"])
app.include_router(threat_intel.router, prefix="/api/threat-intel", tags=["threat-intel"])
app.include_router(attack.router, prefix="/api/attack", tags=["attack"])
app.include_router(ai_analyst.router, prefix="/api/ai-analyst", tags=["ai-analyst"])
app.include_router(audit.router, prefix="/api/audit", tags=["audit"])
app.include_router(settings_router.router, prefix="/api/settings", tags=["settings"])


# ── SPA fallback — serve the defense center HTML ──────────────────────────────
_frontend_index = Path(__file__).parent.parent / "frontend" / "defense" / "index.html"


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
@app.get("/{full_path:path}", response_class=HTMLResponse, include_in_schema=False)
async def serve_spa(request: Request, full_path: str = ""):
    # Don't intercept API or lab routes
    if full_path.startswith(("api/", "auth/", "lab/", "stream/", "health/", "docs", "redoc", "static/")):
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail": "Not found"}, status_code=404)
    if _frontend_index.exists():
        return FileResponse(str(_frontend_index))
    return HTMLResponse("<h1>Sentinel-X</h1><p>Frontend not built yet.</p>")
