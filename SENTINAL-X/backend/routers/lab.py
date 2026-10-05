"""
backend/routers/lab.py — Decoy /lab/* endpoints.

All routes return inert, fixed responses. They never execute attacker-supplied
input as SQL, shell commands, JavaScript, or templates.

Route list:
  POST /lab/login       — auth burst target
  GET  /lab/admin       — sensitive decoy (returns 404)
  GET  /lab/backup      — sensitive decoy (returns 404)
  GET  /lab/.env        — sensitive decoy (returns 404)
  GET  /lab/search      — injection test target
  GET  /lab/ping        — rate-abuse target
  GET  /lab/api/items   — API abuse target
  GET  /lab/whoami      — returns the caller's resolved source IP
  GET  /lab/*           — catch-all decoy (returns 403 or 404)
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Header, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from config.settings import settings
from models.database import get_db
from services.ingest import ingest_event
from services.ip_utils import resolve_source_ip

logger = logging.getLogger(__name__)
router = APIRouter()

MAX_BODY_EXCERPT = 512


async def _build_and_ingest(
    request: Request,
    db: Session,
    simulated_ua: Optional[str] = None,
    extra_body: Optional[str] = None,
) -> tuple[str, dict]:
    """Extract request metadata, resolve source IP, run ingest pipeline."""
    peer = request.client.host if request.client else "0.0.0.0"
    xff = request.headers.get("x-forwarded-for")
    source_ip, xff_trusted = resolve_source_ip(peer, xff, settings.trusted_proxies)

    user_agent = request.headers.get("user-agent", "")[:512]
    sim_ua = (simulated_ua or request.headers.get("x-lab-simulated-ua", ""))[:512]
    lab_run_id = request.headers.get("x-lab-run-id", "")[:128]
    lab_scenario = request.headers.get("x-lab-scenario", "")[:128]
    lab_step = request.headers.get("x-lab-step", "")[:128]

    dest_port = request.url.port or (443 if request.url.scheme == "https" else 8000)
    protocol = f"HTTP/{request.scope.get('http_version', '1.1')}"

    body_excerpt = (extra_body or "")[:MAX_BODY_EXCERPT]

    raw = {
        "source_ip": source_ip,
        "endpoint": str(request.url.path),
        "method": request.method,
        "user_agent": user_agent,
        "simulated_ua": sim_ua,
        "body_excerpt": body_excerpt,
        "lab_run_id": lab_run_id,
        "lab_scenario": lab_scenario,
        "lab_step": lab_step,
        "protocol": protocol,
        "dest_port": dest_port,
        "xff_header": xff,
        "xff_trusted": xff_trusted,
    }
    result = await ingest_event(raw, db)
    return source_ip, result


def _blocked_response(result: dict, source_ip: str) -> JSONResponse:
    status_code = result.get("status_code", 403)
    if status_code == 429:
        return JSONResponse(
            {
                "detail": "Rate limit exceeded. Source is contained by Sentinel-X.",
                "source_ip": source_ip,
                "action": "blocked",
                "status_code": 429,
            },
            status_code=429,
        )
    return JSONResponse(
        {
            "detail": "Request blocked by Sentinel-X containment.",
            "source_ip": source_ip,
            "action": "blocked",
            "incident_id": result.get("incident_id"),
            "status_code": 403,
        },
        status_code=403,
    )


@router.get("/whoami")
async def whoami(request: Request, db: Session = Depends(get_db)):
    """Return the caller's resolved source IP. Used by REDLAB to display source IP."""
    peer = request.client.host if request.client else "0.0.0.0"
    xff = request.headers.get("x-forwarded-for")
    source_ip, xff_trusted = resolve_source_ip(peer, xff, settings.trusted_proxies)
    return {
        "source_ip": source_ip,
        "peer_ip": peer,
        "xff_trusted": xff_trusted,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.post("/login")
async def decoy_login(
    request: Request,
    db: Session = Depends(get_db),
    x_lab_simulated_ua: Optional[str] = Header(None),
):
    """Decoy login endpoint. Always returns 401. No real authentication happens."""
    body_bytes = await request.body()
    body_excerpt = body_bytes.decode("utf-8", errors="replace")[:MAX_BODY_EXCERPT]
    source_ip, result = await _build_and_ingest(
        request, db, simulated_ua=x_lab_simulated_ua, extra_body=body_excerpt
    )
    if result.get("blocked"):
        return _blocked_response(result, source_ip)
    return JSONResponse(
        {"detail": "Invalid credentials. (Decoy endpoint — always rejects.)"},
        status_code=401,
    )


@router.get("/search")
async def decoy_search(
    request: Request,
    q: str = "",
    db: Session = Depends(get_db),
    x_lab_simulated_ua: Optional[str] = Header(None),
):
    """Decoy search endpoint for injection-marker testing."""
    q_safe = q[:MAX_BODY_EXCERPT]
    source_ip, result = await _build_and_ingest(
        request, db, simulated_ua=x_lab_simulated_ua, extra_body=q_safe
    )
    if result.get("blocked"):
        return _blocked_response(result, source_ip)
    return JSONResponse({"results": [], "total": 0, "query": "[sanitized]"})


@router.get("/ping")
async def decoy_ping(
    request: Request,
    db: Session = Depends(get_db),
    x_lab_simulated_ua: Optional[str] = Header(None),
):
    """Rate-abuse target. Returns 200 with a fixed response."""
    source_ip, result = await _build_and_ingest(
        request, db, simulated_ua=x_lab_simulated_ua
    )
    if result.get("blocked"):
        return _blocked_response(result, source_ip)
    return {"pong": True, "ts": datetime.now(timezone.utc).isoformat()}


@router.get("/api/items")
async def decoy_api_items(
    request: Request,
    id: Optional[int] = None,
    db: Session = Depends(get_db),
    x_lab_simulated_ua: Optional[str] = Header(None),
):
    """Decoy API endpoint for API-abuse enumeration testing."""
    source_ip, result = await _build_and_ingest(
        request, db, simulated_ua=x_lab_simulated_ua
    )
    if result.get("blocked"):
        return _blocked_response(result, source_ip)
    return {"items": [], "total": 0, "page": 1}


@router.get("/admin")
@router.get("/backup")
@router.get("/.env")
@router.get("/config")
@router.get("/passwd")
@router.get("/shadow")
@router.get("/wp-login")
@router.get("/phpmyadmin")
@router.get("/.git")
@router.get("/api/v1/internal")
async def decoy_sensitive(
    request: Request,
    db: Session = Depends(get_db),
    x_lab_simulated_ua: Optional[str] = Header(None),
):
    """Sensitive decoy paths — always return 404."""
    source_ip, result = await _build_and_ingest(
        request, db, simulated_ua=x_lab_simulated_ua
    )
    if result.get("blocked"):
        return _blocked_response(result, source_ip)
    return JSONResponse({"detail": "Not found."}, status_code=404)


@router.get("/{path:path}")
async def decoy_catch_all(
    path: str,
    request: Request,
    db: Session = Depends(get_db),
    x_lab_simulated_ua: Optional[str] = Header(None),
):
    """Catch-all decoy. Returns 403 for unlisted lab paths."""
    source_ip, result = await _build_and_ingest(
        request, db, simulated_ua=x_lab_simulated_ua
    )
    if result.get("blocked"):
        return _blocked_response(result, source_ip)
    return JSONResponse({"detail": "Forbidden."}, status_code=403)
