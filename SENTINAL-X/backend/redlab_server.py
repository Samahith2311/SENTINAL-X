"""
backend/redlab_server.py — REDLAB Red Team Simulation Server.

Runs on port 9000 (binds to 0.0.0.0).
Provides adversary simulation launching, step execution, and live telemetry.
Strictly limits target destinations to safe loopback and private networks.
"""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from config.settings import settings
from models.database import SessionLocal
from models.tables import RedlabRun
from services.ip_utils import is_safe_target_url
from simulator.runner import SimulationRunner
from simulator.scenarios import SCENARIOS

app = FastAPI(
    title="REDLAB Attack Simulator",
    description="Red-team adversary attack simulation console for Sentinel-X Live Lab.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


class RunRequest(BaseModel):
    scenario: str
    target_url: str = "http://127.0.0.1:8000"
    delay_seconds: float = 0.15
    spoof_ip: Optional[str] = None


@app.get("/health")
def health():
    return {"status": "ok", "service": "redlab", "port": 9000}


@app.get("/api/scenarios")
def list_scenarios():
    items = []
    for sc_id, sc in SCENARIOS.items():
        items.append({
            "id": sc["id"],
            "name": sc["name"],
            "mitre_id": sc["mitre_id"],
            "tactic": sc["tactic"],
            "description": sc["description"],
            "step_count": len(sc["steps"]),
        })
    return {"scenarios": items}


@app.get("/api/target/check")
def check_target(url: str):
    safe, reason = is_safe_target_url(
        url, allow_non_private=settings.lab_allow_non_private_targets
    )
    return {"safe": safe, "reason": reason}


@app.post("/api/run")
async def run_scenario(body: RunRequest):
    safe, reason = is_safe_target_url(
        body.target_url, allow_non_private=settings.lab_allow_non_private_targets
    )
    if not safe:
        raise HTTPException(400, f"Target safety rejected: {reason}")

    if body.scenario not in SCENARIOS:
        raise HTTPException(404, f"Scenario '{body.scenario}' not found")

    runner = SimulationRunner(
        target_url=body.target_url,
        delay_seconds=body.delay_seconds,
    )

    try:
        result = await runner.execute_scenario(
            body.scenario, source_ip_spoof=body.spoof_ip
        )
        return result
    except Exception as e:
        raise HTTPException(500, f"Simulation failed: {str(e)}")


@app.get("/api/history")
def run_history(limit: int = 20):
    db = SessionLocal()
    try:
        runs = (
            db.query(RedlabRun)
            .order_by(RedlabRun.started_at.desc())
            .limit(limit)
            .all()
        )
        return [
            {
                "id": r.id,
                "scenario": r.scenario,
                "target_url": r.target_url,
                "events_sent": r.events_sent,
                "events_blocked": r.events_blocked,
                "status": r.status,
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "ended_at": r.ended_at.isoformat() if r.ended_at else None,
            }
            for r in runs
        ]
    finally:
        db.close()


# Serve REDLAB Frontend UI
_redlab_html = Path(__file__).parent.parent / "frontend" / "redlab" / "index.html"


@app.get("/", response_class=HTMLResponse)
async def serve_redlab():
    if _redlab_html.exists():
        return FileResponse(str(_redlab_html))
    return HTMLResponse("<h1>REDLAB</h1><p>Frontend UI loading...</p>")
