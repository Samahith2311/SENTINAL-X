"""backend/routers/health.py - Health check endpoint."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import text
from models.database import get_db
from datetime import datetime, timezone

router = APIRouter()

@router.get("")
def health_check(db: Session = Depends(get_db)):
    """Return 200 if the server and database are reachable."""
    db.execute(text("SELECT 1"))
    return {"status": "ok", "service": "sentinel-x-defense-center", "ts": datetime.now(timezone.utc).isoformat()}

@router.get("/ready")
def readiness():
    return {"ready": True}