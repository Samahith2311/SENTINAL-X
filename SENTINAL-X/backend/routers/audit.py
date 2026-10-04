"""backend/routers/audit.py - Audit log listing."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from sqlalchemy import desc
from models.database import get_db
from models.tables import AuditLog

router = APIRouter()

@router.get("")
def list_audit_logs(page: int = Query(1,ge=1), page_size: int = Query(50,ge=1,le=200), db: Session = Depends(get_db)):
    q = db.query(AuditLog)
    total = q.count()
    rows = q.order_by(desc(AuditLog.timestamp)).offset((page-1)*page_size).limit(page_size).all()
    return {"total": total, "page": page, "page_size": page_size,
            "items": [{"id":a.id,"user_id":a.user_id,"action":a.action,"target_type":a.target_type,
                        "target_id":a.target_id,"detail":a.detail,"source_ip":a.source_ip,
                        "timestamp":a.timestamp.isoformat() if a.timestamp else None} for a in rows]}