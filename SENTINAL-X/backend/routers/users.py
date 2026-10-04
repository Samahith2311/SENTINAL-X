"""backend/routers/users.py - User listing."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from models.database import get_db
from models.tables import User

router = APIRouter()

@router.get("")
def list_users(db: Session = Depends(get_db)):
    rows = db.query(User).filter(User.is_active==True).all()
    return {"total": len(rows), "items": [_s(u) for u in rows]}

def _s(u):
    return {"id":u.id,"username":u.username,"role":u.role,
            "created_at":u.created_at.isoformat() if u.created_at else None,
            "last_login":u.last_login.isoformat() if u.last_login else None}