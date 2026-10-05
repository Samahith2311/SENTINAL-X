"""
models/database.py — SQLAlchemy engine, session, and base class.
"""
from __future__ import annotations

import os
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from config.settings import settings

db_url = settings.database_url
if db_url.startswith("sqlite:///"):
    sqlite_file = db_url.replace("sqlite:///", "")
    db_path = Path(sqlite_file)
    if not db_path.is_absolute():
        db_path = (settings.BASE_DIR / db_path).resolve()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    engine_url = f"sqlite:///{db_path.as_posix()}"
else:
    engine_url = db_url

engine = create_engine(
    engine_url,
    connect_args={"check_same_thread": False},  # Required for SQLite
    echo=False,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def get_db():
    """FastAPI dependency that provides a database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
