# Headless idempotent bootstrap command for reserved administrator per SPEC Part B
import os
import sys

_backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _backend_dir not in sys.path:
    sys.path.insert(0, _backend_dir)

from pymongo.errors import DuplicateKeyError

from app.audit import log_audit_event
from app.auth import hash_password
from app.clock import now
from app.config import settings
from app.database import get_db, init_db, ping_mongo


def bootstrap_reserved_admin() -> int:
    """Idempotently bootstrap the reserved administrator account.
    
    Reads credentials from environment variables:
      - SENTINEL_BOOTSTRAP_ADMIN_USERNAME (default: sentinel.admin)
      - SENTINEL_BOOTSTRAP_ADMIN_PASSWORD (minimum 16 characters required)
    
    Returns 0 on success (created or already initialized), 1 on validation or connection error.
    """
    if not ping_mongo():
        sys.stderr.write("[ERROR] MongoDB is not reachable on configured MONGODB_URI.\n")
        return 1

    init_db()
    db = get_db()

    username = (settings.SENTINEL_BOOTSTRAP_ADMIN_USERNAME or "sentinel.admin").strip()
    password = settings.SENTINEL_BOOTSTRAP_ADMIN_PASSWORD

    if not password:
        sys.stderr.write("[ERROR] SENTINEL_BOOTSTRAP_ADMIN_PASSWORD environment variable is empty or not set.\n")
        sys.stderr.write("Please configure a secret of at least 16 characters in your private .env file.\n")
        return 1

    if len(password) < 16:
        sys.stderr.write("[ERROR] SENTINEL_BOOTSTRAP_ADMIN_PASSWORD must be at least 16 characters long.\n")
        return 1

    # Check if reserved administrator already exists
    existing = db.users.find_one({"username": username})
    if existing:
        print("reserved administrator already initialized; no credential changes made")
        return 0

    current_time = now()
    pwd_hash = hash_password(password)

    user_doc = {
        "username": username,
        "password_hash": pwd_hash,
        "role": "admin",
        "active": True,
        "is_reserved": True,
        "created_at": current_time,
        "last_login_at": None,
    }

    try:
        db.users.insert_one(user_doc)
    except DuplicateKeyError:
        print("reserved administrator already initialized; no credential changes made")
        return 0

    # Ensure default decoy asset is present
    db.assets.update_one(
        {"asset_id": "asset-lab-decoy"},
        {
            "$setOnInsert": {
                "asset_id": "asset-lab-decoy",
                "name": "SENTINEL-X lab decoy service",
                "kind": "service",
                "address": "127.0.0.1:8000/lab",
                "criticality": "medium",
                "created_by": "bootstrap",
                "created_at": current_time,
            }
        },
        upsert=True,
    )

    # Mark initial setup completed
    db.settings.update_one(
        {"_id": "setup"},
        {"$set": {"complete": True, "completed_at": current_time, "terms_version": "1.0"}},
        upsert=True,
    )

    # Log audit event (without sensitive data)
    log_audit_event(
        actor="bootstrap",
        action="user_bootstrap",
        target=username,
        outcome="success",
        detail={"role": "admin", "is_reserved": True},
        source_ip="127.0.0.1",
        ts=current_time,
    )

    print(f"Reserved administrator '{username}' initialized successfully.")
    return 0


if __name__ == "__main__":
    sys.exit(bootstrap_reserved_admin())

