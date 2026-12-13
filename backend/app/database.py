from pymongo import MongoClient, ASCENDING
from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError

from app.config import settings

_client: MongoClient | None = None
_db = None
_mongo_ok = False
_initialized = False


def get_client() -> MongoClient:
    global _client
    if _client is None:
        _client = MongoClient(
            settings.MONGODB_URI,
            tz_aware=True,
            serverSelectionTimeoutMS=2000,
        )
    return _client


def get_db():
    global _db
    if _db is None:
        _db = get_client()[settings.MONGODB_DATABASE]
    if not _initialized and ping_mongo():
        init_db()
    return _db


def is_mongo_ok() -> bool:
    return _mongo_ok


def ping_mongo() -> bool:
    global _mongo_ok
    try:
        get_client().admin.command("ping")
        _mongo_ok = True
        return True
    except (ConnectionFailure, ServerSelectionTimeoutError):
        _mongo_ok = False
        return False


def init_db() -> bool:
    """Idempotent: ping, create indexes for Phase-0 collections, seed settings docs."""
    global _initialized
    if not ping_mongo():
        return False

    global _db
    if _db is None:
        _db = get_client()[settings.MONGODB_DATABASE]
    db = _db

    # Settings docs (upsert so idempotent)
    db.settings.update_one(
        {"_id": "lab"},
        {"$setOnInsert": {
            "lab_enabled": True,
            "reset_in_progress": False,
            "generation": 1,
            "allowlist": [],
        }},
        upsert=True,
    )
    db.settings.update_one(
        {"_id": "setup"},
        {"$setOnInsert": {"complete": False}},
        upsert=True,
    )

    # Indexes per SPEC §5
    db.users.create_index([("username", ASCENDING)], unique=True)
    db.sessions.create_index([("session_id", ASCENDING)], unique=True)
    db.sessions.create_index("expires_at", expireAfterSeconds=0)
    db.audit_logs.create_index([("ts", ASCENDING)])
    db.audit_logs.create_index([("action", ASCENDING), ("ts", ASCENDING)])

    # Events & Sliding Windows
    db.events.create_index([("source_ip", ASCENDING), ("last_seen", ASCENDING)])
    db.events.create_index([("last_seen", ASCENDING)])
    db.events.create_index([("run_id", ASCENDING)])
    db.events.create_index([("incident_id", ASCENDING)])
    db.events.create_index("expires_at", expireAfterSeconds=0)

    db.detection_windows.create_index([("source_ip", ASCENDING), ("category", ASCENDING), ("bucket", ASCENDING)])
    db.detection_windows.create_index("expires_at", expireAfterSeconds=0)

    # Alerts & Incidents
    db.alerts.create_index([("incident_id", ASCENDING), ("rule_id", ASCENDING)], unique=True)
    db.alerts.create_index([("status", ASCENDING), ("severity", ASCENDING), ("last_seen", ASCENDING)])

    db.incidents.create_index([("incident_id", ASCENDING)], unique=True)
    db.incidents.create_index([("source_ip", ASCENDING), ("status", ASCENDING), ("last_seen", ASCENDING)])
    db.incidents.create_index([("status", ASCENDING), ("risk_score", ASCENDING)])

    # Runs & Containment
    db.lab_runs.create_index([("run_id", ASCENDING)], unique=True)
    db.lab_runs.create_index([("source_ip", ASCENDING), ("created_at", ASCENDING)])
    db.blocked_sources.create_index([("source_ip", ASCENDING)], unique=True)

    # Additional collection indexes per BUG-007
    db.incident_logs.create_index([("incident_id", ASCENDING)], unique=True)
    db.assets.create_index([("asset_id", ASCENDING)], unique=True)
    db.response_actions.create_index([("action_id", ASCENDING)], unique=True)
    db.response_actions.create_index([("state", ASCENDING), ("created_at", ASCENDING)])
    try:
        db.threat_indicators.drop_index("type_1_value_1")
    except Exception:
        pass
    db.threat_indicators.create_index([("type", ASCENDING), ("indicator", ASCENDING)], unique=True)
    # acknowledgements: tracks terms acceptance per source IP (§3, §10)
    db.acknowledgements.create_index([("source_ip", ASCENDING), ("version", ASCENDING)], unique=True)

    _initialized = True
    return True


def close_db():
    global _client, _db, _mongo_ok, _initialized
    if _client:
        _client.close()
    _client = None
    _db = None
    _mongo_ok = False
    _initialized = False
