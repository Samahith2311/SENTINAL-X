# Unit and Integration Tests for Phase 6 per BUG-020, BUG-023, BUG-035
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.database import get_db, init_db
from app.config import settings

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_db():
    init_db()
    db = get_db()
    db.users.delete_many({})
    db.sessions.delete_many({})
    db.incidents.delete_many({})
    db.incident_logs.delete_many({})
    db.alerts.delete_many({})
    db.events.delete_many({})
    db.assets.delete_many({})
    db.response_actions.delete_many({})
    db.threat_indicators.delete_many({})
    db.blocked_sources.delete_many({})
    db.settings.update_one(
        {"_id": "lab"},
        {"$set": {"lab_enabled": True, "reset_in_progress": False, "generation": 1, "allowlist": []}},
        upsert=True,
    )
    db.settings.delete_one({"_id": "reset_in_progress"})
    yield


def test_bug020_post_lab_search_marker_fires_det_inj():
    """BUG-020: POST /lab/search body marker fires DET-INJ and records body_excerpt."""
    db = get_db()
    marker = "SXLAB-SQLI-TEST-a1b2"
    r = client.post("/lab/search", json={"q": marker})
    assert r.status_code == 200

    # Verify event group has injection_marker event type and body_excerpt
    ev = db.events.find_one({"endpoint": "/lab/search"})
    assert ev is not None
    assert ev["event_type"] == "injection_marker"
    assert "injection" in ev.get("categories", []) or "injection" in ev.get("rule_ids", []) or ev.get("severity") in ("medium", "high", "critical")

    # Verify sample contains bounded body excerpt
    assert len(ev["samples"]) > 0
    sample = ev["samples"][-1]
    assert sample.get("body_excerpt") == f"q={marker}"[:120]
    assert sample.get("matched_field") == marker


def test_bug020_post_lab_login_marker_fires_and_never_stores_password():
    """BUG-020: POST /lab/login with marker detects injection and NEVER stores the password."""
    db = get_db()
    marker = "SXLAB-XSS-TEST-9988"
    secret_pass = "UltraSecretHunter2Password!"

    r = client.post("/lab/login", json={"username": f"user-{marker}", "password": secret_pass})
    assert r.status_code == 401

    ev = db.events.find_one({"endpoint": "/lab/login"})
    assert ev is not None
    assert len(ev["samples"]) > 0
    sample = ev["samples"][-1]

    # Verify password is NEVER in sample or body_excerpt
    assert secret_pass not in str(ev)
    assert secret_pass not in sample.get("body_excerpt", "")
    assert marker in sample.get("body_excerpt", "")
    assert sample.get("matched_field") == marker


def test_bug023_body_cap_content_length():
    """BUG-023: Exceeding LAB_MAX_PAYLOAD_BYTES via Content-Length returns 413."""
    oversized = "a" * (settings.LAB_MAX_PAYLOAD_BYTES + 1024)
    r = client.post("/lab/search", json={"q": oversized})
    assert r.status_code == 413
    assert r.json() == {"error": "payload_too_large"}


def test_bug023_body_cap_chunked_streaming():
    """BUG-023: Chunked transfer encoding exceeding payload cap returns 413 while reading."""
    chunk_size = 20000
    chunk_count = (settings.LAB_MAX_PAYLOAD_BYTES // chunk_size) + 2

    def chunk_generator():
        for _ in range(chunk_count):
            yield b"x" * chunk_size

    r = client.post(
        "/lab/search",
        content=chunk_generator(),
        headers={"Transfer-Encoding": "chunked", "Content-Type": "application/json"},
    )
    assert r.status_code == 413
    assert r.json() == {"error": "payload_too_large"}


def test_bug035_event_linked_to_incident_within_same_minute():
    """BUG-035: An event group in the same minute bucket updates incident_id when an incident opens."""
    db = get_db()

    # 1. First event arrives when NO incident exists
    r1 = client.get("/lab/ping")
    assert r1.status_code == 200

    ev1 = db.events.find_one({"endpoint": "/lab/ping"})
    assert ev1 is not None
    assert ev1.get("incident_id") is None
    original_id = ev1["_id"]
    source_ip = ev1["source_ip"]

    # 2. An incident is opened for this source IP
    inc_id = "INC-TEST-035"
    db.incidents.insert_one({
        "incident_id": inc_id,
        "source_ip": source_ip,
        "status": "open",
        "severity": "medium",
        "risk_score": 50,
        "first_seen": ev1["first_seen"],
        "last_seen": ev1["last_seen"],
    })

    # 3. Second event arrives within the same minute bucket
    r2 = client.get("/lab/ping")
    assert r2.status_code == 200

    ev2 = db.events.find_one({"_id": original_id})
    assert ev2 is not None
    assert ev2.get("incident_id") == inc_id
    assert ev2["occurrence_count"] == 2
