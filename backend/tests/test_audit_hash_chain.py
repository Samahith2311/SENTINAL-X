import os
os.environ["MONGODB_DATABASE"] = "sentinel_x_test"

import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.database import get_db, init_db, close_db
from app.audit import log_audit_event, verify_audit_chain, GENESIS_HASH

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_db():
    init_db()
    db = get_db()
    for name in db.list_collection_names():
        db[name].delete_many({})
    yield
    for name in db.list_collection_names():
        db[name].delete_many({})
    close_db()


def test_empty_audit_chain():
    """Empty audit chain is valid at genesis state."""
    db = get_db()
    report = verify_audit_chain(db)
    assert report["valid"] is True
    assert report["count"] == 0
    assert report["head_hash"] == GENESIS_HASH


def test_valid_sequential_audit_chain():
    """Verify that records form a strict, unbroken SHA-256 hash chain."""
    db = get_db()

    # Log 4 events
    r1 = log_audit_event("admin", "login", "auth_system", "success")
    r2 = log_audit_event("analyst", "view_incident", "INC-001", "success")
    r3 = log_audit_event("admin", "containment_approve", "192.168.1.50", "success")
    r4 = log_audit_event("system", "purge_expired", "maintenance", "success")

    assert r1["previous_hash"] == GENESIS_HASH
    assert r2["previous_hash"] == r1["record_hash"]
    assert r3["previous_hash"] == r2["record_hash"]
    assert r4["previous_hash"] == r3["record_hash"]

    # Verify entire chain
    report = verify_audit_chain(db)
    assert report["valid"] is True
    assert report["count"] == 4
    assert report["head_hash"] == r4["record_hash"]


def test_audit_chain_detects_record_tampering():
    """Modifying any field in an existing record invalidates its hash."""
    db = get_db()

    log_audit_event("admin", "login", "auth", "success")
    tampered_doc = log_audit_event("admin", "create_user", "analyst_bob", "success")
    log_audit_event("analyst_bob", "view_dashboard", "dashboard", "success")

    # Tamper with the middle record directly in DB
    db.audit_logs.update_one(
        {"action": "create_user"},
        {"$set": {"target": "malicious_user_tampered"}},
    )

    report = verify_audit_chain(db)
    assert report["valid"] is False
    assert report["broken_at_index"] == 1
    assert "Tampered record at index 1" in report["error"]


def test_audit_chain_detects_record_deletion():
    """Deleting a record breaks the previous_hash link for the successor."""
    db = get_db()

    log_audit_event("user1", "action1", "target1", "success")
    log_audit_event("user2", "action2", "target2", "success")
    log_audit_event("user3", "action3", "target3", "success")

    # Delete the middle record
    db.audit_logs.delete_one({"action": "action2"})

    report = verify_audit_chain(db)
    assert report["valid"] is False
    assert report["broken_at_index"] == 1
    assert "Broken chain link at index 1" in report["error"]


def test_audit_verify_api_endpoint():
    """GET /api/audit/verify returns verification report for authenticated analysts."""
    db = get_db()
    client.cookies.clear()

    # Unauthenticated call -> 401
    r_unauth = client.get("/api/audit/verify")
    assert r_unauth.status_code == 401

    # Setup admin
    r_setup = client.post(
        "/api/auth/setup",
        json={
            "username": "audit_admin",
            "password": "AdminPassword123!",
            "accept_terms": True,
            "terms_version": "1.0",
        },
    )
    assert r_setup.status_code == 200

    # Authenticated call -> 200 with valid chain
    r_auth = client.get("/api/audit/verify")
    assert r_auth.status_code == 200
    data = r_auth.json()
    assert data["valid"] is True
    assert data["count"] >= 1  # Setup action was audit-logged!
    client.cookies.clear()
