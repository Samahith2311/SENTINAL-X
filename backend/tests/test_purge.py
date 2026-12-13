# Unit Tests for Retention Purge per SPEC §17
import os
import sys
from datetime import timedelta
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from scripts.purge import run_purge
from app.database import get_db, init_db
from app.clock import now

@pytest.fixture(autouse=True)
def clean_test_collections():
    init_db()
    db = get_db()
    db.events.delete_many({})
    db.detection_windows.delete_many({})
    db.audit_logs.delete_many({})
    db.incidents.delete_many({})
    yield

def test_purge_expired_events_without_audit():
    db = get_db()
    current_time = now()

    # 1. Insert an expired event (expires_at 1 hour ago)
    db.events.insert_one({
        "_id": "fp_expired_1",
        "source_ip": "10.0.0.99",
        "endpoint": "/lab/ping",
        "last_seen": current_time - timedelta(days=8),
        "expires_at": current_time - timedelta(hours=1),
    })

    # 2. Insert a valid event (expires_at in 6 days)
    db.events.insert_one({
        "_id": "fp_valid_1",
        "source_ip": "10.0.0.100",
        "endpoint": "/lab/ping",
        "last_seen": current_time,
        "expires_at": current_time + timedelta(days=6),
    })

    # 3. Insert an old audit record (100 days old)
    db.audit_logs.insert_one({
        "audit_id": "aud_old_1",
        "action": "test_old",
        "actor": "admin",
        "timestamp": current_time - timedelta(days=100),
    })

    # Run purge WITHOUT --include-audit
    res = run_purge(include_audit=False, dry_run=False)
    assert res["events_purged"] == 1
    assert res["audit_logs_purged"] == 0

    # Verify database state
    assert db.events.count_documents({}) == 1
    assert db.events.find_one({"_id": "fp_valid_1"}) is not None
    # Old audit log must still be intact because include_audit was False
    assert db.audit_logs.count_documents({"audit_id": "aud_old_1"}) == 1

def test_purge_with_include_audit():
    db = get_db()
    current_time = now()

    # Insert an old audit record (95 days old)
    db.audit_logs.insert_one({
        "audit_id": "aud_old_2",
        "action": "test_old_2",
        "actor": "admin",
        "timestamp": current_time - timedelta(days=95),
    })

    # Insert a fresh audit record (2 days old)
    db.audit_logs.insert_one({
        "audit_id": "aud_fresh_2",
        "action": "test_fresh_2",
        "actor": "admin",
        "timestamp": current_time - timedelta(days=2),
    })

    # Run purge WITH --include-audit
    res = run_purge(include_audit=True, dry_run=False)
    assert res["audit_logs_purged"] == 1

    # Old audit log is purged, fresh audit log remains, plus the new audit entry from the purge
    assert db.audit_logs.find_one({"audit_id": "aud_old_2"}) is None
    assert db.audit_logs.find_one({"audit_id": "aud_fresh_2"}) is not None
