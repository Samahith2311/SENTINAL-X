# Phase 4 Test Suite per fix-phase-4.md
import os
os.environ["MONGODB_DATABASE"] = "sentinel_x_test"

from datetime import datetime, timedelta, timezone
import pytest
from fastapi.testclient import TestClient

from app.clock import now, set_clock, reset_clock
from app.config import settings
from app.database import get_db, init_db, close_db
from app.main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_test_db():
    init_db()
    db = get_db()
    collections = [
        "users",
        "sessions",
        "assets",
        "events",
        "detection_windows",
        "alerts",
        "incidents",
        "incident_logs",
        "lab_runs",
        "response_actions",
        "blocked_sources",
        "audit_logs",
        "acknowledgements",
    ]
    for col in collections:
        db[col].delete_many({})

    db.settings.update_one(
        {"_id": "lab"},
        {"$set": {"lab_enabled": True, "reset_in_progress": False, "generation": 1, "allowlist": []}},
        upsert=True,
    )
    db.settings.update_one(
        {"_id": "setup"},
        {"$set": {"complete": False}},
        upsert=True,
    )
    reset_clock()
    yield
    reset_clock()
    for col in collections:
        db[col].delete_many({})
    close_db()


def helper_setup_admin(username="admin_p4", password="SuperSecretPassword123!"):
    r = client.post(
        "/api/auth/setup",
        json={
            "username": username,
            "password": password,
            "display_name": "Admin Phase 4",
            "accept_terms": True,
        },
    )
    assert r.status_code == 200, r.text
    login = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
    )
    assert login.status_code == 200
    csrf_token = login.json()["csrf_token"]
    cookie_str = "; ".join([f"{k}={v}" for k, v in login.cookies.items()])
    return {
        "Cookie": cookie_str,
        "X-CSRF-Token": csrf_token,
        "username": username,
    }


def helper_create_analyst(admin_headers, username="analyst_p4", password="AnalystPassword123!"):
    r = client.post(
        "/api/users",
        headers=admin_headers,
        json={
            "username": username,
            "password": password,
            "display_name": "Analyst User",
            "role": "analyst",
        },
    )
    assert r.status_code in (200, 201), r.text
    login = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
    )
    assert login.status_code == 200
    csrf_token = login.json()["csrf_token"]
    cookie_str = "; ".join([f"{k}={v}" for k, v in login.cookies.items()])
    return {
        "Cookie": cookie_str,
        "X-CSRF-Token": csrf_token,
        "username": username,
    }


# --- BUG-014: Last active admin role demotion guard ---

def test_cannot_demote_last_active_admin():
    admin_headers = helper_setup_admin("sole_admin")
    # Try demoting sole_admin to analyst
    r = client.patch(
        "/api/users/sole_admin",
        headers=admin_headers,
        json={"role": "analyst"},
    )
    assert r.status_code == 400
    assert r.json()["detail"] == "cannot_demote_last_active_admin"

    # Create a second admin
    client.post(
        "/api/users",
        headers=admin_headers,
        json={
            "username": "second_admin",
            "password": "SecondAdminPassword123!",
            "display_name": "Second Admin",
            "role": "admin",
        },
    )
    # Now demoting sole_admin succeeds
    r2 = client.patch(
        "/api/users/sole_admin",
        headers=admin_headers,
        json={"role": "analyst"},
    )
    assert r2.status_code == 200
    assert r2.json()["role"] == "analyst"


# --- BUG-033: User sessions deleted on password change & asset reference check & config LAB_ASSET_ID ---

def test_password_change_revokes_all_sessions():
    admin_headers = helper_setup_admin("admin_pw")
    analyst_headers = helper_create_analyst(admin_headers, "analyst_pw", "OldPassword123!")
    db = get_db()

    # Analyst has an active session
    active_sessions = db.sessions.count_documents({"user_id": "analyst_pw"})
    assert active_sessions >= 1

    # Change password
    r = client.patch(
        "/api/users/analyst_pw",
        headers=admin_headers,
        json={"password": "NewPass123456!"},
    )
    assert r.status_code == 200

    # Sessions must be deleted
    rem_sessions = db.sessions.count_documents({"user_id": "analyst_pw"})
    assert rem_sessions == 0

    # Old analyst cookie fails
    r_check = client.get("/api/auth/me", headers=analyst_headers)
    assert r_check.status_code == 401


def test_delete_asset_refused_if_referenced_by_incidents():
    admin_headers = helper_setup_admin("admin_ast")
    db = get_db()

    # Create asset
    r = client.post(
        "/api/assets",
        headers=admin_headers,
        json={
            "asset_id": "asset-test-1",
            "name": "Test Server",
            "address": "10.0.0.5",
            "criticality": "high",
        },
    )
    assert r.status_code in (200, 201)

    # Create incident referencing this asset
    db.incidents.insert_one({
        "incident_id": "INC-TEST-ASSET",
        "asset_id": "asset-test-1",
        "status": "open",
    })

    # Try deleting asset
    del_r = client.delete("/api/assets/asset-test-1", headers=admin_headers)
    assert del_r.status_code == 409
    assert del_r.json()["detail"] == "asset_referenced_by_incidents"

    # Remove incident reference and deletion succeeds
    db.incidents.delete_many({"asset_id": "asset-test-1"})
    del_ok = client.delete("/api/assets/asset-test-1", headers=admin_headers)
    assert del_ok.status_code == 200
    assert del_ok.json()["status"] == "deleted"


def test_incident_asset_id_from_configuration():
    from app.incidents import get_or_create_open_incident
    db = get_db()
    inc = get_or_create_open_incident(source_ip="198.51.100.99")
    assert inc["asset_id"] == settings.LAB_ASSET_ID


# --- BUG-021: Allowlist accepts IP or CIDR, 422 on invalid ---

def test_allowlist_validation_and_cidr_containment():
    admin_headers = helper_setup_admin("admin_al")

    # Invalid entry returns 422
    r_bad = client.put(
        "/api/lab-control/allowlist",
        headers=admin_headers,
        json={"allowlist": ["192.168.1.1", "not-a-real-ip/99"]},
    )
    assert r_bad.status_code == 422

    # Valid IP and CIDR returns 200
    r_good = client.put(
        "/api/lab-control/allowlist",
        headers=admin_headers,
        json={"allowlist": ["10.0.0.1", "172.16.0.0/24"]},
    )
    assert r_good.status_code == 200
    assert r_good.json()["allowlist"] == ["10.0.0.1", "172.16.0.0/24"]

    # Ingest check containment respects CIDR
    from app.ingest import check_containment
    db = get_db()
    # Add a block for an IP in 172.16.0.0/24
    db.blocked_sources.insert_one({
        "source_ip": "172.16.0.42",
        "kind": "block",
        "expires_at": now() + timedelta(minutes=10),
    })

    # Even though blocked_sources has 172.16.0.42, allowlist takes precedence!
    action, detail = check_containment("172.16.0.42")
    assert action == "allowed"
    assert detail is None


# --- BUG-022: Rate limit window counter (RATE_LIMIT_PER_10S) ---

def test_rate_limit_counter_per_10s():
    from app.ingest import check_containment
    db = get_db()
    source_ip = "192.0.2.77"

    # Insert rate_limit block
    db.blocked_sources.insert_one({
        "source_ip": source_ip,
        "kind": "rate_limit",
        "expires_at": now() + timedelta(minutes=5),
    })

    # Under limit (0 requests in detection_windows): allowed
    action, detail = check_containment(source_ip)
    assert action == "allowed"

    # Add 9 requests in window
    current_sec = int(now().timestamp())
    db.detection_windows.insert_one({
        "_id": f"{source_ip}|request_rate|{current_sec}",
        "source_ip": source_ip,
        "category": "request_rate",
        "bucket": current_sec,
        "count": 9,
    })
    action, detail = check_containment(source_ip)
    assert action == "allowed"

    # Add 1 more (total 10 >= RATE_LIMIT_PER_10S): now rate_limited!
    db.detection_windows.update_one(
        {"_id": f"{source_ip}|request_rate|{current_sec}"},
        {"$inc": {"count": 1}},
    )
    action_rl, detail_rl = check_containment(source_ip)
    assert action_rl == "rate_limited"
    assert detail_rl == {"retry_after": 10}


# --- BUG-009: Containment action state, approval 409, expiration, incident validation ---

def test_containment_action_lifecycle_and_validation():
    admin_headers = helper_setup_admin("admin_resp")
    db = get_db()

    # 1. Proposal validation: non-existent incident -> 404
    r_bad_inc = client.post(
        "/api/response/actions",
        headers=admin_headers,
        json={"incident_id": "INC-NON-EXISTENT", "source_ip": "198.51.100.5"},
    )
    assert r_bad_inc.status_code == 404

    # Create real incident
    inc_time = now()
    db.incidents.insert_one({
        "incident_id": "INC-P4-001",
        "source_ip": "198.51.100.5",
        "status": "investigating",
        "risk_score": 88,
        "created_at": inc_time,
    })

    # 2. Source IP mismatch -> 400
    r_mismatch = client.post(
        "/api/response/actions",
        headers=admin_headers,
        json={"incident_id": "INC-P4-001", "source_ip": "198.51.100.99"},
    )
    assert r_mismatch.status_code == 400

    # 3. Valid proposal: uses real risk score 88 and sets created_at
    r_prop = client.post(
        "/api/response/actions",
        headers=admin_headers,
        json={"incident_id": "INC-P4-001", "source_ip": "198.51.100.5"},
    )
    assert r_prop.status_code == 200
    action = r_prop.json()
    action_id = action["action_id"]
    assert "88" in action["reason"]
    assert "created_at" in action

    # 4. Reject the action
    r_rej = client.post(
        f"/api/response/actions/{action_id}/reject",
        headers=admin_headers,
        json={"reason": "Testing rejection"},
    )
    assert r_rej.status_code == 200
    assert r_rej.json()["state"] == "rejected"

    # 5. Approving a rejected action returns 409 (action_not_proposed)
    r_app_rej = client.post(
        f"/api/response/actions/{action_id}/approve",
        headers=admin_headers,
    )
    assert r_app_rej.status_code == 409
    assert r_app_rej.json()["detail"] == "action_not_proposed"


def test_action_expiration_and_new_proposal():
    t0 = datetime(2026, 10, 21, 12, 0, 0, tzinfo=timezone.utc)
    set_clock(t0)

    admin_headers = helper_setup_admin("admin_exp")
    db = get_db()
    source_ip = "198.51.100.12"

    db.incidents.insert_one({
        "incident_id": "INC-EXP-01",
        "source_ip": source_ip,
        "status": "open",
        "risk_score": 70,
        "created_at": t0,
    })

    # Propose and approve action
    r_prop = client.post(
        "/api/response/actions",
        headers=admin_headers,
        json={"incident_id": "INC-EXP-01", "source_ip": source_ip},
    )
    assert r_prop.status_code == 200
    action_id = r_prop.json()["action_id"]

    r_app = client.post(f"/api/response/actions/{action_id}/approve", headers=admin_headers)
    assert r_app.status_code == 200
    assert r_app.json()["state"] == "applied"

    # Incident moved to contained
    inc = db.incidents.find_one({"incident_id": "INC-EXP-01"})
    assert inc["status"] == "contained"

    # While block is active, proposing returns the existing applied action
    r_dup = client.post(
        "/api/response/actions",
        headers=admin_headers,
        json={"incident_id": "INC-EXP-01", "source_ip": source_ip},
    )
    assert r_dup.status_code == 200
    assert r_dup.json()["action_id"] == action_id

    # Advance clock past TTL (default 300s)
    set_clock(t0 + timedelta(seconds=301))

    # Listing actions expires stale action
    r_list = client.get("/api/response/actions", headers=admin_headers)
    assert r_list.status_code == 200
    actions = r_list.json()["actions"]
    stale_act = next(a for a in actions if a["action_id"] == action_id)
    assert stale_act["state"] == "expired"

    # Block is removed from blocked_sources
    assert db.blocked_sources.count_documents({"source_ip": source_ip}) == 0

    # New proposal is now possible!
    # Update incident status back to open so proposal is accepted
    db.incidents.update_one({"incident_id": "INC-EXP-01"}, {"$set": {"status": "open"}})
    r_new_prop = client.post(
        "/api/response/actions",
        headers=admin_headers,
        json={"incident_id": "INC-EXP-01", "source_ip": source_ip},
    )
    assert r_new_prop.status_code == 200
    assert r_new_prop.json()["action_id"] != action_id
    assert r_new_prop.json()["state"] == "proposed"


# --- BUG-008: Run-scoped clear, multi-run preservation, kill switch preservation ---

def test_run_scoped_clear_preserves_other_runs():
    admin_headers = helper_setup_admin("admin_clr")
    db = get_db()

    run_a = "run-alpha-1111"
    run_b = "run-bravo-2222"

    # Insert two runs
    db.lab_runs.insert_one({"run_id": run_a, "source_ip": "10.1.1.1", "state": "completed"})
    db.lab_runs.insert_one({"run_id": run_b, "source_ip": "10.2.2.2", "state": "completed"})

    # Incident exclusive to run A
    db.incidents.insert_one({"incident_id": "INC-EXCLUSIVE-A", "run_ids": [run_a], "status": "open"})
    db.incident_logs.insert_one({"incident_id": "INC-EXCLUSIVE-A", "events": []})
    db.alerts.insert_one({"alert_id": "ALT-A1", "incident_id": "INC-EXCLUSIVE-A"})
    db.events.insert_one({"_id": "ev-a1", "run_id": run_a, "incident_id": "INC-EXCLUSIVE-A"})

    # Incident exclusive to run B
    db.incidents.insert_one({"incident_id": "INC-EXCLUSIVE-B", "run_ids": [run_b], "status": "open"})
    db.incident_logs.insert_one({"incident_id": "INC-EXCLUSIVE-B", "events": []})
    db.alerts.insert_one({"alert_id": "ALT-B1", "incident_id": "INC-EXCLUSIVE-B"})
    db.events.insert_one({"_id": "ev-b1", "run_id": run_b, "incident_id": "INC-EXCLUSIVE-B"})

    # Incident shared between run A and run B (multi-run)
    db.incidents.insert_one({"incident_id": "INC-SHARED-AB", "run_ids": [run_a, run_b], "status": "open"})
    db.incident_logs.insert_one({"incident_id": "INC-SHARED-AB", "events": []})
    db.alerts.insert_one({"alert_id": "ALT-SHARED-1", "incident_id": "INC-SHARED-AB"})
    db.events.insert_one({"_id": "ev-shared-a", "run_id": run_a, "incident_id": "INC-SHARED-AB"})
    db.events.insert_one({"_id": "ev-shared-b", "run_id": run_b, "incident_id": "INC-SHARED-AB"})

    # Preview clear for run A
    r_prev = client.post(
        "/api/lab-control/clear/preview",
        headers=admin_headers,
        json={"scope": f"run:{run_a}"},
    )
    assert r_prev.status_code == 200
    prev_data = r_prev.json()
    assert prev_data["counts"]["incidents"] == 1  # Only exclusive incident counted
    assert "INC-SHARED-AB" in prev_data["retained_multi_run_incidents"]

    # Clear run A
    r_clear = client.post(
        "/api/lab-control/clear",
        headers=admin_headers,
        json={"confirm": "CLEAR", "scope": f"run:{run_a}"},
    )
    assert r_clear.status_code == 200
    clear_data = r_clear.json()
    assert clear_data["verified_zero"] is True
    assert "INC-SHARED-AB" in clear_data["retained_multi_run_incidents"]

    # Run A exclusive artifacts deleted
    assert db.events.count_documents({"run_id": run_a}) == 0
    assert db.lab_runs.count_documents({"run_id": run_a}) == 0
    assert db.incidents.count_documents({"incident_id": "INC-EXCLUSIVE-A"}) == 0
    assert db.alerts.count_documents({"incident_id": "INC-EXCLUSIVE-A"}) == 0
    assert db.incident_logs.count_documents({"incident_id": "INC-EXCLUSIVE-A"}) == 0

    # Run B artifacts completely INTACT
    assert db.lab_runs.count_documents({"run_id": run_b}) == 1
    assert db.events.count_documents({"run_id": run_b}) == 2  # ev-b1 and ev-shared-b
    assert db.incidents.count_documents({"incident_id": "INC-EXCLUSIVE-B"}) == 1
    assert db.alerts.count_documents({"incident_id": "INC-EXCLUSIVE-B"}) == 1
    assert db.incident_logs.count_documents({"incident_id": "INC-EXCLUSIVE-B"}) == 1

    # Shared incident was retained and run_a removed from run_ids
    shared_inc = db.incidents.find_one({"incident_id": "INC-SHARED-AB"})
    assert shared_inc is not None
    assert run_a not in shared_inc["run_ids"]
    assert run_b in shared_inc["run_ids"]
    assert db.alerts.count_documents({"incident_id": "INC-SHARED-AB"}) == 1


def test_kill_switch_stays_off_after_clear():
    admin_headers = helper_setup_admin("admin_ks")
    db = get_db()

    # Admin stops lab (kill switch engaged)
    r_stop = client.post("/api/lab-control/stop", headers=admin_headers)
    assert r_stop.status_code == 200
    lab_doc = db.settings.find_one({"_id": "lab"})
    assert lab_doc["lab_enabled"] is False

    # Execute clear scope all
    r_clear = client.post(
        "/api/lab-control/clear",
        headers=admin_headers,
        json={"confirm": "CLEAR", "scope": "all"},
    )
    assert r_clear.status_code == 200

    # Lab must remain DISABLED because it was disabled before clear!
    lab_after = db.settings.find_one({"_id": "lab"})
    assert lab_after["lab_enabled"] is False
