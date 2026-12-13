# Phase 2 Test Suite per SPEC §5, §8, §9, §10, §11, §12, §13, §14, §17, §18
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


def helper_setup_admin(username="admin_soc", password="SuperSecretPassword123!"):
    r = client.post(
        "/api/auth/setup",
        json={
            "username": username,
            "password": password,
            "accept_terms": True,
            "terms_version": "1.0",
        },
    )
    assert r.status_code == 200
    data = r.json()
    csrf_token = data["csrf_token"]
    cookie = r.cookies.get("sx_session")
    return csrf_token, cookie


# --- 1. First-Run Setup & Atomic Check ---

def test_auth_setup_atomic():
    # Initial state
    r = client.get("/api/auth/state")
    assert r.status_code == 200
    assert r.json() == {"setup_complete": False}

    # Setup without terms acceptance -> 400
    r = client.post(
        "/api/auth/setup",
        json={"username": "admin1", "password": "Password123456!", "accept_terms": False},
    )
    assert r.status_code == 400
    assert r.json()["detail"] == "terms_acceptance_required"

    # Setup with short password (<12 chars) -> 400
    r = client.post(
        "/api/auth/setup",
        json={"username": "admin1", "password": "Short123", "accept_terms": True},
    )
    assert r.status_code == 400
    assert r.json()["detail"] == "password_minimum_12_chars_required"

    # Valid setup -> 200
    csrf_token, cookie = helper_setup_admin("admin1", "StrongMasterPassword123!")
    assert csrf_token is not None
    assert cookie is not None

    # State now complete
    r = client.get("/api/auth/state")
    assert r.json() == {"setup_complete": True}

    # Verify seeded asset
    db = get_db()
    asset = db.assets.find_one({"asset_id": "asset-lab-decoy"})
    assert asset is not None
    assert asset["criticality"] == "medium"
    assert asset["created_by"] == "setup"

    # Second setup attempt -> 409
    r = client.post(
        "/api/auth/setup",
        json={"username": "admin2", "password": "AnotherPassword123!", "accept_terms": True},
    )
    assert r.status_code == 409
    assert r.json()["detail"] == "setup_already_completed"


# --- 2. Login, Logout, and Locked Out ---

def test_auth_login_logout_and_lockout():
    helper_setup_admin("sec_admin", "MasterKey123456!")

    # Login bad password
    r = client.post(
        "/api/auth/login",
        json={"username": "sec_admin", "password": "WrongPassword!"},
    )
    assert r.status_code == 401

    # Login good password
    r = client.post(
        "/api/auth/login",
        json={"username": "sec_admin", "password": "MasterKey123456!"},
    )
    assert r.status_code == 200
    data = r.json()
    assert data["user"]["username"] == "sec_admin"
    assert data["user"]["role"] == "admin"
    csrf_token = data["csrf_token"]
    cookie = r.cookies.get("sx_session")

    # Access /api/auth/me
    r = client.get("/api/auth/me", cookies={"sx_session": cookie})
    assert r.status_code == 200
    assert r.json()["user"]["username"] == "sec_admin"
    assert r.json()["csrf_token"] == csrf_token

    # Logout
    r = client.post("/api/auth/logout", cookies={"sx_session": cookie})
    assert r.status_code == 200
    assert r.json() == {"status": "logged_out"}

    # /api/auth/me now 401
    r = client.get("/api/auth/me", cookies={"sx_session": cookie})
    assert r.status_code == 401

    # Throttling test: 5 failed attempts triggers 429
    for _ in range(5):
        client.post("/api/auth/login", json={"username": "sec_admin", "password": "BadPassword123!"})

    r = client.post("/api/auth/login", json={"username": "sec_admin", "password": "BadPassword123!"})
    assert r.status_code == 429
    assert r.json()["detail"] == "too_many_login_attempts"


# --- 3. Session Expiry (Idle & Absolute) with Frozen Clock ---

def test_session_idle_and_absolute_expiry():
    start_time = datetime(2026, 10, 18, 12, 0, 0, tzinfo=timezone.utc)
    set_clock(start_time)
    csrf, cookie = helper_setup_admin("expiry_admin", "ExpiryPassword123!")

    # Valid request at start
    r = client.get("/api/auth/me", cookies={"sx_session": cookie})
    assert r.status_code == 200

    # Advance clock by 31 minutes (exceeds idle expiry of 30 mins)
    set_clock(start_time + timedelta(minutes=31))
    r = client.get("/api/auth/me", cookies={"sx_session": cookie})
    assert r.status_code == 401
    assert r.json()["detail"] == "session_expired_idle"

    # New login for absolute expiry test
    r = client.post("/api/auth/login", json={"username": "expiry_admin", "password": "ExpiryPassword123!"})
    new_cookie = r.cookies.get("sx_session")
    new_start = start_time + timedelta(minutes=32)
    set_clock(new_start)

    # Touch session every 20 minutes to avoid 30-min idle expiry, up to 8 hours
    # 8 hours = 24 steps of 20 minutes
    for step in range(1, 24):
        set_clock(new_start + timedelta(minutes=20 * step))
        r = client.get("/api/auth/me", cookies={"sx_session": new_cookie})
        assert r.status_code == 200

    # At 8 hours and 1 minute, absolute expiry triggers (SESSION_ABSOLUTE_HOURS = 8)
    set_clock(new_start + timedelta(hours=8, minutes=1))
    r = client.get("/api/auth/me", cookies={"sx_session": new_cookie})
    assert r.status_code == 401
    assert r.json()["detail"] == "session_expired_absolute"


# --- 4. CSRF Header Validation ---

def test_csrf_header_protection():
    csrf, cookie = helper_setup_admin("csrf_admin", "CsrfSecretPassword123!")

    # Attempt state-changing POST without CSRF header -> 403
    r = client.post(
        "/api/assets",
        json={"name": "Test Server", "address": "10.0.0.1", "criticality": "high"},
        cookies={"sx_session": cookie},
    )
    assert r.status_code == 403
    assert r.json()["detail"] == "csrf_token_invalid"

    # Attempt with wrong CSRF header -> 403
    r = client.post(
        "/api/assets",
        json={"name": "Test Server", "address": "10.0.0.1", "criticality": "high"},
        cookies={"sx_session": cookie},
        headers={"X-CSRF-Token": "invalid_token_123"},
    )
    assert r.status_code == 403
    assert r.json()["detail"] == "csrf_token_invalid"

    # With valid CSRF header -> 200
    r = client.post(
        "/api/assets",
        json={"name": "Test Server", "address": "10.0.0.1", "criticality": "high"},
        cookies={"sx_session": cookie},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 200
    assert r.json()["name"] == "Test Server"


# --- 5. RBAC: Analyst vs Admin Roles ---

def test_rbac_analyst_vs_admin():
    admin_csrf, admin_cookie = helper_setup_admin("rbac_admin", "AdminPassword123!")

    # Admin creates analyst user
    r = client.post(
        "/api/users",
        json={"username": "tier1_analyst", "password": "AnalystPassword123!", "role": "analyst"},
        cookies={"sx_session": admin_cookie},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r.status_code == 200
    assert r.json()["role"] == "analyst"

    # Login as analyst
    r = client.post("/api/auth/login", json={"username": "tier1_analyst", "password": "AnalystPassword123!"})
    analyst_cookie = r.cookies.get("sx_session")
    analyst_csrf = r.json()["csrf_token"]

    # Analyst can read dashboard, events, alerts, incidents
    r = client.get("/api/dashboard", cookies={"sx_session": analyst_cookie})
    assert r.status_code == 200

    r = client.get("/api/events", cookies={"sx_session": analyst_cookie})
    assert r.status_code == 200

    r = client.get("/api/alerts", cookies={"sx_session": analyst_cookie})
    assert r.status_code == 200

    r = client.get("/api/incidents", cookies={"sx_session": analyst_cookie})
    assert r.status_code == 200

    # Analyst cannot list users (SPEC §11: admin only) -> 403
    r = client.get("/api/users", cookies={"sx_session": analyst_cookie})
    assert r.status_code == 403
    assert r.json()["detail"] == "forbidden_insufficient_privileges"

    # Analyst cannot create assets -> 403
    r = client.post(
        "/api/assets",
        json={"name": "Honeypot", "address": "192.168.1.50"},
        cookies={"sx_session": analyst_cookie},
        headers={"X-CSRF-Token": analyst_csrf},
    )
    assert r.status_code == 403

    # Analyst cannot execute Clear/Reset -> 403
    r = client.post(
        "/api/lab-control/clear",
        json={"confirm": "CLEAR", "scope": "all"},
        cookies={"sx_session": analyst_cookie},
        headers={"X-CSRF-Token": analyst_csrf},
    )
    assert r.status_code == 403


# --- 6. Telemetry Ingestion, Alerts, and Incident Lifecycle ---

def test_telemetry_alerts_and_incident_lifecycle():
    admin_csrf, admin_cookie = helper_setup_admin("soc_lead", "SuperPassphrase123!")

    # Fire 6 failed logins to trigger DET-AUTH (threshold: 5)
    for i in range(6):
        client.post(
            "/lab/login",
            json={"username": f"user_{i}", "password": "invalid_password_marker"},
        )

    # Check alerts via admin API
    r = client.get("/api/alerts", cookies={"sx_session": admin_cookie})
    assert r.status_code == 200
    alerts = r.json()["alerts"]
    assert len(alerts) >= 1
    auth_alert = next((a for a in alerts if a["rule_id"] == "DET-AUTH"), None)
    assert auth_alert is not None
    assert auth_alert["severity"] == "high"
    assert auth_alert["occurrence_count"] >= 1

    # Acknowledge alert via PATCH /api/alerts/{id}
    r = client.patch(
        f"/api/alerts/{auth_alert['alert_id']}",
        json={"status": "acknowledged"},
        cookies={"sx_session": admin_cookie},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r.status_code == 200
    assert r.json()["status"] == "acknowledged"

    # Check incidents
    r = client.get("/api/incidents", cookies={"sx_session": admin_cookie})
    assert r.status_code == 200
    incidents = r.json()["incidents"]
    assert len(incidents) == 1
    inc = incidents[0]
    incident_id = inc["incident_id"]
    assert inc["severity"] == "high"
    assert "authentication" in inc["categories"]

    # Incident log query
    r = client.get(f"/api/incidents/{incident_id}/log", cookies={"sx_session": admin_cookie})
    assert r.status_code == 200
    log_doc = r.json()
    assert log_doc["incident_id"] == incident_id
    assert "totals" in log_doc
    assert log_doc["totals"]["observed"] >= 6
    assert log_doc["totals"]["alerts"] >= 1

    # Paginated evidence query
    r = client.get(f"/api/incidents/{incident_id}/events?limit=5", cookies={"sx_session": admin_cookie})
    assert r.status_code == 200
    assert len(r.json()["events"]) <= 5
    assert r.json()["total"] >= 1

    # Add note
    r = client.post(
        f"/api/incidents/{incident_id}/notes",
        json={"text": "Confirmed brute-force attempts from local simulated tool."},
        cookies={"sx_session": admin_cookie},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r.status_code == 200

    # Patch incident status to investigating
    r = client.patch(
        f"/api/incidents/{incident_id}",
        json={"status": "investigating", "detail": "Assigned to SOC analyst"},
        cookies={"sx_session": admin_cookie},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r.status_code == 200
    assert r.json()["status"] == "investigating"

    # Generate JSON and Markdown reports
    r_json = client.get(f"/api/incidents/{incident_id}/report?format=json", cookies={"sx_session": admin_cookie})
    assert r_json.status_code == 200
    assert r_json.json()["incident_id"] == incident_id

    r_md = client.get(f"/api/incidents/{incident_id}/report?format=md", cookies={"sx_session": admin_cookie})
    assert r_md.status_code == 200
    assert "text/markdown" in r_md.headers["content-type"]
    assert f"# Incident Report: {incident_id}" in r_md.text


# --- 7. Containment Lifecycle, Verification, and Allowlist ---

def test_containment_verification_and_allowlist():
    admin_csrf, admin_cookie = helper_setup_admin("contain_admin", "ContainAdminPass123!")
    db = get_db()
    db.incidents.insert_one({
        "incident_id": "INC-TEST",
        "source_ip": "testclient",
        "status": "investigating",
        "risk_score": 80,
    })

    # Propose an action for source IP testclient
    r = client.post(
        "/api/response/actions",
        json={"incident_id": "INC-TEST", "source_ip": "testclient", "type": "block_source"},
        cookies={"sx_session": admin_cookie},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r.status_code == 200
    action = r.json()
    action_id = action["action_id"]
    assert action["state"] == "proposed"

    # Approve action
    r = client.post(
        f"/api/response/actions/{action_id}/approve",
        cookies={"sx_session": admin_cookie},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r.status_code == 200
    assert r.json()["state"] == "applied"

    # Next request to /lab/ping must receive 403 Blocked
    r_block = client.get("/lab/ping")
    assert r_block.status_code == 403
    assert r_block.json()["blocked"] is True

    # Action should now be verified with verified_event_id!
    r_act = client.get("/api/response/actions", cookies={"sx_session": admin_cookie})
    updated_act = next(a for a in r_act.json()["actions"] if a["action_id"] == action_id)
    assert updated_act["state"] == "verified"
    assert updated_act["verified_at"] is not None

    # Exemption: /lab/whoami returns 200 even when blocked per SPEC §6 step 1 & §20 pitfall 8
    r_whoami = client.get("/lab/whoami")
    assert r_whoami.status_code == 200
    assert r_whoami.json()["blocked"] is True

    # Extend block
    r_ext = client.post(
        "/api/response/blocks/testclient/extend",
        json={"seconds": 600},
        cookies={"sx_session": admin_cookie},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r_ext.status_code == 200

    # Release block
    r_rel = client.post(
        "/api/response/blocks/testclient/release",
        cookies={"sx_session": admin_cookie},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r_rel.status_code == 200
    assert r_rel.json()["status"] == "released"

    # Next request now succeeds (200)
    r_ok = client.get("/lab/ping")
    assert r_ok.status_code == 200


# --- 8. Scoped Clear and Reset Environment per SPEC §10 ---

def test_scoped_clear_and_reset():
    admin_csrf, admin_cookie = helper_setup_admin("reset_admin", "ResetPassword123!")

    # Generate some activity
    client.post("/lab/login", json={"username": "alice", "password": "pass"})
    client.get("/lab/ping")

    # Preview Clear
    r_prev = client.post(
        "/api/lab-control/clear/preview",
        json={"scope": "all"},
        cookies={"sx_session": admin_cookie},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r_prev.status_code == 200
    assert r_prev.json()["counts"]["events"] >= 1

    # Execute Clear with wrong confirm string -> 400
    r_bad = client.post(
        "/api/lab-control/clear",
        json={"confirm": "clear", "scope": "all"},
        cookies={"sx_session": admin_cookie},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r_bad.status_code == 400

    # Execute Clear correctly
    r_clear = client.post(
        "/api/lab-control/clear",
        json={"confirm": "CLEAR", "scope": "all"},
        cookies={"sx_session": admin_cookie},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r_clear.status_code == 200
    assert r_clear.json()["status"] == "cleared"
    assert r_clear.json()["generation"] == 2

    # Verify audit_logs are preserved per SPEC §10 & §20
    db = get_db()
    audit_count = db.audit_logs.count_documents({})
    assert audit_count >= 1
    users_count = db.users.count_documents({})
    assert users_count == 1

    # Generate more data then execute Reset
    client.get("/lab/ping")
    r_reset = client.post(
        "/api/lab-control/reset",
        json={"confirm": "RESET", "keep_run_history": False},
        cookies={"sx_session": admin_cookie},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r_reset.status_code == 200
    assert r_reset.json()["status"] == "reset"
    assert r_reset.json()["baseline_verified"] is True
    assert r_reset.json()["generation"] == 3


# --- 9. Legal, Rules, and Settings Endpoints ---

def test_legal_rules_and_settings():
    admin_csrf, admin_cookie = helper_setup_admin("legal_admin", "LegalAdminPass123!")

    # Legal public endpoints
    r_terms = client.get("/api/legal/terms")
    assert r_terms.status_code == 200
    assert "Acceptable Use Terms" in r_terms.json()["markdown"]

    r_priv = client.get("/api/legal/privacy")
    assert r_priv.status_code == 200
    assert "Privacy Policy" in r_priv.json()["markdown"]

    # Rules endpoint
    r_rules = client.get("/api/rules", cookies={"sx_session": admin_cookie})
    assert r_rules.status_code == 200
    rule_ids = [r["id"] for r in r_rules.json()["rules"]]
    assert "DET-AUTH" in rule_ids
    assert "DET-MULTI" in rule_ids

    # Settings endpoint
    r_set = client.get("/api/settings", cookies={"sx_session": admin_cookie})
    assert r_set.status_code == 200
    assert r_set.json()["database"]["status"] == "connected"
    assert r_set.json()["lab"]["lab_enabled"] is True


# --- 10. Scripted End-to-End Full Campaign Gate per Phase 2 Gate ---

def test_scripted_e2e_full_campaign_flow():
    """Scripted end-to-end test through HTTP only:

    setup admin, execute full-campaign plan with httpx/TestClient, show alerts,
    one incident with factors, the log document, a proposed action, approve,
    next request gets 403, action becomes verified, audit rows exist,
    Clear preview and Clear, baseline verified, a new run succeeds.
    """
    # 1. Setup admin
    admin_csrf, admin_cookie = helper_setup_admin("root_admin", "GlobalMasterSecret123!")

    # 2. Acknowledge terms on REDLAB
    r_ack = client.post("/redlab/api/acknowledge", json={"version": "1.0", "accepted": True})
    assert r_ack.status_code == 200
    assert r_ack.json()["accepted"] is True

    # 3. Create run for full-campaign
    r_run = client.post(
        "/redlab/api/runs",
        json={"scenario_id": "full-campaign", "params": {}},
    )
    assert r_run.status_code == 200
    run_id = r_run.json()["run_id"]
    headers_base = {
        "X-Lab-Run-Id": run_id,
        "X-Lab-Scenario": "full-campaign",
    }

    # Mark run running
    client.patch(f"/redlab/api/runs/{run_id}", json={"state": "running", "stage": "init"})

    # 4. Execute full campaign stages against /lab/*
    # Stage 1: Recon (8 paths)
    recon_paths = [
        "/lab/wp-login.php",
        "/lab/phpmyadmin",
        "/lab/server-status",
        "/lab/api/v1/users",
        "/lab/console",
        "/lab/.env",
        "/lab/.git/config",
        "/lab/backup",
    ]
    for p in recon_paths:
        client.get(p, headers={**headers_base, "X-Lab-Step": "recon"})

    # Stage 2: Auth (8 failed logins)
    for i in range(8):
        client.post(
            "/lab/login",
            json={"username": f"admin_{i}", "password": "SXLAB-AUTH-TEST-7f3a"},
            headers={**headers_base, "X-Lab-Step": "auth"},
        )

    # Stage 3: Injection (3 marker queries)
    client.get("/lab/search?q=SXLAB-SQLI-TEST-7f3a' OR '1'='1", headers={**headers_base, "X-Lab-Step": "injection"})
    client.get("/lab/search?q=<script>SXLAB-XSS-TEST-7f3a</script>", headers={**headers_base, "X-Lab-Step": "injection"})
    client.get("/lab/search?q=; SXLAB-CMD-TEST-7f3a", headers={**headers_base, "X-Lab-Step": "injection"})

    # Stage 4: UA probes (3 requests)
    for _ in range(3):
        client.get(
            "/lab/ping",
            headers={**headers_base, "X-Lab-Step": "ua", "X-Lab-Simulated-UA": "sqlmap/1.7#stable"},
        )

    # Stage 5: API enumeration (12 distinct item IDs)
    for item_id in range(1, 13):
        client.get(f"/lab/api/items/{item_id}", headers={**headers_base, "X-Lab-Step": "api"})

    # Stage 6: Rate burst (45 requests)
    for _ in range(45):
        client.get("/lab/ping", headers={**headers_base, "X-Lab-Step": "burst"})

    # 5. Show alerts via admin API
    r_alerts = client.get("/api/alerts", cookies={"sx_session": admin_cookie})
    assert r_alerts.status_code == 200
    alerts = r_alerts.json()["alerts"]
    alert_rules = {a["rule_id"] for a in alerts}
    # Multiple rules including DET-MULTI must have fired
    assert "DET-AUTH" in alert_rules
    assert "DET-RECON" in alert_rules
    assert "DET-INJ" in alert_rules
    assert "DET-RATE" in alert_rules
    assert "DET-MULTI" in alert_rules

    # 6. One incident with factors
    r_inc = client.get("/api/incidents", cookies={"sx_session": admin_cookie})
    assert r_inc.status_code == 200
    incidents = r_inc.json()["incidents"]
    assert len(incidents) == 1
    campaign_inc = incidents[0]
    inc_id = campaign_inc["incident_id"]
    assert campaign_inc["severity"] == "critical"
    assert campaign_inc["risk_score"] >= 75
    assert len(campaign_inc["risk_factors"]) >= 3

    # 7. The log document
    r_log = client.get(f"/api/incidents/{inc_id}/log", cookies={"sx_session": admin_cookie})
    assert r_log.status_code == 200
    log_doc = r_log.json()
    assert log_doc["incident_id"] == inc_id
    assert log_doc["totals"]["observed"] >= 70
    assert log_doc["totals"]["alerts"] >= 5

    # 8. Check proposed action (auto proposed when reaching critical)
    r_act = client.get("/api/response/actions", cookies={"sx_session": admin_cookie})
    assert r_act.status_code == 200
    actions = r_act.json()["actions"]
    assert len(actions) >= 1
    proposed_act = actions[0]
    action_id = proposed_act["action_id"]

    # 9. Approve action
    r_appr = client.post(
        f"/api/response/actions/{action_id}/approve",
        cookies={"sx_session": admin_cookie},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r_appr.status_code == 200
    assert r_appr.json()["state"] == "applied"

    # 10. Next request gets 403
    r_blocked = client.get("/lab/ping")
    assert r_blocked.status_code == 403
    assert r_blocked.json()["blocked"] is True

    # 11. Action becomes verified
    r_act_check = client.get("/api/response/actions", cookies={"sx_session": admin_cookie})
    ver_act = next(a for a in r_act_check.json()["actions"] if a["action_id"] == action_id)
    assert ver_act["state"] == "verified"
    assert ver_act["verified_at"] is not None
    assert ver_act["verified_event_id"] is not None

    # 12. Audit rows exist
    r_audit = client.get("/api/audit", cookies={"sx_session": admin_cookie})
    assert r_audit.status_code == 200
    audit_logs = r_audit.json()["logs"]
    actions_in_audit = {a["action"] for a in audit_logs}
    assert "setup" in actions_in_audit
    assert "response_apply" in actions_in_audit

    # 13. Clear preview and Clear
    r_prev = client.post(
        "/api/lab-control/clear/preview",
        json={"scope": "all"},
        cookies={"sx_session": admin_cookie},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r_prev.status_code == 200
    assert r_prev.json()["counts"]["events"] > 0

    r_clear = client.post(
        "/api/lab-control/clear",
        json={"confirm": "CLEAR", "scope": "all"},
        cookies={"sx_session": admin_cookie},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert r_clear.status_code == 200
    assert r_clear.json()["status"] == "cleared"
    assert r_clear.json()["verified_zero"] is True

    # 14. Baseline verified
    db = get_db()
    assert db.events.count_documents({}) == 0
    assert db.alerts.count_documents({}) == 0
    assert db.incidents.count_documents({}) == 0
    assert db.blocked_sources.count_documents({}) == 0

    # 15. A new run succeeds
    r_new_run = client.post(
        "/redlab/api/runs",
        json={"scenario_id": "recon-probe", "params": {}},
    )
    assert r_new_run.status_code == 200
    new_run_id = r_new_run.json()["run_id"]
    client.patch(f"/redlab/api/runs/{new_run_id}", json={"state": "running", "stage": "init"})

    r_probe = client.get("/lab/admin", headers={"X-Lab-Run-Id": new_run_id, "X-Lab-Scenario": "recon-probe"})
    assert r_probe.status_code in (403, 404)
    assert r_probe.headers.get("X-Lab-Event") is not None


# --- Phase 2 Verification Tests (BUG-001, BUG-002, BUG-005, BUG-013, BUG-017, BUG-018, BUG-019, BUG-028) ---

def test_bug_002_incident_creation_only_on_finding():
    db = get_db()
    # 20 pings -> 0 incidents
    for _ in range(20):
        client.get("/lab/ping")
    assert db.incidents.count_documents({}) == 0

    # 3 failed logins (below threshold 5) -> 0 incidents
    for i in range(3):
        client.post("/lab/login", json={"username": f"user_{i}", "password": "wrongpassword"})
    assert db.incidents.count_documents({}) == 0

    # 2 more failed logins (reaches threshold 5) -> 1 incident
    for i in range(3, 5):
        client.post("/lab/login", json={"username": f"user_{i}", "password": "wrongpassword"})
    assert db.incidents.count_documents({}) == 1


def test_bug_013_scenario_params_validation():
    client.post("/redlab/api/acknowledge", json={"version": "1.0", "accepted": True})
    # Non-integer param -> 422
    r_non_int = client.post("/redlab/api/runs", json={"scenario_id": "auth-burst", "params": {"count": "not-an-int"}})
    assert r_non_int.status_code == 422

    # Out of range param (auth-burst count min=5, max=20) -> 422
    r_below = client.post("/redlab/api/runs", json={"scenario_id": "auth-burst", "params": {"count": 2}})
    assert r_below.status_code == 422

    r_above = client.post("/redlab/api/runs", json={"scenario_id": "auth-burst", "params": {"count": 999}})
    assert r_above.status_code == 422


def test_bug_001_and_017_run_lifecycle_and_details():
    client.post("/redlab/api/acknowledge", json={"version": "1.0", "accepted": True})
    r_create = client.post("/redlab/api/runs", json={"scenario_id": "auth-burst", "params": {"count": 8}})
    assert r_create.status_code == 200
    run_id = r_create.json()["run_id"]
    assert len(run_id) >= 16  # BUG-019 longer run id (RUN- + 16 hex chars)

    # Initial transition: ready -> running
    r_running = client.patch(f"/redlab/api/runs/{run_id}", json={"state": "running", "sent": 0})
    assert r_running.status_code == 200

    # Final transition: running -> completed
    r_done = client.patch(f"/redlab/api/runs/{run_id}", json={"state": "completed", "sent": 8, "last_status": 200})
    assert r_done.status_code == 200
    assert r_done.json()["state"] == "completed"
    assert r_done.json()["client_reported"]["sent"] == 8

    # Detail check per BUG-017
    r_detail = client.get(f"/redlab/api/runs/{run_id}")
    assert r_detail.status_code == 200
    detail = r_detail.json()
    assert "expected_rules" in detail
    assert "is_control" in detail
    assert detail["is_control"] is False
    assert "DET-AUTH" in detail["expected_rules"]
    assert "containment_proposed" in detail
    assert "containment_applied" in detail


def test_bug_005_honest_evaluation_control_vs_burst():
    db = get_db()
    client.post("/redlab/api/acknowledge", json={"version": "1.0", "accepted": True})

    # 1. Burst run
    r1 = client.post("/redlab/api/runs", json={"scenario_id": "auth-burst", "params": {"count": 6}})
    assert r1.status_code == 200
    run_id_burst = r1.json()["run_id"]
    client.patch(f"/redlab/api/runs/{run_id_burst}", json={"state": "running"})

    for i in range(6):
        client.post(
            "/lab/login",
            json={"username": f"attacker_{i}", "password": "SXLAB-AUTH-TEST-7f3a"},
            headers={"X-Lab-Run-Id": run_id_burst, "X-Lab-Scenario": "auth-burst"},
        )
    client.patch(f"/redlab/api/runs/{run_id_burst}", json={"state": "completed", "sent": 6})

    detail_burst = client.get(f"/redlab/api/runs/{run_id_burst}").json()
    assert "DET-AUTH" in detail_burst["outcome"]["detection"]["rule_ids"]

    # Clear active/ended state cooldown for testing
    db.lab_runs.delete_many({"run_id": run_id_burst})

    # 2. Negative control run within 60s (recon-below-threshold: 3 requests, no alert)
    r2 = client.post("/redlab/api/runs", json={"scenario_id": "recon-below-threshold", "params": {"count": 3}})
    assert r2.status_code == 200
    run_id_ctrl = r2.json()["run_id"]
    client.patch(f"/redlab/api/runs/{run_id_ctrl}", json={"state": "running"})

    for path in ["/lab/old", "/lab/test", "/lab/console"]:
        client.get(
            path,
            headers={"X-Lab-Run-Id": run_id_ctrl, "X-Lab-Scenario": "recon-below-threshold"},
        )
    client.patch(f"/redlab/api/runs/{run_id_ctrl}", json={"state": "completed", "sent": 3})

    detail_ctrl = client.get(f"/redlab/api/runs/{run_id_ctrl}").json()
    # Control run must NOT inherit alerts from the earlier burst on same source IP
    assert detail_ctrl["outcome"]["detection"]["rule_ids"] == []
    assert detail_ctrl["outcome"]["detection"]["alert_ids"] == []

    # 3. Negative control auth-below-threshold after 60s sliding window
    set_clock(now() + timedelta(seconds=65))
    db.lab_runs.delete_many({"run_id": run_id_ctrl})

    r3 = client.post("/redlab/api/runs", json={"scenario_id": "auth-below-threshold", "params": {"count": 3}})
    assert r3.status_code == 200
    run_id_auth_ctrl = r3.json()["run_id"]
    client.patch(f"/redlab/api/runs/{run_id_auth_ctrl}", json={"state": "running"})

    for i in range(3):
        client.post(
            "/lab/login",
            json={"username": f"normal_{i}", "password": "SXLAB-AUTH-TEST-7f3a"},
            headers={"X-Lab-Run-Id": run_id_auth_ctrl, "X-Lab-Scenario": "auth-below-threshold"},
        )
    client.patch(f"/redlab/api/runs/{run_id_auth_ctrl}", json={"state": "completed", "sent": 3})

    detail_auth_ctrl = client.get(f"/redlab/api/runs/{run_id_auth_ctrl}").json()
    assert detail_auth_ctrl["outcome"]["detection"]["rule_ids"] == []
    assert detail_auth_ctrl["outcome"]["detection"]["alert_ids"] == []


def test_bug_019_run_ownership_and_state_guards():
    client.post("/redlab/api/acknowledge", json={"version": "1.0", "accepted": True})
    r = client.post("/redlab/api/runs", json={"scenario_id": "recon-probe", "params": {}})
    run_id = r.json()["run_id"]

    # Invalid state transition: ready -> completed (must transition to running first)
    r_bad = client.patch(f"/redlab/api/runs/{run_id}", json={"state": "completed"})
    assert r_bad.status_code == 400

    # Valid transition to completed
    client.patch(f"/redlab/api/runs/{run_id}", json={"state": "running"})
    client.patch(f"/redlab/api/runs/{run_id}", json={"state": "completed"})

    # Cancel on finished run never overwrites completed state
    r_cancel = client.post(f"/redlab/api/runs/{run_id}/cancel")
    assert r_cancel.status_code == 200
    assert r_cancel.json()["status"] == "completed"

    detail = client.get(f"/redlab/api/runs/{run_id}").json()
    assert detail["state"] == "completed"


def test_bug_018_terms_versioning():
    db = get_db()
    # If version in DB does not match terms.md version (or not accepted) -> 428
    db.acknowledgements.delete_many({})
    db.acknowledgements.insert_one({"source_ip": "testclient", "version": "0.9", "accepted": True})

    r = client.post("/redlab/api/runs", json={"scenario_id": "auth-burst"})
    assert r.status_code == 428


def test_bug_028_concurrent_open_incident_creation():
    import concurrent.futures
    from app.incidents import get_or_create_open_incident

    # Concurrent calls to get_or_create_open_incident from multiple threads
    ip = "192.168.100.50"
    db = get_db()
    db.incidents.delete_many({"source_ip": ip})

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(lambda _: get_or_create_open_incident(ip), range(8)))

    # All returned incident IDs must be identical, exactly 1 incident created
    incident_ids = {r["incident_id"] for r in results}
    assert len(incident_ids) == 1
    assert db.incidents.count_documents({"source_ip": ip}) == 1


