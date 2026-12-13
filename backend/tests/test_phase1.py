# Phase 1 Test Suite per SPEC §6, §7, §10, §15, §18
import os
os.environ["MONGODB_DATABASE"] = "sentinel_x_test"

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.database import get_db, init_db, close_db
from app.config import settings
from app.scenarios import SCENARIOS

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_db():
    init_db()
    db = get_db()
    # Reset settings and clean collections
    for col in ["events", "detection_windows", "alerts", "incidents", "lab_runs", "blocked_sources", "acknowledgements"]:
        db[col].delete_many({})
    db.settings.update_one(
        {"_id": "lab"},
        {"$set": {"lab_enabled": True, "reset_in_progress": False, "generation": 1, "allowlist": []}},
        upsert=True,
    )
    yield
    for col in ["events", "detection_windows", "alerts", "incidents", "lab_runs", "blocked_sources", "acknowledgements"]:
        db[col].delete_many({})
    close_db()


# --- 1. Gate limits & CORS headers on errors ---

def test_gate_limits_and_cors():
    # Path > 200 chars -> 400 with CORS headers
    long_path = "/lab/" + "a" * 205
    r = client.get(long_path, headers={"Origin": "http://127.0.0.1:9000"})
    assert r.status_code == 400
    assert r.json() == {"error": "header_or_path_too_large"}
    assert r.headers.get("access-control-allow-origin") == "http://127.0.0.1:9000"

    # Header value > 512 chars -> 400 with CORS headers
    r = client.get("/lab/ping", headers={"Origin": "http://127.0.0.1:9000", "X-Custom": "b" * 520})
    assert r.status_code == 400
    assert r.json() == {"error": "header_or_path_too_large"}
    assert r.headers.get("access-control-allow-origin") == "http://127.0.0.1:9000"

    # Body > 16384 bytes -> 413 with CORS headers
    large_body = "x" * (settings.LAB_MAX_PAYLOAD_BYTES + 100)
    r = client.post(
        "/lab/login",
        content=large_body,
        headers={"Origin": "http://127.0.0.1:9000", "Content-Type": "application/json"},
    )
    assert r.status_code == 413
    assert r.json() == {"error": "payload_too_large"}
    assert r.headers.get("access-control-allow-origin") == "http://127.0.0.1:9000"


# --- 2. Kill switch & Whoami exemption ---

def test_kill_switch_and_whoami_exemption():
    db = get_db()
    db.settings.update_one({"_id": "lab"}, {"$set": {"lab_enabled": False}})

    # /lab/ping must return 503 with CORS header
    r = client.get("/lab/ping", headers={"Origin": "http://127.0.0.1:9000"})
    assert r.status_code == 503
    assert r.json() == {"error": "lab_disabled"}
    assert r.headers.get("access-control-allow-origin") == "http://127.0.0.1:9000"

    # /lab/whoami and /lab/health must be exempt
    r_whoami = client.get("/lab/whoami")
    assert r_whoami.status_code == 200
    data = r_whoami.json()
    assert data["lab_enabled"] is False

    r_health = client.get("/lab/health")
    assert r_health.status_code == 200


# --- 3. Source IP resolution & Trusted Proxies ---

def test_source_ip_resolution(monkeypatch):
    # Without trusted proxy: X-Forwarded-For is ignored
    r = client.get("/lab/whoami", headers={"X-Forwarded-For": "203.0.113.195"})
    assert r.status_code == 200
    assert r.json()["source_ip"] == "testclient"

    # With trusted proxy
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", "testclient,127.0.0.1")
    r2 = client.get("/lab/whoami", headers={"X-Forwarded-For": "203.0.113.195"})
    assert r2.status_code == 200
    assert r2.json()["source_ip"] == "203.0.113.195"


# --- 4. Fingerprint grouping and count accuracy ---

def test_fingerprint_grouping_and_counts():
    for _ in range(20):
        r = client.get("/lab/ping")
        assert r.status_code == 200
        assert "X-Lab-Event" in r.headers

    db = get_db()
    events = list(db.events.find())
    assert len(events) == 1  # exactly one event group
    ev = events[0]
    assert ev["occurrence_count"] == 20
    assert len(ev["samples"]) == settings.EVENT_SAMPLE_LIMIT  # bounded to 10
    assert ev["endpoint"] == "/lab/ping"


# --- 5. Detection rules threshold -1, 0, +1 ---

def test_det_auth_threshold():
    db = get_db()
    # 4 failed logins: threshold - 1 -> no alert
    for i in range(4):
        r = client.post("/lab/login", json={"username": f"user_{i}", "password": "bad"})
        assert r.status_code == 401

    assert db.alerts.count_documents({"rule_id": "DET-AUTH"}) == 0

    # 5th failed login: threshold -> 1 alert
    r = client.post("/lab/login", json={"username": "user_4", "password": "bad"})
    assert r.status_code == 401
    assert db.alerts.count_documents({"rule_id": "DET-AUTH"}) == 1
    alert = db.alerts.find_one({"rule_id": "DET-AUTH"})
    assert alert["occurrence_count"] == 1

    # 6th failed login: threshold + 1 -> alert updated, not duplicated
    r = client.post("/lab/login", json={"username": "user_5", "password": "bad"})
    assert r.status_code == 401
    assert db.alerts.count_documents({"rule_id": "DET-AUTH"}) == 1
    alert_after = db.alerts.find_one({"rule_id": "DET-AUTH"})
    assert alert_after["occurrence_count"] == 2


def test_det_recon_threshold():
    db = get_db()
    paths = ["/lab/wp-login.php", "/lab/phpmyadmin", "/lab/server-status", "/lab/console"]
    for p in paths:
        client.get(p)
    assert db.alerts.count_documents({"rule_id": "DET-RECON"}) == 0

    # 5th distinct decoy path -> DET-RECON fires
    client.get("/lab/debug")
    assert db.alerts.count_documents({"rule_id": "DET-RECON"}) == 1


def test_det_recon_sensitive_threshold():
    db = get_db()
    # 2 sensitive paths -> no alert
    client.get("/lab/.env")
    client.get("/lab/.git/config")
    assert db.alerts.count_documents({"rule_id": "DET-RECON"}) == 0

    # 3rd sensitive path -> DET-RECON fires
    client.get("/lab/backup")
    assert db.alerts.count_documents({"rule_id": "DET-RECON"}) == 1


def test_det_inj():
    db = get_db()
    # Safe query -> no alert
    client.get("/lab/search?q=normal+product")
    assert db.alerts.count_documents({"rule_id": "DET-INJ"}) == 0

    # Inert marker query -> DET-INJ fires
    client.get("/lab/search?q=SXLAB-SQLI-TEST-7f3a' OR '1'='1")
    assert db.alerts.count_documents({"rule_id": "DET-INJ"}) == 1


def test_det_rate_threshold():
    db = get_db()
    # 39 pings -> no alert
    for _ in range(39):
        client.get("/lab/ping")
    assert db.alerts.count_documents({"rule_id": "DET-RATE"}) == 0

    # 40th ping -> DET-RATE fires
    client.get("/lab/ping")
    assert db.alerts.count_documents({"rule_id": "DET-RATE"}) == 1


def test_det_ua():
    db = get_db()
    # Normal request -> no alert
    client.get("/lab/ping")
    assert db.alerts.count_documents({"rule_id": "DET-UA"}) == 0

    # Request with simulated scanner UA -> DET-UA fires
    client.get("/lab/ping", headers={"X-Lab-Simulated-UA": "sqlmap/1.7#stable"})
    assert db.alerts.count_documents({"rule_id": "DET-UA"}) == 1


def test_det_api_threshold():
    db = get_db()
    # 7 distinct IDs -> no alert
    for i in range(1, 8):
        client.get(f"/lab/api/items/{i}")
    assert db.alerts.count_documents({"rule_id": "DET-API"}) == 0

    # 8th distinct ID (and total count >= 8)
    for i in range(8, 11):
        client.get(f"/lab/api/items/{i}")
    assert db.alerts.count_documents({"rule_id": "DET-API"}) == 1


def test_det_multi_campaign():
    db = get_db()
    # Category 1: auth
    for i in range(5):
        client.post("/lab/login", json={"username": f"admin_{i}", "password": "bad"})
    assert db.alerts.count_documents({"rule_id": "DET-AUTH"}) == 1
    assert db.alerts.count_documents({"rule_id": "DET-MULTI"}) == 0

    # Category 2: injection -> triggers DET-INJ and then DET-MULTI
    client.get("/lab/search?q=SXLAB-SQLI-TEST-7f3a' OR '1'='1")
    assert db.alerts.count_documents({"rule_id": "DET-INJ"}) == 1
    # Next request sees incident already has 2 categories -> DET-MULTI fires
    client.get("/lab/ping")
    assert db.alerts.count_documents({"rule_id": "DET-MULTI"}) == 1


# --- 6. REDLAB Run Lifecycle & Guards ---

def test_run_acknowledgement_gate():
    # Attempting to start run before acknowledgement -> 428
    r = client.post("/redlab/api/runs", json={"scenario_id": "auth-burst"})
    assert r.status_code == 428
    assert r.json()["detail"] == "terms_acknowledgement_required"

    # Acknowledge terms
    r_ack = client.post("/redlab/api/acknowledge", json={"version": "1.0", "accepted": True})
    assert r_ack.status_code == 200

    # Now run creation succeeds
    r_run = client.post("/redlab/api/runs", json={"scenario_id": "auth-burst"})
    assert r_run.status_code == 200
    data = r_run.json()
    assert "run_id" in data
    assert data["state"] == "ready"


def test_duplicate_active_run_rejection():
    client.post("/redlab/api/acknowledge", json={"version": "1.0", "accepted": True})
    r1 = client.post("/redlab/api/runs", json={"scenario_id": "auth-burst"})
    assert r1.status_code == 200

    # Second active run from same source -> 409
    r2 = client.post("/redlab/api/runs", json={"scenario_id": "recon-probe"})
    assert r2.status_code == 409
    assert r2.json()["detail"] == "active_run_exists"


def test_run_budget_and_cancellation():
    client.post("/redlab/api/acknowledge", json={"version": "1.0", "accepted": True})
    r = client.post("/redlab/api/runs", json={"scenario_id": "injection-cmd"})
    assert r.status_code == 200
    run_id = r.json()["run_id"]

    # First request works
    r_ping1 = client.get("/lab/ping", headers={"X-Lab-Run-Id": run_id})
    assert r_ping1.status_code == 200

    # Cancel run
    r_cancel = client.post(f"/redlab/api/runs/{run_id}/cancel")
    assert r_cancel.status_code == 200

    # Subsequent request gets 409 run_cancelled
    r_ping2 = client.get("/lab/ping", headers={"X-Lab-Run-Id": run_id})
    assert r_ping2.status_code == 409
    assert r_ping2.json() == {"error": "run_cancelled"}


# --- 7. Security: Passwords never stored ---

def test_passwords_never_stored():
    secret_pass = "SUPER_SECRET_PASSWORD_12345"
    client.post("/lab/login", json={"username": "alice", "password": secret_pass})

    db = get_db()
    for col_name in db.list_collection_names():
        docs = list(db[col_name].find())
        docs_str = str(docs)
        assert secret_pass not in docs_str


# --- 8. Scenario Alignment Test (All 16 Scenarios) ---

@pytest.mark.parametrize("sc", SCENARIOS, ids=[s["id"] for s in SCENARIOS])
def test_scenario_alignment(sc):
    """Execute scenario plan through client, verify exactly expected rules fire."""
    db = get_db()
    # Clean alerts and windows for this test
    db.alerts.delete_many({})
    db.detection_windows.delete_many({})
    db.events.delete_many({})
    db.incidents.delete_many({})

    # Acknowledge
    client.post("/redlab/api/acknowledge", json={"version": "1.0", "accepted": True})

    # Execute plan stages
    for stage in sc["plan"]:
        method = stage["method"]
        count = stage.get("count", 1)
        headers = stage.get("headers", {})

        if "paths" in stage:
            for p in stage["paths"]:
                if method == "GET":
                    client.get(p, headers=headers)
                elif method == "POST":
                    client.post(p, headers=headers)
        elif "path_template" in stage:
            for idx in range(1, count + 1):
                p = stage["path_template"].replace("{id}", str(idx))
                client.get(p, headers=headers)
        else:
            p = stage.get("path", "/lab/ping")
            for i in range(1, count + 1):
                if method == "POST":
                    body = {}
                    if "body_template" in stage:
                        for k, v in stage["body_template"].items():
                            body[k] = v.replace("{i}", str(i)) if isinstance(v, str) else v
                    client.post(p, json=body, headers=headers)
                else:
                    client.get(p, headers=headers)

    # Inspect fired alerts
    fired_alerts = list(db.alerts.find())
    fired_rules = sorted(list({a["rule_id"] for a in fired_alerts}))
    expected_rules = sorted(sc["expected_rules"])

    assert fired_rules == expected_rules, f"Scenario '{sc['id']}' failed: expected {expected_rules}, got {fired_rules}"
