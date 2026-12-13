# End-to-End Demonstration and Regression Test per Phase 7 / SPEC §10, §14, §15
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.database import get_db, init_db
from app.config import settings

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_db(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", "127.0.0.1,testclient")
    init_db()
    db = get_db()
    collections = [
        "users",
        "sessions",
        "incidents",
        "incident_logs",
        "alerts",
        "events",
        "assets",
        "lab_runs",
        "response_actions",
        "blocked_sources",
        "audit_logs",
        "threat_indicators",
    ]
    for c in collections:
        db[c].delete_many({})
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
    db.settings.delete_one({"_id": "reset_in_progress"})
    yield


def test_full_demo_workflow_end_to_end():
    """Execute complete end-to-end lifecycle per Phase 7 Task 2:

    1. Setup Admin
    2. Create Run for full-campaign
    3. Execute plan steps -> incident generated
    4. Propose containment
    5. Approve and execute containment -> attacker receives 403
    6. Verify active containment
    7. Clear SOC data -> baseline zero
    8. New run completes cleanly
    """
    db = get_db()

    # Step 1: Setup initial admin account
    r_setup = client.post(
        "/api/auth/setup",
        json={
            "username": "soc_lead",
            "password": "SocLeadPassword123!",
            "confirm_password": "SocLeadPassword123!",
            "accept_terms": True,
        },
    )
    assert r_setup.status_code == 200
    csrf_token = r_setup.json()["csrf_token"]
    cookies = {"sx_session": r_setup.cookies.get("sx_session")}
    auth_headers = {"X-CSRF-Token": csrf_token}

    # Step 2: Acknowledge terms and create a lab run for full-campaign
    attacker_ip = "192.168.1.188"
    r_ack = client.post(
        "/redlab/api/acknowledge",
        json={"version": "1.0", "accepted": True},
        headers={"X-Forwarded-For": attacker_ip},
    )
    assert r_ack.status_code == 200

    r_run = client.post(
        "/redlab/api/runs",
        json={"scenario_id": "full-campaign", "params": {"delay_ms": 0}},
        headers={"X-Forwarded-For": attacker_ip},
    )
    assert r_run.status_code == 200
    run_data = r_run.json()
    run_id = run_data["run_id"]
    plan = run_data["plan"]
    assert len(plan) > 0

    # Step 3: Execute plan steps (with run-id header and simulated attacker IP)
    for step in plan:
        method = step.get("method", "GET")
        path = step.get("path", "/lab/ping")
        step_headers = {
            "X-Forwarded-For": attacker_ip,
            "X-Lab-Run-Id": run_id,
            **(step.get("headers") or {}),
        }
        body = step.get("body")
        if method == "POST":
            r_step = client.post(path, json=body or {}, headers=step_headers)
        else:
            r_step = client.get(path, headers=step_headers)
        assert r_step.status_code in (200, 401, 403, 404, 429)

    # Step 4: Verify incident was opened for the attacker
    r_inc = client.get("/api/incidents", cookies=cookies, headers=auth_headers)
    assert r_inc.status_code == 200
    incidents = r_inc.json()["incidents"]
    assert len(incidents) >= 1
    target_inc = incidents[0]
    inc_id = target_inc["incident_id"]

    # Step 5: Propose containment action
    r_prop = client.post(
        "/api/response/actions",
        json={"incident_id": inc_id, "source_ip": attacker_ip},
        cookies=cookies,
        headers=auth_headers,
    )
    assert r_prop.status_code == 200
    prop_data = r_prop.json()
    action_id = prop_data["action_id"]

    # Step 6: Approve containment action
    r_exec = client.post(
        f"/api/response/actions/{action_id}/approve",
        cookies=cookies,
        headers=auth_headers,
    )
    assert r_exec.status_code == 200

    # Step 7: Verify attacker traffic is immediately blocked with 403
    r_blocked = client.get("/lab/ping", headers={"X-Forwarded-For": attacker_ip})
    assert r_blocked.status_code == 403
    assert r_blocked.json()["blocked"] is True

    # Step 8: Clear SOC data back to baseline zero
    r_clear = client.post(
        "/api/lab-control/clear",
        json={"confirm": "CLEAR", "scope": "all"},
        cookies=cookies,
        headers=auth_headers,
    )
    assert r_clear.status_code == 200

    # Verify baseline zero
    assert db.events.count_documents({}) == 0
    assert db.incidents.count_documents({}) == 0
    assert db.alerts.count_documents({}) == 0
    assert db.blocked_sources.count_documents({}) == 0

    # Step 9: Verify new run can complete cleanly from clean slate
    r_new_run = client.post(
        "/redlab/api/runs",
        json={"scenario_id": "recon-probe", "params": {"count": 5}},
        headers={"X-Forwarded-For": attacker_ip},
    )
    assert r_new_run.status_code == 200
    new_run_id = r_new_run.json()["run_id"]
    r_new_step = client.get(
        "/lab/ping",
        headers={"X-Forwarded-For": attacker_ip, "X-Lab-Run-Id": new_run_id},
    )
    assert r_new_step.status_code == 200
