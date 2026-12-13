# Run history (GET /redlab/api/runs) must show honest outcomes and start times.
# Regression: recon-probe runs listed "Undetected" / "Rules fired: None" and no
# start time, although DET-RECON fired and an incident was created for the run.
import os

os.environ["MONGODB_DATABASE"] = "sentinel_x_test"

import pytest
from fastapi.testclient import TestClient

from app.clock import reset_clock
from app.config import settings
from app.database import close_db, get_db, init_db
from app.main import app

client = TestClient(app)

COLLECTIONS = [
    "events", "detection_windows", "alerts", "incidents", "incident_logs",
    "lab_runs", "response_actions", "blocked_sources", "acknowledgements", "audit_logs",
]


@pytest.fixture(autouse=True)
def clean_db(monkeypatch):
    monkeypatch.setattr(settings, "SITE_USER", "")
    monkeypatch.setattr(settings, "SITE_PASSWORD", "")
    init_db()
    db = get_db()
    for col in COLLECTIONS:
        db[col].delete_many({})
    db.settings.update_one(
        {"_id": "lab"},
        {"$set": {"lab_enabled": True, "reset_in_progress": False, "allowlist": []}},
        upsert=True,
    )
    reset_clock()
    client.post("/redlab/api/acknowledge", json={"version": "1.0", "accepted": True})
    yield
    reset_clock()
    for col in COLLECTIONS:
        db[col].delete_many({})
    close_db()


def run_like_redlab_runner(scenario_id: str) -> str:
    """Same calls as redlab/src/lib/runner.js: create, send the plan, PATCH completed.

    The runner never PATCHes state=running; the first lab request moves the run on.
    """
    r = client.post("/redlab/api/runs", json={"scenario_id": scenario_id, "params": {}})
    assert r.status_code == 200, r.text
    run = r.json()
    for i, step in enumerate(run["plan"], start=1):
        client.request(
            step["method"],
            step["path"],
            json=step.get("body"),
            headers={"X-Lab-Run-Id": run["run_id"], "X-Lab-Scenario": scenario_id, "X-Lab-Step": str(i)},
        )
    done = client.patch(f"/redlab/api/runs/{run['run_id']}", json={"state": "completed", "sent": len(run["plan"])})
    assert done.status_code == 200
    return run["run_id"]


def listed(run_id: str) -> dict:
    r = client.get("/redlab/api/runs")
    assert r.status_code == 200
    rows = [row for row in r.json()["runs"] if row["run_id"] == run_id]
    assert len(rows) == 1
    return rows[0]


def test_first_lab_request_sets_started_at():
    r = client.post("/redlab/api/runs", json={"scenario_id": "recon-probe", "params": {}})
    run_id = r.json()["run_id"]
    assert get_db().lab_runs.find_one({"run_id": run_id})["started_at"] is None

    client.get("/lab/wp-login.php", headers={"X-Lab-Run-Id": run_id})
    first = get_db().lab_runs.find_one({"run_id": run_id})
    assert first["state"] == "running"
    assert first["started_at"] is not None

    client.get("/lab/phpmyadmin", headers={"X-Lab-Run-Id": run_id})
    assert get_db().lab_runs.find_one({"run_id": run_id})["started_at"] == first["started_at"]


def test_recon_probe_run_listed_as_detected_with_start_time():
    run_id = run_like_redlab_runner("recon-probe")

    row = listed(run_id)
    assert row["state"] == "completed"
    assert row["rules_fired"] == ["DET-RECON"]
    assert row["outcome"]["detection"]["rule_ids"] == ["DET-RECON"]
    assert row["outcome"]["detection"]["incident_id"]
    assert row["outcome"]["detection"]["alert_ids"]
    assert row["started_at"]


def test_list_matches_run_detail():
    run_id = run_like_redlab_runner("recon-probe")
    detail = client.get(f"/redlab/api/runs/{run_id}").json()
    row = listed(run_id)
    assert row["rules_fired"] == detail["rules_fired"]
    assert row["outcome"]["detection"] == detail["outcome"]["detection"]


def test_completed_run_stores_final_outcome():
    run_id = run_like_redlab_runner("recon-probe")
    stored = get_db().lab_runs.find_one({"run_id": run_id})
    assert stored["outcome"]["execution"] == "completed"
    assert stored["outcome"]["detection"]["rule_ids"] == ["DET-RECON"]


def test_cancelled_run_stores_final_outcome():
    r = client.post("/redlab/api/runs", json={"scenario_id": "recon-probe", "params": {}})
    run_id = r.json()["run_id"]
    for path in ["/lab/wp-login.php", "/lab/phpmyadmin", "/lab/server-status", "/lab/console", "/lab/debug"]:
        client.get(path, headers={"X-Lab-Run-Id": run_id})
    assert client.post(f"/redlab/api/runs/{run_id}/cancel").status_code == 200

    stored = get_db().lab_runs.find_one({"run_id": run_id})
    assert stored["outcome"]["execution"] == "cancelled"
    assert stored["outcome"]["detection"]["rule_ids"] == ["DET-RECON"]
    assert listed(run_id)["rules_fired"] == ["DET-RECON"]


def test_run_saved_before_fix_is_listed_with_live_outcome():
    """Older runs still hold the placeholder outcome from creation time."""
    run_id = run_like_redlab_runner("recon-probe")
    get_db().lab_runs.update_one(
        {"run_id": run_id},
        {"$set": {"outcome": {
            "execution": "pending",
            "detection": {"rule_ids": [], "alert_ids": [], "incident_id": None},
            "response": {"blocked": 0, "rate_limited": 0, "verified": False},
        }}},
    )
    row = listed(run_id)
    assert row["rules_fired"] == ["DET-RECON"]
    assert row["outcome"]["detection"]["rule_ids"] == ["DET-RECON"]


def test_control_run_listed_as_control():
    run_id = run_like_redlab_runner("recon-below-threshold")
    row = listed(run_id)
    assert row["is_control"] is True
    assert row["rules_fired"] == []
