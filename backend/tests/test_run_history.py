# Run history (GET /redlab/api/runs) must show honest outcomes and start times.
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
