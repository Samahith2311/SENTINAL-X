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

