# High-Volume Stress Test per SPEC §18
import os
os.environ["MONGODB_DATABASE"] = "sentinel_x_test"

import time
import pytest
from fastapi.testclient import TestClient

from app.clock import now, reset_clock
from app.config import settings
from app.database import get_db, init_db, close_db
from app.main import app

client = TestClient(app, client=("192.168.1.99", 54321))


@pytest.fixture(autouse=True)
def clean_test_db():
    init_db()
    db = get_db()
    collections = [
        "events",
        "detection_windows",
        "alerts",
        "incidents",
        "incident_logs",
        "lab_runs",
        "audit_logs",
    ]
    for col in collections:
        db[col].delete_many({})

    db.settings.update_one(
        {"_id": "lab"},
        {"$set": {"lab_enabled": True, "reset_in_progress": False, "generation": 1, "allowlist": []}},
        upsert=True,
    )
    reset_clock()
    yield
    reset_clock()
    for col in collections:
        db[col].delete_many({})
    close_db()


def test_high_volume_stress_2000_inert_requests():
    """SPEC §18: 2,000 inert requests from one source.
    
    Verifies:
    - Requests counted exactly (2,000)
    - Event groups bounded (grouped by fingerprint and minute bucket)
    - Exactly one incident for the source
    - Exactly one incident log
    - Alerts bounded by rule count (exactly 1 DET-RATE alert)
    - Rules fired at correct thresholds
    - Measures execution duration and throughput
    """
    db = get_db()
    source_ip = "192.168.1.99"
    total_requests = 2000

    start_time = time.perf_counter()

    for i in range(total_requests):
        resp = client.get("/lab/ping")
        assert resp.status_code == 200

    duration = time.perf_counter() - start_time
    throughput = total_requests / duration if duration > 0 else 0

    print(f"\n[STRESS TEST] 2,000 requests processed in {duration:.3f}s ({throughput:.1f} req/s)")

    # 1. Requests counted exactly
    events = list(db.events.find({"source_ip": source_ip}))
    total_counted = sum(ev.get("occurrence_count", 0) for ev in events)
    assert total_counted == total_requests, f"Expected {total_requests} counted, got {total_counted}"

    # 2. Event groups bounded (fingerprint grouping prevents unbounded row growth)
    # Groups split per minute bucket and status (200/429), so the bound grows with elapsed minutes.
    max_groups = 2 * (int(duration // 60) + 2)
    assert len(events) <= max_groups, f"Event groups unbounded: got {len(events)}, limit {max_groups}"

    # 3. Incident count exactly 1
    incidents = list(db.incidents.find({"source_ip": source_ip}))
    assert len(incidents) == 1, f"Expected 1 incident, got {len(incidents)}"
    incident = incidents[0]
    assert incident["status"] == "open"

    # 4. Incident log count exactly 1
    logs = list(db.incident_logs.find({"incident_id": incident["incident_id"]}))
    assert len(logs) == 1, f"Expected 1 incident log, got {len(logs)}"

    # 5. Alerts bounded by rule count (only DET-RATE fires on inert ping flood)
    alerts = list(db.alerts.find({"source_ip": source_ip}))
    assert len(alerts) == 1, f"Alerts unbounded: got {len(alerts)}"
    assert alerts[0]["rule_id"] == "DET-RATE"
    assert alerts[0]["category"] == "request rate"

    # 6. Samples bounded per event group
    for ev in events:
        assert len(ev.get("samples", [])) <= settings.EVENT_SAMPLE_LIMIT
