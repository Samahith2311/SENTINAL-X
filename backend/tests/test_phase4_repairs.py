import os
os.environ["MONGODB_DATABASE"] = "sentinel_x_test"

import pytest
from datetime import timedelta
from fastapi.testclient import TestClient
from app.main import app
from app.database import get_db, init_db, close_db
from app.scenarios import SCENARIOS, get_scenario
from app.clock import now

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


def test_scenario_classification_and_signals():
    """Verify DEF-04: Every scenario defines explicit is_control and expected_signal."""
    assert len(SCENARIOS) == 16

    control_ids = {
        "auth-below-threshold",
        "recon-below-threshold",
        "request-below-threshold",
        "api-below-threshold",
    }

    for s in SCENARIOS:
        assert "is_control" in s, f"Scenario {s['id']} missing is_control"
        assert "expected_signal" in s, f"Scenario {s['id']} missing expected_signal"
        assert isinstance(s["is_control"], bool)
        assert isinstance(s["expected_signal"], str)

        if s["id"] in control_ids:
            assert s["is_control"] is True
            assert s["expected_signal"] == "No alert expected"
            assert len(s.get("expected_rules", [])) == 0
        else:
            assert s["is_control"] is False
            assert s["expected_signal"] == "Alert expected"
            assert len(s.get("expected_rules", [])) > 0


def test_risk_trend_interval_bucketing_def01():
    """Verify DEF-01: Incidents in one bucket do not accumulate into subsequent buckets."""
    db = get_db()
    now_dt = now()

    # Time range 1h = 12 buckets of 5 minutes each (300 seconds)
    # Place incident A at now - 40 minutes (Bucket index ~3)
    # Place incident B at now - 10 minutes (Bucket index ~9)
    inc_a_time = now_dt - timedelta(minutes=40)
    inc_b_time = now_dt - timedelta(minutes=10)

    db.incidents.insert_one({
        "incident_id": "INC-TEST-001",
        "title": "Incident Bucket A",
        "created_at": inc_a_time,
        "last_seen": inc_a_time,
        "risk_score": 75,
        "status": "open",
        "highest_severity": "high",
        "category": "authentication",
        "rule_ids": ["DET-AUTH"],
    })

    db.incidents.insert_one({
        "incident_id": "INC-TEST-002",
        "title": "Incident Bucket B",
        "created_at": inc_b_time,
        "last_seen": inc_b_time,
        "risk_score": 90,
        "status": "open",
        "highest_severity": "critical",
        "category": "injection",
        "rule_ids": ["DET-INJ"],
    })

    # Setup admin session
    r_setup = client.post(
        "/api/auth/setup",
        json={
            "username": "dashboard_admin",
            "password": "AdminPassword123!",
            "accept_terms": True,
            "terms_version": "1.0",
        },
    )
    assert r_setup.status_code == 200
    cookie = r_setup.cookies.get("sx_session")

    # Query dashboard endpoint for 1h range
    res = client.get("/api/dashboard?range=1h", cookies={"sx_session": cookie})
    assert res.status_code == 200
    data = res.json()

    risk_trend = data.get("risk_trend", [])
    assert len(risk_trend) > 0

    # Ensure buckets have discrete counts, not cumulative monotonic growth
    bucket_counts = [b["incidents"] for b in risk_trend]
    
    # In cumulative bucketing, once an incident is counted it appears in ALL subsequent buckets.
    # In correct discrete bucketing, only the specific bucket containing the timestamp has count == 1.
    total_attributed = sum(bucket_counts)
    assert total_attributed == 2, f"Expected exactly 2 total incident attributions across discrete buckets, got {total_attributed} (counts: {bucket_counts})"
