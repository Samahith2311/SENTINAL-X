# Regression test: incident risk must use threat indicators stored under "indicator".
import os

os.environ["MONGODB_DATABASE"] = "sentinel_x_test"

import pytest

from app.database import close_db, get_db, init_db
from app.incidents import get_or_create_open_incident, refresh_incident_state

TEST_IP = "203.0.113.77"
OTHER_IP = "203.0.113.78"
INDICATOR_ID = "TI-TEST-IP-LOOKUP"


@pytest.fixture(autouse=True)
def clean_db():
    init_db()
    db = get_db()
    for col in ("incidents", "incident_logs", "alerts", "events"):
        db[col].delete_many({})
    db.threat_indicators.delete_many({"indicator_id": INDICATOR_ID})
    yield db
    for col in ("incidents", "incident_logs", "alerts", "events"):
        db[col].delete_many({})
    db.threat_indicators.delete_many({"indicator_id": INDICATOR_ID})
    close_db()


def _insert_ip_indicator(db, ip):
    # Same shape as backend/app/data/threat_indicators.json and intel.create_threat_indicator
    db.threat_indicators.insert_one({
        "indicator_id": INDICATOR_ID,
        "indicator": ip,
        "type": "ip",
        "source": "test",
        "provenance": "lab-authored",
        "confidence": "high",
    })


def _factor_ids(incident_id, db):
    refresh_incident_state(incident_id)
    doc = db.incidents.find_one({"incident_id": incident_id})
    return {f["id"] for f in doc.get("risk_factors", [])}


def test_ip_indicator_stored_as_indicator_adds_threat_intel_factor(clean_db):
    _insert_ip_indicator(clean_db, TEST_IP)
    inc = get_or_create_open_incident(TEST_IP)
    assert "threat_intel" in _factor_ids(inc["incident_id"], clean_db)


def test_non_matching_ip_has_no_threat_intel_factor(clean_db):
    _insert_ip_indicator(clean_db, TEST_IP)
    inc = get_or_create_open_incident(OTHER_IP)
    assert "threat_intel" not in _factor_ids(inc["incident_id"], clean_db)
