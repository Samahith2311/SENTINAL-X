import os
os.environ["MONGODB_DATABASE"] = "sentinel_x_test"

import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.database import get_db, init_db, close_db, get_client


@pytest.fixture(autouse=True)
def clean_db():
    """Use sentinel_x_test; drop all collections between tests."""
    init_db()
    yield
    db = get_db()
    for name in db.list_collection_names():
        db[name].delete_many({})
    close_db()


client = TestClient(app)


def test_health_ok():
    r = client.get("/api/health")
    assert r.status_code == 200
    data = r.json()
    assert data["api"] == "ok"
    assert data["mongo"] == "ok"
    assert "time" in data


def test_init_db_idempotent():
    """Calling init_db twice must not raise."""
    assert init_db() is True
    assert init_db() is True


def test_config_validation():
    from app.config import Settings
    s = Settings(MONGODB_URI="mongodb://127.0.0.1:27017", MONGODB_DATABASE="test")
    assert s.LAB_MAX_REQUESTS_PER_RUN == 200
    assert s.DET_AUTH_THRESHOLD == 5
    assert s.HTTPS is False


def test_health_mongo_down_and_recovery(monkeypatch):
    from pymongo import MongoClient
    import app.database as db_mod

    # Point client to unreachable port
    down_client = MongoClient("mongodb://127.0.0.1:27099", serverSelectionTimeoutMS=200)
    monkeypatch.setattr(db_mod, "_client", down_client)

    r = client.get("/api/health")
    assert r.status_code == 200
    data = r.json()
    assert data["api"] == "ok"
    assert data["mongo"] == "down"

    # Restore real client and verify recovery
    monkeypatch.undo()
    db_mod.close_db()
    r_recovered = client.get("/api/health")
    assert r_recovered.status_code == 200
    data_recovered = r_recovered.json()
    assert data_recovered["api"] == "ok"
    assert data_recovered["mongo"] == "ok"


def test_pymongo_error_returns_503(monkeypatch):
    from pymongo.errors import ServerSelectionTimeoutError
    import app.runs as runs_mod

    def mock_get_db():
        raise ServerSelectionTimeoutError("MongoDB connection lost")

    monkeypatch.setattr(runs_mod, "get_db", mock_get_db)

    r = client.get("/redlab/api/runs/nonexistent-run")
    assert r.status_code == 503
    assert r.json().get("error") == "database_unavailable"


def test_indexes_present_and_unique():
    db = get_db()
    init_db()

    idx_incident_logs = list(db.incident_logs.list_indexes())
    assert any(i.get("name") == "incident_id_1" and i.get("unique") for i in idx_incident_logs)

    idx_assets = list(db.assets.list_indexes())
    assert any(i.get("name") == "asset_id_1" and i.get("unique") for i in idx_assets)

    idx_response = list(db.response_actions.list_indexes())
    assert any(i.get("name") == "action_id_1" and i.get("unique") for i in idx_response)
    assert any(i.get("name") == "state_1_created_at_1" for i in idx_response)

    idx_threat = list(db.threat_indicators.list_indexes())
    assert any(i.get("name") == "type_1_indicator_1" and i.get("unique") for i in idx_threat)

    idx_ack = list(db.acknowledgements.list_indexes())
    assert any(i.get("name") == "source_ip_1_version_1" and i.get("unique") for i in idx_ack)

