"""
tests/test_ingestion.py — Test core event ingestion pipeline and decoy endpoints.
"""
import pytest
from datetime import datetime, timezone
from fastapi.testclient import TestClient

from backend.main import app
from models.database import SessionLocal
from models.tables import Event, NetworkEvent, Alert, Detection, Incident, BlockedSource
from services.containment import apply_block, set_allowlist


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def db():
    session = SessionLocal()
    yield session
    session.close()


def test_normal_ingestion_creates_event_and_network_event(client, db):
    """Normal traffic creates an Event and NetworkEvent without alerts."""
    test_ip = "192.168.1.180"
    headers = {
        "X-Forwarded-For": test_ip,
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    }
    resp = client.get("/lab/ping", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["pong"] is True

    # Verify event stored in DB
    ev = db.query(Event).filter(Event.endpoint == "/lab/ping").order_by(Event.timestamp.desc()).first()
    assert ev is not None
    assert ev.method == "GET"
    assert ev.action == "allowed"

    # Verify network event created and linked
    net_ev = db.query(NetworkEvent).filter(NetworkEvent.event_id == ev.id).first()
    assert net_ev is not None
    assert net_ev.protocol.startswith("HTTP/")


def test_detection_creates_alert_detection_and_incident(client, db):
    """Marker injection probe triggers detection, creates Alert, Detection, and Incident."""
    test_marker = "SXLAB-SQLI-TEST-9a1b"
    resp = client.get(f"/lab/search?q={test_marker}")
    assert resp.status_code == 200

    # Query event
    ev = db.query(Event).filter(Event.endpoint.contains("search")).order_by(Event.timestamp.desc()).first()
    assert ev is not None
    assert ev.detection_rule == "injection_marker"
    assert ev.severity == "critical"
    assert ev.action == "detected"
    assert ev.alert_committed_at is not None
    assert ev.alert_committed_at >= ev.ingest_received_at

    # Query alert
    alert = db.query(Alert).filter(Alert.event_id == ev.id).first()
    assert alert is not None
    assert alert.rule_name == "injection_marker"
    assert alert.severity == "critical"

    # Query detection
    det = db.query(Detection).filter(Detection.event_id == ev.id).first()
    assert det is not None
    assert det.rule_name == "injection_marker"

    # Query incident
    inc = db.query(Incident).filter(Incident.id == alert.incident_id).first()
    assert inc is not None
    assert inc.status in ("open", "contained")


@pytest.mark.asyncio
async def test_blocked_source_telemetry_preserved(client, db):
    """Requests from blocked sources return 403 but still record an Event and NetworkEvent."""
    blocked_ip = "192.168.1.199"
    set_allowlist([])  # Ensure not allowlisted

    # Apply containment block
    await apply_block(blocked_ip, "manual_test", None, db, ttl_seconds=600)
    db.commit()

    # Client makes request as the blocked IP
    resp = client.get("/lab/ping", headers={"X-Forwarded-For": blocked_ip})
    # Since testclient is untrusted XFF, resolve_source_ip returns testclient IP,
    # so let's directly test ingest_event with blocked_ip:
    from services.ingest import ingest_event
    summary = await ingest_event({
        "source_ip": blocked_ip,
        "endpoint": "/lab/ping",
        "method": "GET",
        "user_agent": "curl/8.0",
        "lab_scenario": "test_blocked",
    }, db)

    assert summary["blocked"] is True
    assert summary["status_code"] in (403, 429)

    # Verify Event record was preserved in database
    ev = db.query(Event).filter(
        Event.source_ip == blocked_ip,
        Event.action == "blocked",
    ).order_by(Event.timestamp.desc()).first()
    assert ev is not None
    assert ev.action == "blocked"
    assert ev.status_code in (403, 429)

    # Verify NetworkEvent record was created
    net_ev = db.query(NetworkEvent).filter(NetworkEvent.event_id == ev.id).first()
    assert net_ev is not None


def test_body_excerpt_truncation(client, db):
    """Large bodies are bounded to MAX_BODY_EXCERPT (512 characters)."""
    oversized = "A" * 2000
    resp = client.post("/lab/login", content=oversized.encode("utf-8"))
    assert resp.status_code == 401

    ev = db.query(Event).filter(Event.endpoint == "/lab/login").order_by(Event.timestamp.desc()).first()
    assert ev is not None
    assert len(ev.body_excerpt) <= 512
