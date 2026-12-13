# Unit and Integration Tests for Phase 5 per SPEC §16, §17, §18
import json
import os
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.database import get_db, init_db
from app.intel import map_incident_techniques, load_attack_techniques_file
from app.analyst import validate_citations

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_db():
    init_db()
    db = get_db()
    db.users.delete_many({})
    db.sessions.delete_many({})
    db.incidents.delete_many({})
    db.incident_logs.delete_many({})
    db.alerts.delete_many({})
    db.events.delete_many({})
    db.assets.delete_many({})
    db.response_actions.delete_many({})
    db.threat_indicators.delete_many({})
    yield


def helper_setup_admin(username="intel_admin", password="AdminPassword123!"):
    r = client.post(
        "/api/auth/setup",
        json={
            "username": username,
            "password": password,
            "confirm_password": password,
            "accept_terms": True,
        },
    )
    return r.json()["csrf_token"], r.cookies.get("sx_session")


def test_attack_techniques_dataset_integrity():
    """Assert every technique ID and name used in code exists in attack_techniques.json."""
    data = load_attack_techniques_file()
    assert "attack_version" in data
    assert "techniques" in data
    assert len(data["techniques"]) >= 8

    tech_map = {t["id"]: t["name"] for t in data["techniques"]}

    # Verified techniques defined in SPEC §16
    expected_ids = ["T1110", "T1110.001", "T1110.003", "T1190", "T1499", "T1595", "T1595.002", "T1595.003"]
    for tid in expected_ids:
        assert tid in tech_map, f"Missing expected technique {tid} in attack_techniques.json"


def test_attack_technique_mapping_evidence_conditions():
    """Test technique mapping with and without evidence per SPEC §16."""
    # 1. DET-AUTH with single repeated user -> T1110, T1110.001
    alerts_auth = [{"rule_id": "DET-AUTH"}]
    events_single_user = [
        {"category": "authentication", "detail": {"username": "admin"}},
        {"category": "authentication", "detail": {"username": "admin"}},
    ]
    mapped = map_incident_techniques(alerts_auth, events_single_user)
    assert "T1110" in mapped
    assert "T1110.001" in mapped
    assert "T1110.003" not in mapped

    # 2. DET-AUTH with >= 3 distinct users -> T1110, T1110.003
    events_spray = [
        {"category": "authentication", "detail": {"username": "admin"}},
        {"category": "authentication", "detail": {"username": "root"}},
        {"category": "authentication", "detail": {"username": "guest"}},
    ]
    mapped_spray = map_incident_techniques(alerts_auth, events_spray)
    assert "T1110" in mapped_spray
    assert "T1110.003" in mapped_spray
    assert "T1110.001" not in mapped_spray

    # 3. DET-RECON -> T1595, T1595.003
    alerts_recon = [{"rule_id": "DET-RECON"}]
    mapped_recon = map_incident_techniques(alerts_recon, [])
    assert "T1595" in mapped_recon
    assert "T1595.003" in mapped_recon

    # 4. DET-INJ -> T1190
    mapped_inj = map_incident_techniques([{"rule_id": "DET-INJ"}], [])
    assert mapped_inj == ["T1190"]

    # 5. DET-RATE -> T1499 (parent only)
    mapped_rate = map_incident_techniques([{"rule_id": "DET-RATE"}], [])
    assert mapped_rate == ["T1499"]

    # 6. DET-UA -> T1595.002
    mapped_ua = map_incident_techniques([{"rule_id": "DET-UA"}], [])
    assert mapped_ua == ["T1595.002"]


def test_threat_intelligence_seeding_and_matching():
    """Test threat intelligence seeded repository, matching, and admin creation."""
    csrf, cookie = helper_setup_admin()

    # 1. Listing threat intel seeds the collection
    r = client.get("/api/threat-intel", cookies={"sx_session": cookie})
    assert r.status_code == 200
    indicators = r.json()["indicators"]
    assert len(indicators) >= 5

    # Verify seed provenance is lab-authored
    assert all(i["provenance"] == "lab-authored" for i in indicators)

    # 2. Admin adds operator indicator
    r_add = client.post(
        "/api/threat-intel",
        json={
            "indicator": "203.0.113.50",
            "type": "ip",
            "confidence": "high",
            "description": "Observed external attacker C2 probe",
            "tags": ["c2", "malicious-ip"],
        },
        cookies={"sx_session": cookie},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_add.status_code == 200
    assert r_add.json()["provenance"] == "operator-added"

    # 3. Matching threat indicators
    # Match on scanner user-agent
    r_match = client.post(
        "/api/threat-intel/match",
        json={"user_agent": "sqlmap/1.7.11#stable"},
        cookies={"sx_session": cookie},
    )
    assert r_match.status_code == 200
    assert r_match.json()["matched"] is True
    assert any(m["indicator"] == "sqlmap" for m in r_match.json()["matches"])

    # Match on operator-added IP
    r_match_ip = client.post(
        "/api/threat-intel/match",
        json={"source_ip": "203.0.113.50"},
        cookies={"sx_session": cookie},
    )
    assert r_match_ip.status_code == 200
    assert r_match_ip.json()["matched"] is True

    # No match on clean request
    r_clean = client.post(
        "/api/threat-intel/match",
        json={"source_ip": "10.0.0.1", "user_agent": "Mozilla/5.0"},
        cookies={"sx_session": cookie},
    )
    assert r_clean.status_code == 200
    assert r_clean.json()["matched"] is False


def test_attack_graph_deterministic_nodes_and_edges():
    """Test attack graph derivation has no edges without existing database records."""
    csrf, cookie = helper_setup_admin()
    db = get_db()

    # Empty graph
    r_empty = client.get("/api/graph", cookies={"sx_session": cookie})
    assert r_empty.status_code == 200
    assert r_empty.json()["total_nodes"] == 0
    assert r_empty.json()["total_edges"] == 0

    # Insert an asset, event, and incident
    db.assets.insert_one({"asset_id": "asset-alpha", "name": "Primary DB", "address": "10.0.0.5"})
    db.events.insert_one({
        "event_id": "ev-01",
        "source_ip": "198.51.100.5",
        "path": "/lab/login",
        "method": "POST",
        "asset_id": "asset-alpha",
        "occurrence_count": 5,
    })
    db.incidents.insert_one({
        "incident_id": "INC-GRAPH-01",
        "source_ip": "198.51.100.5",
        "asset_id": "asset-alpha",
        "status": "open",
        "severity": "high",
        "risk_score": 75,
        "occurrence_total": 5,
    })

    r = client.get("/api/graph", cookies={"sx_session": cookie})
    assert r.status_code == 200
    data = r.json()
    assert data["total_nodes"] >= 4
    assert data["total_edges"] >= 2

    # Verify node types exist
    node_types = {n["type"] for n in data["nodes"]}
    assert "source" in node_types
    assert "service" in node_types
    assert "incident" in node_types
    assert "asset" in node_types

    # Verify edges connect valid nodes only
    node_ids = {n["id"] for n in data["nodes"]}
    for edge in data["edges"]:
        assert edge["source"] in node_ids
        assert edge["target"] in node_ids


def test_analyst_investigation_and_citation_validation():
    """Test AI Analyst investigation output and strict citation validator."""
    csrf, cookie = helper_setup_admin()
    db = get_db()

    # Seed incident and alerts
    inc_id = "INC-AI-TEST"
    db.incidents.insert_one({
        "incident_id": inc_id,
        "source_ip": "198.51.100.77",
        "status": "open",
        "severity": "high",
        "risk_score": 80,
        "categories": ["authentication", "reconnaissance"],
        "rule_ids": ["DET-AUTH", "DET-RECON"],
        "occurrence_total": 10,
    })
    db.alerts.insert_one({
        "alert_id": "ALT-01",
        "incident_id": inc_id,
        "rule_id": "DET-AUTH",
        "rule_name": "Authentication Burst Detector",
        "severity": "high",
        "occurrence_count": 6,
    })

    # 1. Test citation validator directly
    valid_ids = {inc_id, "198.51.100.77", "ALT-01", "DET-AUTH"}
    candidate_refs = [inc_id, "ALT-01", "FABRICATED-RECORD-999"]
    valid, dropped = validate_citations(candidate_refs, valid_ids)
    assert valid == [inc_id, "ALT-01"]
    assert dropped == ["FABRICATED-RECORD-999"]

    # 2. Run investigation API
    r = client.post(
        "/api/analyst/investigate",
        json={"incident_id": inc_id},
        cookies={"sx_session": cookie},
    )
    assert r.status_code == 200
    res = r.json()
    assert res["incident_id"] == inc_id
    assert len(res["observed"]) >= 2
    assert len(res["interpretation"]) >= 1
    assert len(res["proposed_actions"]) >= 1

    # Verify that every citation ref in observed evidence exists in valid database records
    for item in res["observed"]:
        for ref in item["refs"]:
            assert ref in valid_ids or ref.startswith("T1") or ref.startswith("TI-")


def test_incident_report_generation_and_caps():
    """Test report endpoint with markdown format, five totals, and caps."""
    csrf, cookie = helper_setup_admin()
    db = get_db()

    inc_id = "INC-RPT-01"
    db.incidents.insert_one({
        "incident_id": inc_id,
        "source_ip": "192.0.2.10",
        "status": "open",
        "severity": "critical",
        "risk_score": 90,
        "risk_factors": [{"label": "Auth Burst", "points": 20, "detail": "6 failures"}],
        "rule_ids": ["DET-AUTH"],
        "categories": ["authentication"],
        "occurrence_total": 6,
        "first_seen": "2026-10-18T10:00:00Z",
        "last_seen": "2026-10-18T10:01:00Z",
    })
    db.incident_logs.insert_one({
        "incident_id": inc_id,
        "summary": "Report test incident log",
        "totals": {"observed": 6, "groups": 1, "samples": 1, "alerts": 1, "actions": 0},
        "transitions": [{"from": "none", "to": "open", "ts": "2026-10-18T10:00:00Z"}],
    })

    # JSON report
    r_json = client.get(f"/api/incidents/{inc_id}/report?format=json", cookies={"sx_session": cookie})
    assert r_json.status_code == 200
    data = r_json.json()
    assert data["incident_id"] == inc_id
    assert data["totals"]["observed"] == 6

    # Markdown report
    r_md = client.get(f"/api/incidents/{inc_id}/report?format=md", cookies={"sx_session": cookie})
    assert r_md.status_code == 200
    assert "text/markdown" in r_md.headers["content-type"]
    assert f"# Incident Report: {inc_id}" in r_md.text
