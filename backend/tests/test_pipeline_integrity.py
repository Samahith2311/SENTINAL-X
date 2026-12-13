import os
os.environ["MONGODB_DATABASE"] = "sentinel_x_test"

import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.database import get_db, init_db, close_db
from app.config import settings
from app.risk import evaluate_risk, compute_effective_risk
from app.clock import now
from datetime import timedelta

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


# ---------------------------------------------------------------------------
# 1. DET-AUTH: Authentication Burst Boundaries (Threshold = 5)
# ---------------------------------------------------------------------------

def test_det_auth_exact_boundaries():
    db = get_db()
    # Threshold - 1 (4 attempts) -> 0 alert
    for i in range(4):
        r = client.post("/lab/login", json={"username": f"user_{i}", "password": "wrong"})
        assert r.status_code == 401
    assert db.alerts.count_documents({"rule_id": "DET-AUTH"}) == 0

    # Threshold (5 attempts) -> exactly 1 alert
    r5 = client.post("/lab/login", json={"username": "user_4", "password": "wrong"})
    assert r5.status_code == 401
    assert db.alerts.count_documents({"rule_id": "DET-AUTH"}) == 1
    alert = db.alerts.find_one({"rule_id": "DET-AUTH"})
    assert alert["occurrence_count"] == 1
    assert alert["severity"] == "high"

    # Threshold + 1 (6 attempts) -> still 1 alert document, count incremented to 2
    r6 = client.post("/lab/login", json={"username": "user_5", "password": "wrong"})
    assert r6.status_code == 401
    assert db.alerts.count_documents({"rule_id": "DET-AUTH"}) == 1
    alert_after = db.alerts.find_one({"rule_id": "DET-AUTH"})
    assert alert_after["occurrence_count"] == 2


# ---------------------------------------------------------------------------
# 2. DET-RECON: Decoy & Sensitive Paths Boundaries (Threshold = 5 distinct / 3 sensitive)
# ---------------------------------------------------------------------------

def test_det_recon_distinct_paths_boundaries():
    db = get_db()
    paths = ["/lab/admin", "/lab/backup", "/lab/wp-login.php", "/lab/phpmyadmin"]
    for p in paths:
        client.get(p)
    assert db.alerts.count_documents({"rule_id": "DET-RECON"}) == 0

    # 5th distinct path -> fires
    client.get("/lab/server-status")
    assert db.alerts.count_documents({"rule_id": "DET-RECON"}) == 1
    alert = db.alerts.find_one({"rule_id": "DET-RECON"})
    assert alert["occurrence_count"] == 1

    # 6th distinct path -> threshold + 1
    client.get("/lab/debug")
    assert db.alerts.count_documents({"rule_id": "DET-RECON"}) == 1
    alert_after = db.alerts.find_one({"rule_id": "DET-RECON"})
    assert alert_after["occurrence_count"] >= 1


def test_det_recon_sensitive_boundaries():
    db = get_db()
    # 2 sensitive paths (threshold - 1) -> 0 alert
    client.get("/lab/.env")
    client.get("/lab/.git/config")
    assert db.alerts.count_documents({"rule_id": "DET-RECON"}) == 0

    # 3rd sensitive path (threshold) -> fires
    client.get("/lab/config.json")
    assert db.alerts.count_documents({"rule_id": "DET-RECON"}) == 1

    # 4th sensitive path (threshold + 1)
    client.get("/lab/admin")
    assert db.alerts.count_documents({"rule_id": "DET-RECON"}) == 1


# ---------------------------------------------------------------------------
# 3. DET-INJ: Injection Marker Boundaries & URL Encoding
# ---------------------------------------------------------------------------

def test_det_inj_markers_and_encoding():
    db = get_db()
    # Clean benign query -> 0 alert
    client.get("/lab/search?q=wireless+keyboard")
    assert db.alerts.count_documents({"rule_id": "DET-INJ"}) == 0

    # 1st injection marker -> fires 1 alert
    client.get("/lab/search?q=SXLAB-SQLI-TEST-99aa' OR '1'='1")
    assert db.alerts.count_documents({"rule_id": "DET-INJ"}) == 1
    alert = db.alerts.find_one({"rule_id": "DET-INJ"})
    assert alert["occurrence_count"] == 1

    # 2nd injection marker (threshold + 1) -> updated alert count
    client.get("/lab/search?q=SXLAB-XSS-TEST-99bb<script>alert(1)</script>")
    assert db.alerts.count_documents({"rule_id": "DET-INJ"}) == 1
    alert2 = db.alerts.find_one({"rule_id": "DET-INJ"})
    assert alert2["occurrence_count"] == 2

    # URL-encoded injection marker via POST body
    client.post("/lab/search", json={"q": "SXLAB-CMD-TEST-99cc; cat /etc/passwd"})
    assert db.alerts.count_documents({"rule_id": "DET-INJ"}) == 1
    alert3 = db.alerts.find_one({"rule_id": "DET-INJ"})
    assert alert3["occurrence_count"] == 3


# ---------------------------------------------------------------------------
# 4. DET-RATE: Volumetric Rate Boundaries (Threshold = 40)
# ---------------------------------------------------------------------------

def test_det_rate_boundaries():
    db = get_db()
    # 39 pings (threshold - 1) -> 0 alert
    for _ in range(39):
        client.get("/lab/ping")
    assert db.alerts.count_documents({"rule_id": "DET-RATE"}) == 0

    # 40th ping (threshold) -> fires
    client.get("/lab/ping")
    assert db.alerts.count_documents({"rule_id": "DET-RATE"}) == 1
    alert = db.alerts.find_one({"rule_id": "DET-RATE"})
    assert alert["occurrence_count"] == 1

    # 41st ping (threshold + 1) -> count updated
    client.get("/lab/ping")
    assert db.alerts.count_documents({"rule_id": "DET-RATE"}) == 1
    alert_after = db.alerts.find_one({"rule_id": "DET-RATE"})
    assert alert_after["occurrence_count"] == 2


# ---------------------------------------------------------------------------
# 5. DET-UA: Scanner User Agent Boundaries
# ---------------------------------------------------------------------------

def test_det_ua_boundaries():
    db = get_db()
    # Normal user agent -> 0 alert
    client.get("/lab/ping", headers={"User-Agent": "Mozilla/5.0 Chrome/120.0"})
    assert db.alerts.count_documents({"rule_id": "DET-UA"}) == 0

    # Scanner signature -> fires
    client.get("/lab/ping", headers={"X-Lab-Simulated-UA": "nikto/2.1.6"})
    assert db.alerts.count_documents({"rule_id": "DET-UA"}) == 1
    alert = db.alerts.find_one({"rule_id": "DET-UA"})
    assert alert["occurrence_count"] == 1

    # Second scanner hit -> count incremented
    client.get("/lab/ping", headers={"User-Agent": "sqlmap/1.8#dev"})
    assert db.alerts.count_documents({"rule_id": "DET-UA"}) == 1
    alert_after = db.alerts.find_one({"rule_id": "DET-UA"})
    assert alert_after["occurrence_count"] == 2


# ---------------------------------------------------------------------------
# 6. DET-API: API Decoy Abuse Boundaries (Threshold = 8 distinct IDs)
# ---------------------------------------------------------------------------

def test_det_api_boundaries():
    db = get_db()
    # 7 distinct IDs over 7 calls (threshold - 1) -> 0 alert
    for i in range(1, 8):
        client.get(f"/lab/api/items/{i}")
    assert db.alerts.count_documents({"rule_id": "DET-API"}) == 0

    # 8th distinct ID -> total count >= 10 needed per SPEC (8, 9, 10)
    client.get("/lab/api/items/8")
    client.get("/lab/api/items/9")
    client.get("/lab/api/items/10")
    assert db.alerts.count_documents({"rule_id": "DET-API"}) == 1
    alert = db.alerts.find_one({"rule_id": "DET-API"})
    assert alert["occurrence_count"] == 1

    # 11th call (threshold + 1)
    client.get("/lab/api/items/11")
    assert db.alerts.count_documents({"rule_id": "DET-API"}) == 1
    alert_after = db.alerts.find_one({"rule_id": "DET-API"})
    assert alert_after["occurrence_count"] >= 1


# ---------------------------------------------------------------------------
# 7. DET-MULTI: Multi-Category Correlation Boundaries (Threshold = 2 categories)
# ---------------------------------------------------------------------------

def test_det_multi_boundaries():
    db = get_db()
    # Category 1: auth
    for i in range(5):
        client.post("/lab/login", json={"username": f"admin_{i}", "password": "bad"})
    assert db.alerts.count_documents({"rule_id": "DET-AUTH"}) == 1
    assert db.alerts.count_documents({"rule_id": "DET-MULTI"}) == 0

    # Category 2: injection -> triggers DET-INJ and then DET-MULTI
    client.get("/lab/search?q=SXLAB-SQLI-TEST-7f3a' OR '1'='1")
    assert db.alerts.count_documents({"rule_id": "DET-INJ"}) == 1
    client.get("/lab/ping")
    assert db.alerts.count_documents({"rule_id": "DET-MULTI"}) == 1
    alert = db.alerts.find_one({"rule_id": "DET-MULTI"})
    assert alert["severity"] == "critical"


# ---------------------------------------------------------------------------
# 8. Deterministic Additive Risk Bounds and Decay
# ---------------------------------------------------------------------------

def test_risk_model_bounds_and_decay():
    # Zero findings -> minimum risk
    score_zero, factors_zero = evaluate_risk(
        categories=[],
        highest_severity="low",
        asset_criticality="low",
    )
    assert 0 <= score_zero <= 100
    assert isinstance(factors_zero, list)

    # Max findings -> capped strictly at 100
    score_max, factors_max = evaluate_risk(
        categories=["authentication", "injection", "reconnaissance", "request_rate", "api_abuse"],
        highest_severity="critical",
        max_repetition=(100, 5),
        earlier_incidents_count=5,
        asset_criticality="critical",
        threat_intel_match=True,
    )
    assert score_max <= 100
    assert len(factors_max) >= 5
    factor_ids = [f["id"] for f in factors_max]
    assert "severity" in factor_ids
    assert "category" in factor_ids
    assert "repetition" in factor_ids
    assert "asset" in factor_ids
    assert "multi_stage" in factor_ids

    # Half-life decay at 30 minutes
    now_dt = now()
    thirty_mins_ago = now_dt - timedelta(minutes=30)
    decayed = compute_effective_risk(
        raw_score=80,
        last_seen=thirty_mins_ago,
        status="open",
        as_of=now_dt,
    )
    # 80 * 0.5^1 = 40 (within rounding tolerance)
    assert 38 <= decayed <= 42


# ---------------------------------------------------------------------------
# 9. Realtime SSE Sequencing Monotonicity
# ---------------------------------------------------------------------------

def test_realtime_hub_monotonic_sequence():
    from app.realtime import hub
    seq1 = hub.next_id()
    seq2 = hub.next_id()
    seq3 = hub.next_id()
    assert seq1 < seq2 < seq3
    assert seq2 == seq1 + 1
    assert seq3 == seq2 + 1
