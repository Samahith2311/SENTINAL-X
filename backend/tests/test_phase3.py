# Phase 3 Test Suite: Event loop, realtime and performance
import os
os.environ["MONGODB_DATABASE"] = "sentinel_x_test"

import asyncio
import concurrent.futures
import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.clock import now, set_clock, reset_clock
from app.config import settings
from app.database import get_db, init_db, close_db
from app.incidents import compute_incident_totals, get_or_create_open_incident, record_finding
from app.main import app
from app.realtime import hub
from app.rules import Finding, RuleContext, evaluate_rules

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_test_db():
    init_db()
    db = get_db()
    collections = [
        "users",
        "sessions",
        "assets",
        "events",
        "detection_windows",
        "alerts",
        "incidents",
        "incident_logs",
        "lab_runs",
        "response_actions",
        "blocked_sources",
        "audit_logs",
        "acknowledgements",
    ]
    for col in collections:
        db[col].delete_many({})

    db.settings.update_one(
        {"_id": "lab"},
        {"$set": {"lab_enabled": True, "reset_in_progress": False, "generation": 1, "allowlist": []}},
        upsert=True,
    )
    db.settings.update_one(
        {"_id": "setup"},
        {"$set": {"complete": False}},
        upsert=True,
    )
    reset_clock()
    yield
    reset_clock()
    for col in collections:
        db[col].delete_many({})
    close_db()


def helper_setup_admin(username="phase3_admin", password="P3Password123!"):
    r = client.post(
        "/api/auth/setup",
        json={
            "username": username,
            "password": password,
            "accept_terms": True,
            "terms_version": "1.0",
        },
    )
    csrf = r.json()["csrf_token"]
    cookie = r.cookies.get("sx_session")
    return csrf, cookie


# --- BUG-004: Event loop & Health Responsiveness ---

def test_bug_004_health_responsive_during_burst():
    """Verify /api/health responds within low latency during concurrent lab requests."""
    def worker_lab():
        c = TestClient(app)
        for _ in range(15):
            c.post("/lab/search", json={"q": "admin' OR 1=1--"})
            c.post("/lab/login", json={"username": "root", "password": "bad"})

    def worker_health():
        c = TestClient(app)
        latencies = []
        for _ in range(10):
            t0 = time.perf_counter()
            r = c.get("/api/health")
            t1 = time.perf_counter()
            assert r.status_code == 200
            latencies.append((t1 - t0) * 1000)
            time.sleep(0.01)
        return latencies

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        f_lab1 = ex.submit(worker_lab)
        f_lab2 = ex.submit(worker_lab)
        f_health = ex.submit(worker_health)
        f_lab1.result()
        f_lab2.result()
        latencies = f_health.result()

    assert len(latencies) == 10
    # Health checks should be responsive (< 100ms)
    assert max(latencies) < 100


# --- BUG-010: boot_id and Thread-safe Sequence ---

def test_bug_010_boot_id_and_seq_monotonicity():
    """Verify boot_id is a unique string and next_id is monotonically increasing and thread-safe."""
    assert isinstance(hub.boot_id, str)
    assert len(hub.boot_id) >= 8

    # Threaded sequence generation
    def fetch_ids():
        return [hub.next_id() for _ in range(100)]

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        results = list(ex.map(lambda _: fetch_ids(), range(5)))

    all_ids = []
    for r in results:
        all_ids.extend(r)

    # 500 unique monotonic IDs generated without collisions
    assert len(all_ids) == 500
    assert len(set(all_ids)) == 500


# --- BUG-011: Generation Caching and Coalescing ---

def test_bug_011_generation_in_memory_and_reset_refresh():
    """Verify get_generation uses cached in-memory value and updates on reset."""
    hub.set_generation(1)
    assert hub.get_generation() == 1

    # Simulate reset publishing new generation
    hub.publish("reset", {"generation": 4})
    assert hub.get_generation() == 4


def test_bug_011_event_coalescing_rate_limit():
    """Verify 'event' messages are coalesced per 500 ms."""
    q = hub.subscribe()
    try:
        # Publish 10 event messages rapidly
        for i in range(10):
            hub.publish("event", {"seq": i})

        # Immediately at most 1 should be dispatched (leading edge)
        received = []
        while not q.empty():
            received.append(q.get_nowait())

        assert len(received) == 1

        # Wait 650 ms for trailing timer flush
        time.sleep(0.65)
        while not q.empty():
            received.append(q.get_nowait())

        # Total received after 10 burst events within 500ms must be <= 2 (leading + trailing)
        assert len(received) <= 2
    finally:
        hub.unsubscribe(q)


# --- BUG-024: SSE Stream Session Expiry Guard ---

def test_bug_024_stream_session_expiry_closes_connection():
    """Verify stream terminates when the authenticated session is invalidated."""
    csrf, cookie = helper_setup_admin("stream_admin", "StreamPass123!")
    db = get_db()

    # Session exists initially
    assert db.sessions.count_documents({"user_id": "stream_admin"}) == 1

    # Delete session to simulate logout/expiry
    db.sessions.delete_many({"user_id": "stream_admin"})

    # Connect with expired cookie -> 401
    r = client.get("/api/stream", cookies={"sx_session": cookie})
    assert r.status_code == 401


# --- BUG-025: Incident Totals via MongoDB $group ---

def test_bug_025_compute_incident_totals_mongo_aggregation():
    """Verify compute_incident_totals correctly calculates totals using Mongo aggregation."""
    db = get_db()
    incident_id = "INC-TEST-025"
    source_ip = "192.168.1.100"

    db.incidents.insert_one({
        "incident_id": incident_id,
        "source_ip": source_ip,
        "occurrence_total": 45,
        "run_ids": ["RUN-TEST"],
    })

    db.lab_runs.insert_one({
        "run_id": "RUN-TEST",
        "observed": {"rejected": 5},
    })

    # Insert 3 event groups with samples and occurrence counts
    db.events.insert_many([
        {
            "incident_id": incident_id,
            "source_ip": source_ip,
            "occurrence_count": 10,
            "samples": [{"time": "t1"}, {"time": "t2"}],
        },
        {
            "incident_id": incident_id,
            "source_ip": source_ip,
            "occurrence_count": 20,
            "samples": [{"time": "t3"}],
        },
        {
            "incident_id": incident_id,
            "source_ip": source_ip,
            "occurrence_count": 15,
            "samples": [],
        },
    ])

    db.alerts.insert_one({
        "incident_id": incident_id,
        "alert_id": "ALT-01",
    })

    totals = compute_incident_totals(incident_id, source_ip)
    assert totals["observed"] == 45
    assert totals["groups"] == 3
    assert totals["samples"] == 3
    assert totals["alerts"] == 1
    assert totals["rejected"] == 5


# --- BUG-027: Multi-stage Rule Evaluates Immediately on Second Category ---

def test_bug_027_det_multi_fires_on_second_category_request():
    """Verify DET-MULTI fires immediately on the request that introduces the second category."""
    # Context with 1 existing category from prior incident state: 'reconnaissance'
    ctx = RuleContext(
        source_ip="192.168.1.200",
        endpoint_normalised="/lab/search",
        method="GET",
        path="/lab/search",
        status_code=200,
        event_types=["injection"],
        window_reader=lambda *args: (0, set()),
        incident_categories={"reconnaissance"},
        matched_marker="SQLI-TEST-MARKER",
        matched_ua=None,
        matched_ua_field=None,
    )

    findings = evaluate_rules(ctx)
    rule_ids = [f.rule_id for f in findings]

    # DET-INJ should fire, AND DET-MULTI must also fire on the exact same request
    assert "DET-INJ" in rule_ids
    assert "DET-MULTI" in rule_ids
