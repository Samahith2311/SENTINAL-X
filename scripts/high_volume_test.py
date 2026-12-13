# High-Volume Stress Test CLI per SPEC §18
import os
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))
os.environ["MONGODB_DATABASE"] = "sentinel_x_stress"

from fastapi.testclient import TestClient
from app.clock import reset_clock
from app.config import settings
from app.database import get_db, init_db, close_db
from app.main import app

def run_stress_test(total_requests: int = 2000):
    print("=" * 80)
    print(f"SENTINEL-X HIGH-VOLUME STRESS TEST (SPEC §18)")
    print(f"Generating {total_requests} in-process inert requests from single source IP")
    print("=" * 80)

    init_db()
    db = get_db()
    source_ip = "192.168.1.188"

    # Clean test collections
    for col in ["events", "detection_windows", "alerts", "incidents", "incident_logs", "lab_runs"]:
        db[col].delete_many({})

    db.settings.update_one(
        {"_id": "lab"},
        {"$set": {"lab_enabled": True, "reset_in_progress": False, "generation": 1, "allowlist": []}},
        upsert=True,
    )
    reset_clock()

    client = TestClient(app, client=(source_ip, 54321))

    print(f"[*] Dispatching {total_requests} GET /lab/ping requests...")
    start_time = time.perf_counter()

    for i in range(total_requests):
        resp = client.get("/lab/ping")
        if resp.status_code != 200:
            print(f"[ERROR] Request {i} failed with status {resp.status_code}: {resp.text}")
            sys.exit(1)

    duration = time.perf_counter() - start_time
    throughput = total_requests / duration if duration > 0 else 0

    print(f"[+] All {total_requests} requests processed in {duration:.3f}s")
    print(f"[+] Throughput: {throughput:.1f} req/s (average latency: {(duration/total_requests)*1000:.3f} ms/req)")

    # Queries
    events = list(db.events.find({"source_ip": source_ip}))
    total_counted = sum(ev.get("occurrence_count", 0) for ev in events)
    incidents = list(db.incidents.find({"source_ip": source_ip}))
    incident_id = incidents[0]["incident_id"] if incidents else ""
    logs = list(db.incident_logs.find({"incident_id": incident_id}))
    alerts = list(db.alerts.find({"source_ip": source_ip}))

    print("\n--- SPEC §18 Verification Assertions ---")

    # 1. Exact count
    count_ok = total_counted == total_requests
    print(f"[{'PASS' if count_ok else 'FAIL'}] Requests counted exactly: {total_counted} / {total_requests}")

    # 2. Event groups bounded
    groups_ok = len(events) <= 2
    print(f"[{'PASS' if groups_ok else 'FAIL'}] Event groups bounded: {len(events)} groups in MongoDB (aggregation working)")

    # 3. Exactly 1 incident
    incident_ok = len(incidents) == 1
    print(f"[{'PASS' if incident_ok else 'FAIL'}] Incidents created: {len(incidents)} (expected 1)")

    # 4. Exactly 1 incident log
    logs_ok = len(logs) == 1
    print(f"[{'PASS' if logs_ok else 'FAIL'}] Incident logs created: {len(logs)} (expected 1)")

    # 5. Bounded alerts
    alerts_ok = len(alerts) == 1 and alerts[0]["rule_id"] == "DET-RATE"
    print(f"[{'PASS' if alerts_ok else 'FAIL'}] Alerts bounded: {len(alerts)} alerts (expected 1 DET-RATE alert)")

    # 6. Sample capping per group
    samples_capped = all(len(ev.get("samples", [])) <= settings.EVENT_SAMPLE_LIMIT for ev in events)
    print(f"[{'PASS' if samples_capped else 'FAIL'}] Event sample limit enforced: {samples_capped} (cap: {settings.EVENT_SAMPLE_LIMIT})")

    # Cleanup test db
    for col in ["events", "detection_windows", "alerts", "incidents", "incident_logs", "lab_runs"]:
        db[col].delete_many({})
    close_db()

    all_passed = count_ok and groups_ok and incident_ok and logs_ok and alerts_ok and samples_capped
    print("\n" + "=" * 80)
    print(f"STRESS TEST RESULT: {'SUCCESS (ALL PASS)' if all_passed else 'FAILURE'}")
    print("=" * 80)
    return all_passed

if __name__ == "__main__":
    success = run_stress_test(2000)
    sys.exit(0 if success else 1)
