# Live Runner Verification for all 16 REDLAB Scenarios against running backend (Port 8000)
import os
import sys
import time
from datetime import datetime, timezone, timedelta
import httpx

# Add backend to path for database access
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))
from app.database import get_db

BASE_URL = "http://127.0.0.1:8000"

def run_all():
    db = get_db()
    client = httpx.Client(base_url=BASE_URL, timeout=10.0)

    print("[*] Checking backend health...")
    r = client.get("/api/health")
    r.raise_for_status()
    print("[+] Health OK:", r.json())

    # Check whoami
    w = client.get("/lab/whoami").json()
    source_ip = w.get("source_ip", "127.0.0.1")
    print(f"[+] Client Source IP from /lab/whoami: {source_ip}")

    # Acknowledge REDLAB terms
    ack = client.post("/redlab/api/acknowledge", json={"version": "1.0", "accepted": True})
    print(f"[+] Acknowledgement: {ack.status_code}")

    # Fetch scenarios
    scenarios_resp = client.get("/redlab/api/scenarios").json()
    scenarios = scenarios_resp.get("scenarios", [])
    print(f"[+] Loaded {len(scenarios)} scenarios from backend.\n")

    results = []

    for sc in scenarios:
        sc_id = sc["id"]
        title = sc["title"]
        expected_rules = sorted(sc.get("expected_rules", []))
        plan = sc.get("plan", [])

        # Clean prior state for isolated deterministic test of scenario detector
        db.alerts.delete_many({})
        db.detection_windows.delete_many({})
        db.events.delete_many({})
        db.incidents.delete_many({})
        db.lab_runs.delete_many({})
        db.blocked_sources.delete_many({})

        # 1. Create Run via API
        create_res = client.post("/redlab/api/runs", json={
            "scenario_id": sc_id,
            "params": {k: v["default"] for k, v in sc.get("params", {}).items()}
        })
        
        if create_res.status_code != 200:
            print(f"[-] Failed to create run for {sc_id} (status {create_res.status_code}): {create_res.text}")
            results.append({
                "scenario": sc_id,
                "title": title,
                "sent": 0,
                "observed": 0,
                "fired": [],
                "expected": expected_rules,
                "match": "FAIL"
            })
            continue

        run_data = create_res.json()
        run_id = run_data["run_id"]
        
        # Set state to running
        client.patch(f"/redlab/api/runs/{run_id}", json={"state": "running"})
        total_sent = 0

        # 2. Execute Plan Dispatching Stages
        for stage in plan:
            method = stage.get("method", "GET").upper()
            count = stage.get("count", 1)
            stage_headers = {
                "X-Lab-Run-Id": run_id,
                "X-Lab-Scenario": sc_id,
                "X-Lab-Source": "redlab-runner"
            }
            if "headers" in stage:
                stage_headers.update(stage["headers"])
            if "simulated_ua" in stage:
                stage_headers["X-Lab-Simulated-UA"] = stage["simulated_ua"]

            if "paths" in stage:
                for p in stage["paths"]:
                    try:
                        if method == "POST":
                            client.post(p, headers=stage_headers)
                        else:
                            client.get(p, headers=stage_headers)
                    except Exception:
                        pass
                    total_sent += 1
                    if stage.get("delay_ms", 0) > 0:
                        time.sleep(min(stage["delay_ms"], 20) / 1000.0)

            elif "path_template" in stage:
                for idx in range(1, count + 1):
                    p = stage["path_template"].replace("{id}", str(idx))
                    try:
                        client.get(p, headers=stage_headers)
                    except Exception:
                        pass
                    total_sent += 1
                    if stage.get("delay_ms", 0) > 0:
                        time.sleep(min(stage["delay_ms"], 20) / 1000.0)

            else:
                p = stage.get("path", "/lab/ping")
                for i in range(1, count + 1):
                    body = None
                    if "body_template" in stage:
                        body = {k: v.replace("{i}", str(i)) if isinstance(v, str) else v for k, v in stage["body_template"].items()}
                    try:
                        if method == "POST":
                            client.post(p, json=body, headers=stage_headers)
                        else:
                            client.get(p, headers=stage_headers)
                    except Exception:
                        pass
                    total_sent += 1
                    if stage.get("delay_ms", 0) > 0:
                        time.sleep(min(stage["delay_ms"], 20) / 1000.0)

        # 3. Update Progress & Complete
        client.patch(f"/redlab/api/runs/{run_id}", json={
            "sent": total_sent,
            "state": "completed"
        })

        time.sleep(0.1)

        # 4. Fetch final run state and fired alerts
        final_res = client.get(f"/redlab/api/runs/{run_id}").json()
        observed = final_res.get("observed", {}).get("requests", 0)
        
        # Check alerts directly and from run outcome
        fired_alerts = list(db.alerts.find({"source_ip": source_ip}))
        rules_fired = sorted(list({a["rule_id"] for a in fired_alerts}))

        # Evaluate match
        is_control = len(expected_rules) == 0
        if is_control:
            match = "YES" if len(rules_fired) == 0 else "NO"
        else:
            match = "YES" if rules_fired == expected_rules else "NO"

        results.append({
            "scenario": sc_id,
            "title": title,
            "sent": total_sent,
            "observed": observed,
            "fired": rules_fired,
            "expected": expected_rules,
            "match": match
        })
        print(f"[{match}] {sc_id:<26} | sent={total_sent:<2} obs={observed:<2} | fired={str(rules_fired):<30} | expected={str(expected_rules)}")

    print("\n" + "="*80)
    print("PHASE 4 GATE RUNNER RESULTS TABLE")
    print("="*80)
    print("| Scenario ID | Sent | Observed | Rules Fired | Expected Rules | Match |")
    print("| :--- | :--- | :--- | :--- | :--- | :--- |")
    for r in results:
        fired_str = ", ".join(r["fired"]) if r["fired"] else "None"
        exp_str = ", ".join(r["expected"]) if r["expected"] else "None (Control)"
        print(f"| `{r['scenario']}` | {r['sent']} | {r['observed']} | `{fired_str}` | `{exp_str}` | **{r['match']}** |")

    return results

if __name__ == "__main__":
    run_all()
