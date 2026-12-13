# Verification of Phase 5 Gate Evidence against running backend
import os
import sys
import time
import httpx
import json

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))
from app.database import get_db

BASE_URL = "http://127.0.0.1:8000"

def verify_phase5():
    db = get_db()
    client = httpx.Client(base_url=BASE_URL, timeout=15.0)

    # 1. Login to obtain session
    login_res = client.post("/api/auth/login", json={
        "username": "intel_admin",
        "password": "AdminPassword123!"
    })
    if login_res.status_code != 200:
        print("[-] Login failed:", login_res.text)
        return

    csrf_token = login_res.json()["csrf_token"]
    auth_headers = {"X-CSRF-Token": csrf_token}

    print("[+] Successfully authenticated as admin on Defense Center.")

    # 2. Run full-campaign to populate live records
    print("[*] Dispatching full-campaign scenario...")
    client.post("/redlab/api/acknowledge", json={"version": "1.0", "accepted": True})
    
    # Reset any active runs or cooldown
    db.lab_runs.delete_many({})
    
    create_run = client.post("/redlab/api/runs", json={"scenario_id": "full-campaign"})
    run_id = create_run.json()["run_id"]
    client.patch(f"/redlab/api/runs/{run_id}", json={"state": "running"})

    sc_resp = client.get("/redlab/api/scenarios").json()
    full_sc = next(s for s in sc_resp["scenarios"] if s["id"] == "full-campaign")

    total_sent = 0
    for stage in full_sc["plan"]:
        method = stage.get("method", "GET").upper()
        count = stage.get("count", 1)
        headers = {
            "X-Lab-Run-Id": run_id,
            "X-Lab-Scenario": "full-campaign",
            "X-Lab-Source": "redlab-runner"
        }
        if "headers" in stage:
            headers.update(stage["headers"])
        if "simulated_ua" in stage:
            headers["X-Lab-Simulated-UA"] = stage["simulated_ua"]

        if "paths" in stage:
            for p in stage["paths"]:
                client.get(p, headers=headers)
                total_sent += 1
        elif "path_template" in stage:
            for idx in range(1, count + 1):
                p = stage["path_template"].replace("{id}", str(idx))
                client.get(p, headers=headers)
                total_sent += 1
        else:
            p = stage.get("path", "/lab/ping")
            for i in range(1, count + 1):
                body = None
                if "body_template" in stage:
                    body = {k: v.replace("{i}", str(i)) if isinstance(v, str) else v for k, v in stage["body_template"].items()}
                if method == "POST":
                    client.post(p, json=body, headers=headers)
                else:
                    client.get(p, headers=headers)
                total_sent += 1

    client.patch(f"/redlab/api/runs/{run_id}", json={"sent": total_sent, "state": "completed"})
    time.sleep(0.5)
    print(f"[+] Full campaign executed ({total_sent} requests).")

    # 3. Retrieve Latest Incident and ATT&CK mappings
    incidents_res = client.get("/api/incidents", headers=auth_headers).json()
    incidents = incidents_res.get("incidents", [])
    if not incidents:
        print("[-] No incidents found.")
        return

    inc = incidents[0]
    inc_id = inc["incident_id"]
    print(f"\n================================================================================")
    print(f"INCIDENT DETAILS: {inc_id}")
    print(f"================================================================================")
    print(f"Source IP       : {inc['source_ip']}")
    print(f"Risk Score      : {inc.get('risk_score', 0)} ({inc.get('risk_level', 'N/A')})")
    print(f"Status          : {inc['status']}")
    print(f"Rules Fired     : {inc.get('rules_fired', [])}")
    print(f"ATT&CK Techniques: {inc.get('technique_ids', [])}")


    # Verify MITRE Coverage endpoint
    cov_res = client.get("/api/attack/coverage", headers=auth_headers).json()
    print(f"ATT&CK Version  : STIX v{cov_res.get('attack_version')}")
    print(f"Mapped Count    : {cov_res.get('mapped_techniques_count')}")
    print(f"Active in SOC   : {cov_res.get('active_techniques_count')}")

    # 4. Attack Graph
    graph_res = client.get("/api/graph", headers=auth_headers).json()
    nodes = graph_res.get("nodes", [])
    edges = graph_res.get("edges", [])
    print(f"\n================================================================================")
    print(f"ATTACK GRAPH: {len(nodes)} NODES, {len(edges)} EDGES")
    print(f"================================================================================")
    for n in nodes:
        rec_ids = n.get("record_ids", [])
        print(f"- Node [{n['type'].upper()}]: {n['id']} | label='{n['label']}' | source_records={rec_ids}")
    print("\nEdges:")
    for e in edges:
        print(f"- Edge: {e['source']} ---> {e['target']} (type: {e.get('type')})")

    # 5. AI Analyst Investigation
    print(f"\n================================================================================")
    print(f"AI ANALYST INVESTIGATION FOR {inc_id}")
    print(f"================================================================================")
    analyst_res = client.post("/api/analyst/investigate", json={"incident_id": inc_id}, headers=auth_headers).json()
    observed = analyst_res.get("observed", [])
    interpretation = analyst_res.get("interpretation", [])
    proposals = analyst_res.get("proposed_actions", [])
    valid_refs_count = analyst_res.get("valid_references_count", 0)

    print(f"Citations Validated Count: {valid_refs_count}")
    print(f"Observed Evidence Items  : {len(observed)}")
    for o in observed:
        print(f"  * [Evidence] {o['text']} (citations: {o['refs']})")
    print(f"\nAnalytical Interpretation ({len(interpretation)}):")
    for interp in interpretation:
        print(f"  * [Confidence: {interp['confidence'].upper()}] {interp['text']}")
        print(f"    Basis citations: {interp['basis_refs']}")
        print(f"    Data gaps: {interp['gaps']}")
    print(f"\nProposed Actions ({len(proposals)}):")
    for p in proposals:
        print(f"  * Action: {p['action_type']} | Target: {p['target']} | Requires Approval: {p['requires_approval']}")
        print(f"    Rationale: {p['rationale']}")


    # 6. Incident Report Export
    print(f"\n================================================================================")
    print(f"EXPORTED INCIDENT REPORTS")
    print(f"================================================================================")
    rep_json_res = client.get(f"/api/incidents/{inc_id}/report?format=json", headers=auth_headers)
    rep_json = rep_json_res.json()
    json_bytes = len(rep_json_res.content)

    rep_md_res = client.get(f"/api/incidents/{inc_id}/report?format=md", headers=auth_headers)
    rep_md = rep_md_res.text
    md_bytes = len(rep_md_res.content)

    print(f"JSON Report Size : {json_bytes} bytes (Cap: 1,048,576 bytes) -> PASSED: {json_bytes < 1048576}")
    print(f"MD Report Size   : {md_bytes} bytes (Cap: 1,048,576 bytes) -> PASSED: {md_bytes < 1048576}")
    print(f"Truncated Status : {rep_json.get('truncated', False)}")
    print(f"Report Inc ID    : {rep_json.get('incident_id')}")
    print(f"Report Rules     : {rep_json.get('rules_fired')}")
    print(f"Report ATT&CK    : {rep_json.get('technique_ids')}")

if __name__ == "__main__":
    verify_phase5()

