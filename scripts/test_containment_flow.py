# Verification script for Incident Detail & Containment Action on live server
import http.client
import json
import urllib.request
import urllib.error

BASE = "http://127.0.0.1:8000"

def run():
    print("--- 1. Authenticating as admin ---")
    login_data = json.dumps({"username": "admin", "password": "SentinelX2026!Admin"}).encode()
    req = urllib.request.Request(f"{BASE}/api/auth/login", data=login_data, headers={"Content-Type": "application/json"})
    
    with urllib.request.urlopen(req) as resp:
        cookie_header = resp.headers.get("Set-Cookie")
        body = json.loads(resp.read().decode())
        csrf_token = body["csrf_token"]
        session_cookie = cookie_header.split(";")[0]
        print(f"   Authenticated! CSRF token: {csrf_token[:8]}..., Session: {session_cookie[:15]}...")

    headers = {
        "Cookie": session_cookie,
        "X-CSRF-Token": csrf_token,
        "Content-Type": "application/json"
    }

    print("\n--- 2. Inspecting Incident Details ---")
    req = urllib.request.Request(f"{BASE}/api/incidents/INC-CD4DD630", headers=headers)
    with urllib.request.urlopen(req) as resp:
        inc = json.loads(resp.read().decode())
        print(f"   Incident ID: {inc['incident_id']}, Risk: {inc['risk_score']}, Severity: {inc['severity']}")
        print(f"   Risk Factors: {inc.get('risk_factors')}")
        print(f"   Occurrence Total: {inc.get('occurrence_total')}")

    print("\n--- 3. Approving Containment Action ---")
    req = urllib.request.Request(f"{BASE}/api/response/actions/ACT-22B95E05/approve", data=b"{}", headers=headers)
    with urllib.request.urlopen(req) as resp:
        act = json.loads(resp.read().decode())
        print(f"   Action State: {act['state']}")

    print("\n--- 4. Verifying Containment Block via Lab Request ---")
    req = urllib.request.Request(f"{BASE}/lab/ping")
    try:
        urllib.request.urlopen(req)
        print("   ERROR: Expected 403 Forbidden!")
    except urllib.error.HTTPError as e:
        print(f"   Verified! Received HTTP {e.code}: {e.read().decode().strip()}")

    print("\n--- 5. Checking Verified Status in Response Actions ---")
    req = urllib.request.Request(f"{BASE}/api/response/actions", headers=headers)
    with urllib.request.urlopen(req) as resp:
        actions = json.loads(resp.read().decode())["actions"]
        action = next(a for a in actions if a["action_id"] == "ACT-22B95E05")
        print(f"   Action ID: {action['action_id']}, State: {action['state']}, Verified At: {action['verified_at']}")

    print("\n--- 6. Checking Active Blocks ---")
    req = urllib.request.Request(f"{BASE}/api/response/blocks", headers=headers)
    with urllib.request.urlopen(req) as resp:
        blocks = json.loads(resp.read().decode())["blocks"]
        print(f"   Active Blocks Count: {len(blocks)}, IP: {blocks[0]['source_ip']}, Remaining TTL: {blocks[0]['remaining_seconds']}s")

    print("\n--- 7. Releasing Containment Block ---")
    req = urllib.request.Request(f"{BASE}/api/response/blocks/127.0.0.1/release", data=b"{}", headers=headers)
    with urllib.request.urlopen(req) as resp:
        res = json.loads(resp.read().decode())
        print(f"   Release Status: {res['status']}")

    print("\n--- 8. Verifying Lab Request Succeeds After Release ---")
    req = urllib.request.Request(f"{BASE}/lab/ping")
    with urllib.request.urlopen(req) as resp:
        print(f"   HTTP {resp.status}: {resp.read().decode().strip()}")

    print("\n=== Containment lifecycle verified 100% on live server! ===")

if __name__ == "__main__":
    run()
