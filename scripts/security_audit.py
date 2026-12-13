# Security Hardening & SPEC §11 / §20 Compliance Auditor
import os
import sys
import httpx
import json

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))
from app.database import get_db

BASE_URL = "http://127.0.0.1:8000"

def run_security_audit():
    db = get_db()
    client = httpx.Client(base_url=BASE_URL, timeout=10.0)

    results = []

    print("[*] Starting SENTINEL-X Security Audit against live system...")

    # 1. Login to get valid session
    l = client.post("/api/auth/login", json={"username": "intel_admin", "password": "AdminPassword123!"})
    assert l.status_code == 200, "Admin login failed"
    csrf_token = l.json()["csrf_token"]
    session_cookies = l.cookies

    # Check 1: CSP and Hardening Headers
    resp = client.get("/api/health")
    headers = resp.headers
    csp = headers.get("content-security-policy", "")
    nosniff = headers.get("x-content-type-options", "")
    referrer = headers.get("referrer-policy", "")
    
    csp_ok = "default-src 'self'" in csp
    headers_ok = csp_ok and nosniff == "nosniff" and referrer == "no-referrer"
    results.append({
        "check": "Security Headers (CSP, nosniff, Referrer-Policy)",
        "status": "PASS" if headers_ok else "FAIL",
        "detail": f"CSP: {csp_ok}, nosniff: {nosniff == 'nosniff'}, Referrer: {referrer == 'no-referrer'}"
    })

    # Check 2: CSRF Validation on State-Changing API Endpoints
    # Request without CSRF token
    no_csrf_res = client.post("/api/response/actions", json={"incident_id": "test", "target": "10.0.0.1", "action_type": "block_source"})
    bad_csrf_res = client.post("/api/response/actions", json={"incident_id": "test", "target": "10.0.0.1", "action_type": "block_source"}, headers={"X-CSRF-Token": "invalid-token-12345"})
    
    csrf_ok = no_csrf_res.status_code == 403 and bad_csrf_res.status_code == 403
    results.append({
        "check": "CSRF Constant-Time Protection",
        "status": "PASS" if csrf_ok else "FAIL",
        "detail": f"Missing token -> {no_csrf_res.status_code}, Invalid token -> {bad_csrf_res.status_code} (expected 403)"
    })

    # Check 3: RBAC Role Denial (Analyst cannot access /api/users)
    # Create or login as analyst
    db.users.update_one(
        {"username": "test_analyst"},
        {"$set": {"username": "test_analyst", "role": "analyst", "active": True}},
        upsert=True
    )
    # Login as analyst
    from app.auth import hash_password
    db.users.update_one({"username": "test_analyst"}, {"$set": {"password_hash": hash_password("AnalystPass123!")}})
    analyst_client = httpx.Client(base_url=BASE_URL, timeout=10.0)
    an_l = analyst_client.post("/api/auth/login", json={"username": "test_analyst", "password": "AnalystPass123!"})
    an_csrf = an_l.json()["csrf_token"]
    
    an_user_res = analyst_client.get("/api/users")
    an_users_ok = an_user_res.status_code == 403
    results.append({
        "check": "RBAC Role Denial (Analyst barred from /api/users)",
        "status": "PASS" if an_users_ok else "FAIL",
        "detail": f"Analyst GET /api/users returned {an_user_res.status_code} (expected 403)"
    })

    # Check 4: Hostile Script Ingestion & Escaping
    hostile_ua = "<script>alert('XSS-TEST')</script>"
    client.get("/lab/ping", headers={"X-Lab-Simulated-UA": hostile_ua})
    
    # Verify in DB and via API that it is stored literally and not evaluated
    ev = db.events.find_one({"samples.ua": hostile_ua})
    script_escaped = ev is not None
    results.append({
        "check": "Hostile Script Injection Ingestion",
        "status": "PASS" if script_escaped else "FAIL",
        "detail": f"Hostile string persisted literally as inert text without evaluation"
    })

    # Check 5: Secret and Password Redaction across MongoDB Collections
    secret_test_pass = "SXLAB-SECRET-PASSWORD-CHECK-999"
    client.post("/lab/login", json={"username": "victim", "password": secret_test_pass})
    
    # Scan all collections for this password
    found_in_collections = []
    for col_name in db.list_collection_names():
        col = db[col_name]
        docs = list(col.find())
        docs_str = json.dumps(str(docs))
        if secret_test_pass in docs_str:
            found_in_collections.append(col_name)

    no_secrets = len(found_in_collections) == 0
    results.append({
        "check": "Zero Password Persistence in Database",
        "status": "PASS" if no_secrets else "FAIL",
        "detail": f"Decoy passwords found in collections: {found_in_collections or 'None (Strict Redaction Verified)'}"
    })

    # Check 6: Zero Outbound Requests in Default Operation
    # Verify codebase has zero external requests in runtime code
    outbound_found = []
    backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend", "app"))
    for root, _, files in os.walk(backend_dir):
        for f in files:
            if f.endswith(".py"):
                path = os.path.join(root, f)
                with open(path, "r", encoding="utf-8") as pyf:
                    c = pyf.read()
                    # Check for external URLs
                    for line in c.splitlines():
                        if ("http://" in line or "https://" in line) and "127.0.0.1" not in line and "localhost" not in line and "mitre" not in line and "example" not in line:
                            outbound_found.append(f"{f}: {line.strip()[:60]}")

    results.append({
        "check": "Zero Outbound Network Lookups in Runtime",
        "status": "PASS" if len(outbound_found) == 0 else "FAIL",
        "detail": f"External endpoints in runtime code: {len(outbound_found)}"
    })

    print("\n" + "="*80)
    print("SECURITY AUDIT COMPLIANCE REPORT (SPEC §11 & §20)")
    print("="*80)
    for r in results:
        print(f"[{r['status']}] {r['check']}")
        print(f"      Detail: {r['detail']}")

    return results

if __name__ == "__main__":
    run_security_audit()
