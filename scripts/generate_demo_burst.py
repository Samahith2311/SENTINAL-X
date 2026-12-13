# Demo burst generator to trigger real SOC incident & alerts for Phase 3 verification
import urllib.request
import urllib.parse
import json
import time

BASE_URL = "http://127.0.0.1:8000"

def send_req(path, data=None, headers=None):
    url = f"{BASE_URL}{path}"
    h = headers or {}
    body = None
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=h)
    try:
        with urllib.request.urlopen(req) as response:
            return response.status, response.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")
    except Exception as e:
        return 0, str(e)

def main():
    print("--- Starting REDLAB Simulation Burst ---")

    # 1. Auth failure burst (triggers DET-AUTH: >= 5 auth failures)
    print("1. Sending 6 authentication brute force attempts...")
    for i in range(6):
        status, resp = send_req(
            "/lab/login",
            data={"username": "admin", "password": f"wrongpass{i}"},
            headers={"User-Agent": "python-requests/2.31.0"}
        )
        print(f"   Auth attempt {i+1}: HTTP {status}")
        time.sleep(0.05)

    # 2. Sensitive Recon probes (triggers DET-RECON: >= 3 sensitive paths)
    print("2. Sending sensitive path probes (.env, .git, admin)...")
    sensitive_paths = ["/lab/.env", "/lab/.git/config", "/lab/admin/backup.tar.gz", "/lab/config.json"]
    for path in sensitive_paths:
        status, resp = send_req(path, headers={"User-Agent": "curl/8.4.0"})
        print(f"   Recon {path}: HTTP {status}")
        time.sleep(0.05)

    # 3. Injection Marker probe (triggers DET-INJ)
    print("3. Sending SQL injection marker probe...")
    marker = "SXLAB-SQLI-TEST-a1b2"
    query = urllib.parse.quote(f"' OR 1=1 -- {marker}")
    status, resp = send_req(
        f"/lab/search?q={query}",
        headers={"User-Agent": "Mozilla/5.0"}
    )
    print(f"   SQLi probe: HTTP {status}")

    # 4. Probing with automated scanner user agent (triggers DET-UA)
    print("4. Sending scanner probe with sqlmap user agent...")
    status, resp = send_req(
        "/lab/ping",
        headers={"User-Agent": "sqlmap/1.7.11#stable (https://sqlmap.org)"}
    )
    print(f"   Scanner probe: HTTP {status}")

    print("--- Burst complete! Check Defense Center console. ---")

if __name__ == "__main__":
    main()
