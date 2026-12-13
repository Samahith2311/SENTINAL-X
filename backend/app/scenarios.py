# Scenario definitions per SPEC §15 and Phase 1
from typing import Any

SCENARIOS: list[dict[str, Any]] = [
    {
        "id": "auth-burst",
        "category": "authentication",
        "title": "Authentication Burst",
        "purpose": "Simulate rapid credential stuffing or brute force against the decoy login endpoint.",
        "expected_rules": ["DET-AUTH"],
        "target_paths": ["/lab/login"],
        "params": {
            "count": {"default": 8, "min": 5, "max": 20},
            "delay_ms": {"default": 150, "min": 0, "max": 1000},
        },
        "limits": {"max_requests": 25, "timeout_seconds": 30},
        "plan": [
            {
                "stage": "brute_force_login",
                "method": "POST",
                "path": "/lab/login",
                "count": 8,
                "delay_ms": 150,
                "body_template": {"username": "admin_{i}", "password": "SXLAB-AUTH-TEST-7f3a"},
            }
        ],
    },
    {
        "id": "auth-below-threshold",
        "category": "authentication",
        "title": "Authentication Below Threshold (Control)",
        "purpose": "Negative control verifying detector does not fire on normal login retry count (3 < 5).",
        "is_control": True,
        "expected_signal": "No alert expected",
        "expected_rules": [],
        "target_paths": ["/lab/login"],
        "params": {
            "count": {"default": 3, "min": 1, "max": 4},
            "delay_ms": {"default": 200, "min": 50, "max": 1000},
        },
        "limits": {"max_requests": 10, "timeout_seconds": 15},
        "plan": [
            {
                "stage": "normal_login_retries",
                "method": "POST",
                "path": "/lab/login",
                "count": 3,
                "delay_ms": 200,
                "body_template": {"username": "user_{i}", "password": "SXLAB-AUTH-TEST-7f3a"},
            }
        ],
    },
    {
        "id": "recon-probe",
        "category": "reconnaissance",
        "title": "Reconnaissance Path Probing",
        "purpose": "Probe common web server administration and diagnostic endpoints.",
        "expected_rules": ["DET-RECON"],
        "target_paths": ["/lab/*"],
        "params": {
            "count": {"default": 8, "min": 5, "max": 14},
            "delay_ms": {"default": 100, "min": 0, "max": 1000},
        },
        "limits": {"max_requests": 20, "timeout_seconds": 30},
        "plan": [
            {
                "stage": "decoy_path_probing",
                "method": "GET",
                "paths": [
                    "/lab/wp-login.php",
                    "/lab/phpmyadmin",
                    "/lab/server-status",
                    "/lab/api/v1/users",
                    "/lab/console",
                    "/lab/debug",
                    "/lab/old",
                    "/lab/test",
                ],
                "count": 8,
                "delay_ms": 100,
            }
        ],
    },
    {
        "id": "recon-sensitive-paths",
        "category": "reconnaissance",
        "title": "Sensitive Files Discovery",
        "purpose": "Probe high-value configuration and credential files (.env, .git, backup, config).",
        "expected_rules": ["DET-RECON"],
        "target_paths": ["/lab/.env", "/lab/.git/config", "/lab/backup", "/lab/config.json"],
        "params": {
            "count": {"default": 4, "min": 3, "max": 5},
            "delay_ms": {"default": 100, "min": 0, "max": 1000},
        },
        "limits": {"max_requests": 10, "timeout_seconds": 20},
        "plan": [
            {
                "stage": "sensitive_file_probing",
                "method": "GET",
                "paths": [
                    "/lab/.env",
                    "/lab/.git/config",
                    "/lab/backup",
                    "/lab/config.json",
                ],
                "count": 4,
                "delay_ms": 100,
            }
        ],
    },
    {
        "id": "recon-below-threshold",
        "category": "reconnaissance",
        "title": "Reconnaissance Below Threshold (Control)",
        "purpose": "Negative control verifying incidental 404s (3 non-sensitive paths < 5) do not trigger DET-RECON.",
        "is_control": True,
        "expected_signal": "No alert expected",
        "expected_rules": [],
        "target_paths": ["/lab/old", "/lab/test", "/lab/console"],
        "params": {
            "count": {"default": 3, "min": 1, "max": 4},
            "delay_ms": {"default": 200, "min": 50, "max": 1000},
        },
        "limits": {"max_requests": 10, "timeout_seconds": 15},
        "plan": [
            {
                "stage": "incidental_probes",
                "method": "GET",
                "paths": ["/lab/old", "/lab/test", "/lab/console"],
                "count": 3,
                "delay_ms": 200,
            }
        ],
    },
    {
        "id": "injection-sqli",
        "category": "injection",
        "title": "SQL Injection Marker",
        "purpose": "Simulate SQL injection probing using inert lab markers.",
        "expected_rules": ["DET-INJ"],
        "target_paths": ["/lab/search"],
        "params": {
            "count": {"default": 3, "min": 1, "max": 10},
            "delay_ms": {"default": 100, "min": 0, "max": 500},
        },
        "limits": {"max_requests": 10, "timeout_seconds": 15},
        "plan": [
            {
                "stage": "sqli_probes",
                "method": "GET",
                "path": "/lab/search?q=SXLAB-SQLI-TEST-7f3a' OR '1'='1",
                "count": 3,
                "delay_ms": 100,
            }
        ],
    },
    {
        "id": "injection-xss",
        "category": "injection",
        "title": "Cross-Site Scripting Marker",
        "purpose": "Simulate XSS testing using inert lab markers.",
        "expected_rules": ["DET-INJ"],
        "target_paths": ["/lab/search"],
        "params": {
            "count": {"default": 2, "min": 1, "max": 10},
            "delay_ms": {"default": 100, "min": 0, "max": 500},
        },
        "limits": {"max_requests": 10, "timeout_seconds": 15},
        "plan": [
            {
                "stage": "xss_probes",
                "method": "GET",
                "path": "/lab/search?q=<script>SXLAB-XSS-TEST-7f3a</script>",
                "count": 2,
                "delay_ms": 100,
            }
        ],
    },
    {
        "id": "injection-cmd",
        "category": "injection",
        "title": "Command Injection Marker",
        "purpose": "Simulate OS command injection probing using inert lab markers.",
        "expected_rules": ["DET-INJ"],
        "target_paths": ["/lab/search"],
        "params": {
            "count": {"default": 1, "min": 1, "max": 5},
            "delay_ms": {"default": 100, "min": 0, "max": 500},
        },
        "limits": {"max_requests": 5, "timeout_seconds": 10},
        "plan": [
            {
                "stage": "cmd_probe",
                "method": "GET",
                "path": "/lab/search?q=; SXLAB-CMD-TEST-7f3a",
                "count": 1,
                "delay_ms": 100,
            }
        ],
    },
    {
        "id": "injection-all",
        "category": "injection",
        "title": "All Injection Markers",
        "purpose": "Combined suite probing SQLi, XSS, and command injection markers.",
        "expected_rules": ["DET-INJ"],
        "target_paths": ["/lab/search"],
        "params": {
            "count": {"default": 6, "min": 3, "max": 12},
            "delay_ms": {"default": 100, "min": 0, "max": 500},
        },
        "limits": {"max_requests": 15, "timeout_seconds": 20},
        "plan": [
            {
                "stage": "all_injection_probes",
                "method": "GET",
                "paths": [
                    "/lab/search?q=SXLAB-SQLI-TEST-7f3a' OR '1'='1",
                    "/lab/search?q=' OR '1'='1",
                    "/lab/search?q=<script>SXLAB-XSS-TEST-7f3a</script>",
                    "/lab/search?q=<script>alert(1)</script>",
                    "/lab/search?q=; SXLAB-CMD-TEST-7f3a",
                    "/lab/search?q=; cat /etc/passwd",
                ],
                "count": 6,
                "delay_ms": 100,
            }
        ],
    },
    {
        "id": "request-burst",
        "category": "request rate",
        "title": "Request Rate Burst",
        "purpose": "High request volume exceeding rate threshold (60 requests in <10s vs 40 threshold).",
        "expected_rules": ["DET-RATE"],
        "target_paths": ["/lab/ping"],
        "params": {
            "count": {"default": 60, "min": 45, "max": 100},
            "delay_ms": {"default": 0, "min": 0, "max": 100},
        },
        "limits": {"max_requests": 100, "timeout_seconds": 30},
        "plan": [
            {
                "stage": "rate_burst",
                "method": "GET",
                "path": "/lab/ping",
                "count": 60,
                "delay_ms": 0,
            }
        ],
    },
    {
        "id": "request-below-threshold",
        "category": "request rate",
        "title": "Request Rate Below Threshold (Control)",
        "purpose": "Negative control verifying normal request rates (15 requests < 40) do not trigger DET-RATE.",
        "is_control": True,
        "expected_signal": "No alert expected",
        "expected_rules": [],
        "target_paths": ["/lab/ping"],
        "params": {
            "count": {"default": 15, "min": 5, "max": 30},
            "delay_ms": {"default": 50, "min": 10, "max": 500},
        },
        "limits": {"max_requests": 35, "timeout_seconds": 20},
        "plan": [
            {
                "stage": "normal_rate",
                "method": "GET",
                "path": "/lab/ping",
                "count": 15,
                "delay_ms": 50,
            }
        ],
    },
    {
        "id": "suspicious-ua-sqlmap",
        "category": "user agent",
        "title": "Scanner User-Agent (sqlmap)",
        "purpose": "Simulate automated scanner detection via X-Lab-Simulated-UA header.",
        "expected_rules": ["DET-UA"],
        "target_paths": ["/lab/ping"],
        "params": {
            "count": {"default": 5, "min": 1, "max": 10},
            "delay_ms": {"default": 100, "min": 0, "max": 500},
        },
        "limits": {"max_requests": 15, "timeout_seconds": 15},
        "plan": [
            {
                "stage": "sqlmap_ua_probes",
                "method": "GET",
                "path": "/lab/ping",
                "count": 5,
                "delay_ms": 100,
                "headers": {"X-Lab-Simulated-UA": "sqlmap/1.7#stable"},
            }
        ],
    },
    {
        "id": "suspicious-ua-nikto",
        "category": "user agent",
        "title": "Scanner User-Agent (nikto)",
        "purpose": "Simulate automated vulnerability scanner detection via Nikto signature.",
        "expected_rules": ["DET-UA"],
        "target_paths": ["/lab/ping"],
        "params": {
            "count": {"default": 5, "min": 1, "max": 10},
            "delay_ms": {"default": 100, "min": 0, "max": 500},
        },
        "limits": {"max_requests": 15, "timeout_seconds": 15},
        "plan": [
            {
                "stage": "nikto_ua_probes",
                "method": "GET",
                "path": "/lab/ping",
                "count": 5,
                "delay_ms": 100,
                "headers": {"X-Lab-Simulated-UA": "Mozilla/5.00 (Nikto/2.1.6)"},
            }
        ],
    },
    {
        "id": "api-enumeration",
        "category": "api abuse",
        "title": "Decoy API ID Enumeration",
        "purpose": "Probe API decoy sequentially across 15 distinct IDs (exceeds threshold 8).",
        "expected_rules": ["DET-API"],
        "target_paths": ["/lab/api/items/{id}"],
        "params": {
            "count": {"default": 15, "min": 10, "max": 20},
            "delay_ms": {"default": 100, "min": 0, "max": 500},
        },
        "limits": {"max_requests": 25, "timeout_seconds": 25},
        "plan": [
            {
                "stage": "id_enumeration",
                "method": "GET",
                "path_template": "/lab/api/items/{id}",
                "count": 15,
                "delay_ms": 100,
            }
        ],
    },
    {
        "id": "api-below-threshold",
        "category": "api abuse",
        "title": "API Below Threshold (Control)",
        "purpose": "Negative control verifying legitimate low-volume API usage (4 distinct IDs < 8).",
        "is_control": True,
        "expected_signal": "No alert expected",
        "expected_rules": [],
        "target_paths": ["/lab/api/items/{id}"],
        "params": {
            "count": {"default": 4, "min": 1, "max": 7},
            "delay_ms": {"default": 150, "min": 50, "max": 500},
        },
        "limits": {"max_requests": 10, "timeout_seconds": 15},
        "plan": [
            {
                "stage": "normal_api_calls",
                "method": "GET",
                "path_template": "/lab/api/items/{id}",
                "count": 4,
                "delay_ms": 150,
            }
        ],
    },
    {
        "id": "full-campaign",
        "category": "multi-stage",
        "title": "Multi-Stage Attack Campaign",
        "purpose": "Chained campaign combining authentication, recon, injection, rate burst, UA spoofing, and API abuse.",
        "expected_rules": ["DET-AUTH", "DET-RECON", "DET-INJ", "DET-RATE", "DET-UA", "DET-API", "DET-MULTI"],
        "target_paths": ["/lab/*"],
        "params": {
            "count": {"default": 94, "min": 70, "max": 150},
            "delay_ms": {"default": 100, "min": 0, "max": 500},
        },
        "limits": {"max_requests": 150, "timeout_seconds": 90},
        "plan": [
            {
                "stage": "campaign_recon",
                "method": "GET",
                "paths": [
                    "/lab/wp-login.php",
                    "/lab/phpmyadmin",
                    "/lab/server-status",
                    "/lab/api/v1/users",
                    "/lab/console",
                    "/lab/.env",
                    "/lab/.git/config",
                    "/lab/backup",
                ],
                "count": 8,
                "delay_ms": 50,
            },
            {
                "stage": "campaign_auth",
                "method": "POST",
                "path": "/lab/login",
                "count": 8,
                "delay_ms": 50,
                "body_template": {"username": "admin_{i}", "password": "SXLAB-AUTH-TEST-7f3a"},
            },
            {
                "stage": "campaign_injection",
                "method": "GET",
                "paths": [
                    "/lab/search?q=SXLAB-SQLI-TEST-7f3a' OR '1'='1",
                    "/lab/search?q=<script>SXLAB-XSS-TEST-7f3a</script>",
                    "/lab/search?q=; SXLAB-CMD-TEST-7f3a",
                ],
                "count": 3,
                "delay_ms": 50,
            },
            {
                "stage": "campaign_ua",
                "method": "GET",
                "path": "/lab/ping",
                "count": 3,
                "delay_ms": 50,
                "headers": {"X-Lab-Simulated-UA": "sqlmap/1.7#stable"},
            },
            {
                "stage": "campaign_api",
                "method": "GET",
                "path_template": "/lab/api/items/{id}",
                "count": 12,
                "delay_ms": 50,
            },
            {
                "stage": "campaign_rate",
                "method": "GET",
                "path": "/lab/ping",
                "count": 60,
                "delay_ms": 0,
            },
        ],
    },
]


# Normalize scenario metadata per SPEC §15 and Phase 4
for s in SCENARIOS:
    if "is_control" not in s:
        s["is_control"] = ("below-threshold" in s["id"]) or ("control" in s["id"].lower()) or ("control" in s.get("title", "").lower())
    if "expected_signal" not in s:
        s["expected_signal"] = "No alert expected" if s["is_control"] else "Alert expected"


def get_scenario(scenario_id: str) -> dict[str, Any] | None:
    for s in SCENARIOS:
        if s["id"] == scenario_id:
            return s
    return None
