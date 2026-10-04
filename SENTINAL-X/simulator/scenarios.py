"""
simulator/scenarios.py — Attack simulation scenario definitions.

Every scenario generates inert, simulated decoy probes against /lab/* endpoints.
They never execute actual exploits or harm target systems.
Targeting is constrained to loopback / lab targets only.
"""
from __future__ import annotations

from typing import Any, Dict, List


SCENARIOS: Dict[str, Dict[str, Any]] = {
    "auth_brute_force": {
        "id": "auth_brute_force",
        "name": "Credential Stuffing & Brute Force",
        "mitre_id": "T1110.001",
        "tactic": "Credential Access",
        "description": "Simulates automated credential guessing against login endpoints with realistic password lists and tool signatures.",
        "steps": [
            {"endpoint": "/lab/login", "method": "POST", "body": '{"username": "admin", "password": "Password123!"}', "simulated_ua": "Hydra/9.5 (https://github.com/vanhauser-thc/thc-hydra)"},
            {"endpoint": "/lab/login", "method": "POST", "body": '{"username": "admin", "password": "admin1234"}', "simulated_ua": "Hydra/9.5"},
            {"endpoint": "/lab/login", "method": "POST", "body": '{"username": "root", "password": "rootpassword"}', "simulated_ua": "Hydra/9.5"},
            {"endpoint": "/lab/login", "method": "POST", "body": '{"username": "administrator", "password": "Welcome2026!"}', "simulated_ua": "Hydra/9.5"},
            {"endpoint": "/lab/login", "method": "POST", "body": '{"username": "secops", "password": "ChangeMeNow!"}', "simulated_ua": "Hydra/9.5"},
            {"endpoint": "/lab/login", "method": "POST", "body": '{"username": "admin", "password": "Summer2026!"}', "simulated_ua": "Hydra/9.5"},
        ],
    },
    "recon_port_scan": {
        "id": "recon_port_scan",
        "name": "Decoy Directory & Vulnerability Reconnaissance",
        "mitre_id": "T1595.002",
        "tactic": "Reconnaissance",
        "description": "Simulates directory busting and automated path discovery across high-value decoy paths.",
        "steps": [
            {"endpoint": "/lab/admin", "method": "GET", "body": "", "simulated_ua": "gobuster/3.5.0"},
            {"endpoint": "/lab/backup", "method": "GET", "body": "", "simulated_ua": "gobuster/3.5.0"},
            {"endpoint": "/lab/.env", "method": "GET", "body": "", "simulated_ua": "gobuster/3.5.0"},
            {"endpoint": "/lab/config", "method": "GET", "body": "", "simulated_ua": "gobuster/3.5.0"},
            {"endpoint": "/lab/passwd", "method": "GET", "body": "", "simulated_ua": "gobuster/3.5.0"},
            {"endpoint": "/lab/phpmyadmin", "method": "GET", "body": "", "simulated_ua": "gobuster/3.5.0"},
            {"endpoint": "/lab/.git", "method": "GET", "body": "", "simulated_ua": "gobuster/3.5.0"},
            {"endpoint": "/lab/api/v1/internal", "method": "GET", "body": "", "simulated_ua": "gobuster/3.5.0"},
        ],
    },
    "injection_probe": {
        "id": "injection_probe",
        "name": "SQL & Command Injection Probing",
        "mitre_id": "T1190",
        "tactic": "Initial Access",
        "description": "Sends standardized, benign injection test tokens to decoy search and input endpoints.",
        "steps": [
            {"endpoint": "/lab/search?q=SXLAB-SQLI-TEST-a1f9", "method": "GET", "body": "", "simulated_ua": "sqlmap/1.7.2#stable"},
            {"endpoint": "/lab/search?q=SXLAB-CMDI-TEST-b4e2", "method": "GET", "body": "", "simulated_ua": "sqlmap/1.7.2#stable"},
            {"endpoint": "/lab/search?q=SXLAB-XSS-TEST-9c10", "method": "GET", "body": "", "simulated_ua": "sqlmap/1.7.2#stable"},
            {"endpoint": "/lab/search?q=SXLAB-SQLI-TEST-00ff", "method": "GET", "body": "", "simulated_ua": "sqlmap/1.7.2#stable"},
        ],
    },
    "rate_abuse_dos": {
        "id": "rate_abuse_dos",
        "name": "Endpoint Flood & Rate Abuse",
        "mitre_id": "T1499.002",
        "tactic": "Impact",
        "description": "Generates a rapid sequence of requests exceeding rate limits to trigger DoS defenses.",
        "steps": [
            {"endpoint": "/lab/ping", "method": "GET", "body": "", "simulated_ua": "StressTest/1.0"}
            for _ in range(12)
        ],
    },
    "api_enumeration": {
        "id": "api_enumeration",
        "name": "API Scraping & Object ID Enumeration",
        "mitre_id": "T1046",
        "tactic": "Discovery",
        "description": "Enumerates decoy API items in quick succession to simulate unauthorized data scraping.",
        "steps": [
            {"endpoint": f"/lab/api/items?id={i}", "method": "GET", "body": "", "simulated_ua": "Python-Scraper/3.13"}
            for i in range(1, 11)
        ],
    },
    "suspicious_scanner": {
        "id": "suspicious_scanner",
        "name": "Known Vulnerability Scanner Footprinting",
        "mitre_id": "T1595.002",
        "tactic": "Reconnaissance",
        "description": "Simulates well-known vulnerability scanner tool signatures (Nikto, ZGrab, Nmap) against lab endpoints.",
        "steps": [
            {"endpoint": "/lab/whoami", "method": "GET", "body": "", "simulated_ua": "Nikto/2.1.6 (OSVDB-3092)"},
            {"endpoint": "/lab/ping", "method": "GET", "body": "", "simulated_ua": "Nmap Scripting Engine (https://nmap.org/book/nse.html)"},
            {"endpoint": "/lab/search", "method": "GET", "body": "", "simulated_ua": "nuclei/v3.1.8 (https://github.com/projectdiscovery/nuclei)"},
        ],
    },
    "multistage_campaign": {
        "id": "multistage_campaign",
        "name": "Coordinated Multi-Stage Campaign (APT Simulation)",
        "mitre_id": "T1110, T1595, T1190, T1046",
        "tactic": "Multiple Tactics",
        "description": "Simulates an advanced adversary progressing across Reconnaissance -> Credential Access -> Injection -> API Enumeration to verify correlation engine compounding risk.",
        "steps": [
            # Phase 1: Recon
            {"endpoint": "/lab/admin", "method": "GET", "body": "", "simulated_ua": "gobuster/3.5.0"},
            {"endpoint": "/lab/.env", "method": "GET", "body": "", "simulated_ua": "gobuster/3.5.0"},
            {"endpoint": "/lab/backup", "method": "GET", "body": "", "simulated_ua": "gobuster/3.5.0"},
            # Phase 2: Brute Force
            {"endpoint": "/lab/login", "method": "POST", "body": '{"username": "admin", "password": "Password123!"}', "simulated_ua": "Hydra/9.5"},
            {"endpoint": "/lab/login", "method": "POST", "body": '{"username": "admin", "password": "WrongPassword2"}', "simulated_ua": "Hydra/9.5"},
            {"endpoint": "/lab/login", "method": "POST", "body": '{"username": "admin", "password": "WrongPassword3"}', "simulated_ua": "Hydra/9.5"},
            {"endpoint": "/lab/login", "method": "POST", "body": '{"username": "admin", "password": "WrongPassword4"}', "simulated_ua": "Hydra/9.5"},
            {"endpoint": "/lab/login", "method": "POST", "body": '{"username": "admin", "password": "WrongPassword5"}', "simulated_ua": "Hydra/9.5"},
            {"endpoint": "/lab/login", "method": "POST", "body": '{"username": "admin", "password": "WrongPassword6"}', "simulated_ua": "Hydra/9.5"},
            # Phase 3: Injection probe
            {"endpoint": "/lab/search?q=SXLAB-SQLI-TEST-99aa", "method": "GET", "body": "", "simulated_ua": "sqlmap/1.7.2"},
            # Phase 4: API Enumeration
            {"endpoint": "/lab/api/items?id=101", "method": "GET", "body": "", "simulated_ua": "Python-Scraper/3.13"},
            {"endpoint": "/lab/api/items?id=102", "method": "GET", "body": "", "simulated_ua": "Python-Scraper/3.13"},
            {"endpoint": "/lab/api/items?id=103", "method": "GET", "body": "", "simulated_ua": "Python-Scraper/3.13"},
            {"endpoint": "/lab/api/items?id=104", "method": "GET", "body": "", "simulated_ua": "Python-Scraper/3.13"},
            {"endpoint": "/lab/api/items?id=105", "method": "GET", "body": "", "simulated_ua": "Python-Scraper/3.13"},
            {"endpoint": "/lab/api/items?id=106", "method": "GET", "body": "", "simulated_ua": "Python-Scraper/3.13"},
        ],
    },
}
