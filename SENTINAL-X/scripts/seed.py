"""
scripts/seed.py — Populate the database with initial enterprise seed data:
- 5 RBAC Users (Admin, Senior Analyst, Junior Analyst, Commander, Auditor)
- Critical Enterprise Assets
- MITRE ATT&CK Enterprise Framework matrix techniques
- Threat Intelligence Indicators (Malicious IPs, Domains, Hashes)
- Realistic Initial Incidents, Alerts, Events, and Containment Records
"""
from __future__ import annotations

import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).parent.parent))

from models.database import engine, SessionLocal, Base
from models.tables import (
    User, Asset, Event, Alert, Incident, Detection, AttackTechnique,
    IncidentTechnique, ThreatIndicator, ResponseAction, BlockedSource, AuditLog
)
from services.auth import hash_password

def seed():
    print("[*] Creating database schema if not already present...")
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    try:
        # 1. Users
        print("[*] Seeding RBAC Users...")
        default_password = "SentinelLab#2026!"
        users_data = [
            {
                "username": "admin",
                "email": "admin@sentinel-x.local",
                "role": "admin",
                "password": default_password
            },
            {
                "username": "analyst1",
                "email": "lead.analyst@sentinel-x.local",
                "role": "analyst",
                "password": default_password
            },
            {
                "username": "analyst2",
                "email": "tier1.analyst@sentinel-x.local",
                "role": "analyst",
                "password": default_password
            },
            {
                "username": "commander",
                "email": "commander@sentinel-x.local",
                "role": "commander",
                "password": default_password
            },
            {
                "username": "auditor",
                "email": "auditor@sentinel-x.local",
                "role": "auditor",
                "password": default_password
            },
        ]

        users_map = {}
        for u in users_data:
            existing = db.query(User).filter_by(username=u["username"]).first()
            if not existing:
                user = User(
                    username=u["username"],
                    email=u["email"],
                    role=u["role"],
                    password_hash=hash_password(u["password"]),
                    is_active=True,
                    created_at=datetime.now(timezone.utc)
                )
                db.add(user)
                db.flush()
                users_map[u["username"]] = user
            else:
                users_map[u["username"]] = existing
        db.commit()

        # 2. Assets
        print("[*] Seeding Enterprise Assets...")
        assets_data = [
            {"name": "DC-CORP-01", "asset_type": "host", "ip_address": "192.168.1.10", "hostname": "dc-corp-01.corp.sentinel.local", "criticality": "critical", "description": "Primary Domain Controller and Active Directory"},
            {"name": "SQL-PROD-01", "asset_type": "database", "ip_address": "192.168.1.20", "hostname": "sql-prod-01.corp.sentinel.local", "criticality": "critical", "description": "Production Customer and Transaction Database"},
            {"name": "NGINX-EDGE-01", "asset_type": "host", "ip_address": "192.168.1.30", "hostname": "edge-gw.sentinel.local", "criticality": "high", "description": "Public Ingress Reverse Proxy and TLS Terminator"},
            {"name": "API-PAYMENT-01", "asset_type": "api", "ip_address": "192.168.1.40", "hostname": "api-internal.corp.sentinel.local", "criticality": "critical", "description": "Internal PCI Tokenized Payment Service"},
            {"name": "FS-CORP-02", "asset_type": "host", "ip_address": "192.168.1.25", "hostname": "fs-share.corp.sentinel.local", "criticality": "high", "description": "Corporate Confidential File Storage & SMB Share"},
            {"name": "SOC-MGT-01", "asset_type": "host", "ip_address": "192.168.1.50", "hostname": "soc-core.sentinel.local", "criticality": "high", "description": "Security Operations Center Management Host"},
            {"name": "WKSTN-FIN-042", "asset_type": "host", "ip_address": "192.168.1.105", "hostname": "wkstn-fin-042.corp.sentinel.local", "criticality": "medium", "description": "Finance Department Workstation (High Value Target)"},
        ]
        for a in assets_data:
            if not db.query(Asset).filter_by(name=a["name"]).first():
                db.add(Asset(**a, is_active=True))
        db.commit()

        # 3. MITRE ATT&CK Matrix Techniques
        print("[*] Seeding MITRE ATT&CK Enterprise Techniques...")
        attack_data = [
            {"technique_id": "T1595.002", "name": "Vulnerability Scanning", "tactic": "Reconnaissance", "description": "Automated scanning of endpoints for known vulnerabilities and flaws.", "url": "https://attack.mitre.org/techniques/T1595/002/"},
            {"technique_id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery", "description": "Adversaries attempt to get a listing of services running on remote hosts.", "url": "https://attack.mitre.org/techniques/T1046/"},
            {"technique_id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "description": "Exploitation of software vulnerabilities such as SQLi, RCE in exposed services.", "url": "https://attack.mitre.org/techniques/T1190/"},
            {"technique_id": "T1110.001", "name": "Password Guessing", "tactic": "Credential Access", "description": "Adversaries with no prior knowledge of passwords attempt to guess passwords.", "url": "https://attack.mitre.org/techniques/T1110/001/"},
            {"technique_id": "T1003.001", "name": "OS Credential Dumping: LSASS Memory", "tactic": "Credential Access", "description": "Dumping memory of the Local Security Authority Subsystem Service to obtain credentials.", "url": "https://attack.mitre.org/techniques/T1003/001/"},
            {"technique_id": "T1059.001", "name": "Command and Scripting Interpreter: PowerShell", "tactic": "Execution", "description": "Adversaries abuse PowerShell commands and scripts for execution.", "url": "https://attack.mitre.org/techniques/T1059/001/"},
            {"technique_id": "T1068", "name": "Exploitation for Privilege Escalation", "tactic": "Privilege Escalation", "description": "Exploitation of system software vulnerabilities to elevate access privileges.", "url": "https://attack.mitre.org/techniques/T1068/"},
            {"technique_id": "T1078", "name": "Valid Accounts", "tactic": "Defense Evasion", "description": "Adversaries obtain and abuse existing valid accounts for stealthy access.", "url": "https://attack.mitre.org/techniques/T1078/"},
            {"technique_id": "T1070.004", "name": "File Deletion", "tactic": "Defense Evasion", "description": "Deleting generated malware, artifacts, or logs to leave few forensic traces.", "url": "https://attack.mitre.org/techniques/T1070/004/"},
            {"technique_id": "T1021.002", "name": "Remote Services: SMB/Windows Admin Shares", "tactic": "Lateral Movement", "description": "Lateral movement leveraging Server Message Block file and printer sharing.", "url": "https://attack.mitre.org/techniques/T1021/002/"},
            {"technique_id": "T1114.002", "name": "Remote Email Collecting", "tactic": "Collection", "description": "Targeting and harvesting emails directly from mail servers and cloud tenants.", "url": "https://attack.mitre.org/techniques/T1114/002/"},
            {"technique_id": "T1048.003", "name": "Exfiltration Over Unencrypted Non-C2 Protocol", "tactic": "Exfiltration", "description": "Stealing sensitive data over alternative web, DNS, or socket protocols.", "url": "https://attack.mitre.org/techniques/T1048/003/"},
            {"technique_id": "T1486", "name": "Data Encrypted for Impact", "tactic": "Impact", "description": "Encrypting data on target systems to interrupt availability and extort ransom.", "url": "https://attack.mitre.org/techniques/T1486/"},
        ]
        for at in attack_data:
            if not db.query(AttackTechnique).filter_by(technique_id=at["technique_id"]).first():
                db.add(AttackTechnique(
                    **at,
                    dataset_version="v15.1",
                    dataset_date="2024-10-15"
                ))
        db.commit()

        # 4. Threat Intel Indicators
        print("[*] Seeding Threat Intel Indicators...")
        ti_data = [
            {"indicator": "198.51.100.24", "indicator_type": "ip", "source": "AlienVault OTX", "confidence": 92, "tags": ["c2", "cobalt_strike", "apt29"], "description": "Active Cobalt Strike Team Server staging IP"},
            {"indicator": "203.0.113.88", "indicator_type": "ip", "source": "AbuseIPDB", "confidence": 88, "tags": ["brute_force", "scanner", "mirai"], "description": "Mass SSH and RDP brute force scanner"},
            {"indicator": "185.220.101.5", "indicator_type": "ip", "source": "Tor Exit Project", "confidence": 80, "tags": ["tor_exit", "anonymizer"], "description": "Verified TOR High Bandwidth Exit Node"},
            {"indicator": "c2-command-network.xyz", "indicator_type": "domain", "source": "ThreatFox", "confidence": 95, "tags": ["c2", "ransomware"], "description": "Active BlackCat/ALPHV ransomware callback domain"},
            {"indicator": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "indicator_type": "hash", "source": "VirusTotal", "confidence": 99, "tags": ["dropper", "mimikatz"], "description": "Mimikatz LSASS memory dumper binary hash"},
        ]
        for ti in ti_data:
            if not db.query(ThreatIndicator).filter_by(indicator=ti["indicator"]).first():
                db.add(ThreatIndicator(
                    **ti,
                    is_active=True,
                    first_seen=datetime.now(timezone.utc) - timedelta(days=14),
                    last_seen=datetime.now(timezone.utc) - timedelta(hours=2)
                ))
        db.commit()

        # 5. Baseline Incidents, Alerts & Events for initial realistic SOC metrics
        print("[*] Seeding Initial SOC Demonstration Incidents & Alerts...")
        now = datetime.now(timezone.utc)
        
        # Scenario 1: Multi-stage Brute Force & Credential Access Attack
        src_ip_1 = "198.51.100.24"
        incident_1 = db.query(Incident).filter_by(source_ip=src_ip_1).first()
        if not incident_1:
            inc1 = Incident(
                campaign_id="camp-sec-001-bf-recon",
                source_ip=src_ip_1,
                title=f"Coordinated Brute Force & C2 Beaconing from {src_ip_1}",
                status="investigating",
                severity="critical",
                risk_score=94,
                risk_factors=[
                    {"factor": "Known C2 Threat Intel Match", "points": 40, "detail": "AlienVault OTX Cobalt Strike Match"},
                    {"factor": "High Frequency Failed Logins", "points": 30, "detail": "18 failed login attempts in 60s"},
                    {"factor": "Target Criticality: High", "points": 24, "detail": "Targeted DC-CORP-01 and NGINX-EDGE-01"}
                ],
                created_at=now - timedelta(minutes=45),
                updated_at=now - timedelta(minutes=5),
                last_event_at=now - timedelta(minutes=5),
                analyst_notes="Identified automated credential stuffing attempts against management portals. Host quarantined at perimeter.",
                is_demo=True
            )
            db.add(inc1)
            db.flush()

            # Map incident to ATT&CK
            db.add(IncidentTechnique(incident_id=inc1.id, technique_id="T1110.001", detection_rule="AUTH_BRUTE_FORCE", evidence={"attempts": 18, "target": "admin"}))
            db.add(IncidentTechnique(incident_id=inc1.id, technique_id="T1046", detection_rule="RECON_PORT_SCAN", evidence={"ports": [22, 80, 443, 3389, 8080]}))

            # Sample Events & Alerts
            evt1 = Event(
                source_ip=src_ip_1,
                source_port=54210,
                event_type="auth_failure",
                endpoint="/lab/login",
                method="POST",
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) ThreatSim/2.4",
                status_code=401,
                severity="high",
                risk_score=85,
                detection_rule="AUTH_BRUTE_FORCE",
                action="flagged",
                body_excerpt='{"username": "admin", "password": "***"}',
                timestamp=now - timedelta(minutes=40),
                ingest_received_at=now - timedelta(minutes=40),
                alert_committed_at=now - timedelta(minutes=40) + timedelta(milliseconds=85),
                is_demo=True
            )
            db.add(evt1)
            db.flush()

            alt1 = Alert(
                incident_id=inc1.id,
                event_id=evt1.id,
                source_ip=src_ip_1,
                rule_name="AUTH_BRUTE_FORCE",
                severity="high",
                risk_score=85,
                risk_factors=[{"factor": "Auth Failure Burst", "points": 85}],
                timestamp=now - timedelta(minutes=40),
                is_demo=True
            )
            db.add(alt1)

            # Response Action
            db.add(ResponseAction(
                incident_id=inc1.id,
                source_ip=src_ip_1,
                action_type="block",
                reason="Auto-containment triggered: C2 Threat Intel Match and Brute Force",
                triggered_by="auto",
                executed_at=now - timedelta(minutes=35)
            ))
            db.add(BlockedSource(
                source_ip=src_ip_1,
                reason="Auto-containment: Cobalt Strike C2 and Brute Force",
                rule_name="AUTH_BRUTE_FORCE",
                incident_id=inc1.id,
                blocked_at=now - timedelta(minutes=35),
                is_active=True
            ))

        # Scenario 2: Web App SQL Injection Probe
        src_ip_2 = "203.0.113.88"
        incident_2 = db.query(Incident).filter_by(source_ip=src_ip_2).first()
        if not incident_2:
            inc2 = Incident(
                campaign_id="camp-sec-002-sqli",
                source_ip=src_ip_2,
                title=f"SQL Injection Probe Against Customer Search API from {src_ip_2}",
                status="contained",
                severity="high",
                risk_score=78,
                risk_factors=[
                    {"factor": "SQL Injection Syntax Detected", "points": 50, "detail": "UNION SELECT payload intercepted"},
                    {"factor": "Known Scanner IP", "points": 28, "detail": "AbuseIPDB listed scanner"}
                ],
                created_at=now - timedelta(hours=2),
                updated_at=now - timedelta(minutes=30),
                last_event_at=now - timedelta(minutes=30),
                analyst_notes="Perimeter WAF and Sentinel-X ingest rule trapped payload. IP dynamically blocked.",
                is_demo=True
            )
            db.add(inc2)
            db.flush()

            db.add(IncidentTechnique(incident_id=inc2.id, technique_id="T1190", detection_rule="EXPLOIT_SQLI_PROBE", evidence={"payload": "' OR 1=1;--"}))

            evt2 = Event(
                source_ip=src_ip_2,
                source_port=49812,
                event_type="api_probe",
                endpoint="/lab/api/search",
                method="GET",
                user_agent="sqlmap/1.7.2#stable",
                status_code=400,
                severity="high",
                risk_score=78,
                detection_rule="EXPLOIT_SQLI_PROBE",
                action="blocked",
                body_excerpt="q=' UNION SELECT username, password_hash FROM users--",
                timestamp=now - timedelta(hours=2),
                ingest_received_at=now - timedelta(hours=2),
                alert_committed_at=now - timedelta(hours=2) + timedelta(milliseconds=62),
                is_demo=True
            )
            db.add(evt2)
            db.flush()

            alt2 = Alert(
                incident_id=inc2.id,
                event_id=evt2.id,
                source_ip=src_ip_2,
                rule_name="EXPLOIT_SQLI_PROBE",
                severity="high",
                risk_score=78,
                risk_factors=[{"factor": "SQLi Injection Syntax", "points": 78}],
                timestamp=now - timedelta(hours=2),
                is_demo=True
            )
            db.add(alt2)

            db.add(BlockedSource(
                source_ip=src_ip_2,
                reason="SQLi probe against API endpoint",
                rule_name="EXPLOIT_SQLI_PROBE",
                incident_id=inc2.id,
                blocked_at=now - timedelta(hours=2),
                is_active=True
            ))

        # Add initial Audit Logs
        db.add(AuditLog(
            action="SYSTEM_INIT",
            target_type="system",
            target_id="sentinel-x-core",
            detail={"version": "1.0.0", "engine": "SQLite/FastAPI"},
            source_ip="127.0.0.1",
            timestamp=now - timedelta(hours=3)
        ))
        db.add(AuditLog(
            action="USER_SEED",
            target_type="user",
            target_id="admin",
            detail={"role": "admin", "reason": "Initial platform provisioning"},
            source_ip="127.0.0.1",
            timestamp=now - timedelta(hours=3)
        ))

        db.commit()
        print("[+] Seed completed successfully!")
        print("    Demo accounts:")
        print("    - admin / SentinelLab#2026! (Admin)")
        print("    - analyst1 / SentinelLab#2026! (Senior SOC Analyst)")
        print("    - analyst2 / SentinelLab#2026! (Junior SOC Analyst)")
        print("    - commander / SentinelLab#2026! (Incident Commander)")
        print("    - auditor / SentinelLab#2026! (Compliance Auditor)")

    except Exception as e:
        db.rollback()
        print(f"[!] Error seeding database: {e}")
        raise
    finally:
        db.close()

if __name__ == "__main__":
    seed()
