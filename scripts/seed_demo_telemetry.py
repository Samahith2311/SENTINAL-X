# Seed realistic historical telemetry across 24h window for rich SOC demonstration
from datetime import datetime, timezone, timedelta
from app.database import get_db, init_db

def seed_24h_telemetry():
    init_db()
    db = get_db()
    now_utc = datetime.now(timezone.utc)

    print(f"Seeding realistic 24-hour SOC demonstration telemetry (as of {now_utc.isoformat()})...")

    # Time offsets for past incidents and events
    t_18h = now_utc - timedelta(hours=18)
    t_12h = now_utc - timedelta(hours=12)
    t_6h = now_utc - timedelta(hours=6)
    t_2h = now_utc - timedelta(hours=2)
    t_now = now_utc - timedelta(minutes=10)

    # 1. 18h ago: Reconnaissance sweep
    inc_18 = {
        "incident_id": "INC-RECON-18H",
        "source_ip": "198.51.100.42",
        "status": "contained",
        "severity": "medium",
        "risk_score": 45,
        "risk_factors": [{"id": "category", "label": "Observed Categories", "points": 45, "detail": "reconnaissance"}],
        "categories": ["reconnaissance"],
        "rule_ids": ["DET-RECON"],
        "run_ids": ["run-demo-18h"],
        "technique_ids": ["T1595.002"],
        "asset_id": "asset-lab-decoy",
        "first_seen": t_18h,
        "last_seen": t_18h + timedelta(minutes=15),
        "occurrence_total": 45,
        "notes": [{"ts": now_utc, "author": "system", "text": "Historical reconnaissance sweep across sensitive decoy paths. Automatically contained."}],
        "response_state": "resolved",
    }
    db.incidents.update_one({"incident_id": inc_18["incident_id"]}, {"$set": inc_18}, upsert=True)

    db.events.update_one(
        {"_id": "fp:198.51.100.42:recon"},
        {
            "$set": {
                "source_ip": "198.51.100.42",
                "endpoint": "/lab/.env",
                "method": "GET",
                "status_code": 404,
                "event_type": "reconnaissance",
                "action": "pass",
                "severity": "medium",
                "rule_ids": ["DET-RECON"],
                "run_id": "run-demo-18h",
                "incident_id": "INC-RECON-18H",
                "occurrence_count": 45,
                "first_seen": t_18h,
                "last_seen": t_18h + timedelta(minutes=15),
                "expires_at": now_utc + timedelta(days=7),
            }
        },
        upsert=True,
    )

    # 2. 12h ago: Auth brute-force burst
    inc_12 = {
        "incident_id": "INC-AUTH-12H",
        "source_ip": "203.0.113.88",
        "status": "closed",
        "severity": "high",
        "risk_score": 70,
        "risk_factors": [{"id": "category", "label": "Observed Categories", "points": 70, "detail": "authentication"}],
        "categories": ["authentication"],
        "rule_ids": ["DET-AUTH"],
        "run_ids": ["run-demo-12h"],
        "technique_ids": ["T1110.001"],
        "asset_id": "asset-lab-decoy",
        "first_seen": t_12h,
        "last_seen": t_12h + timedelta(minutes=20),
        "occurrence_total": 85,
        "notes": [{"ts": now_utc, "author": "system", "text": "Credential stuffing burst targeting /lab/login."}],
        "response_state": "blocked",
    }
    db.incidents.update_one({"incident_id": inc_12["incident_id"]}, {"$set": inc_12}, upsert=True)

    db.events.update_one(
        {"_id": "fp:203.0.113.88:auth"},
        {
            "$set": {
                "source_ip": "203.0.113.88",
                "endpoint": "/lab/login",
                "method": "POST",
                "status_code": 401,
                "event_type": "authentication",
                "action": "pass",
                "severity": "high",
                "rule_ids": ["DET-AUTH"],
                "run_id": "run-demo-12h",
                "incident_id": "INC-AUTH-12H",
                "occurrence_count": 85,
                "first_seen": t_12h,
                "last_seen": t_12h + timedelta(minutes=20),
                "expires_at": now_utc + timedelta(days=7),
            }
        },
        upsert=True,
    )

    # 3. 6h ago: API Enumeration / Abuse
    inc_6 = {
        "incident_id": "INC-API-6H",
        "source_ip": "192.0.2.14",
        "status": "investigating",
        "severity": "medium",
        "risk_score": 55,
        "risk_factors": [{"id": "category", "label": "Observed Categories", "points": 55, "detail": "api abuse"}],
        "categories": ["api_abuse"],
        "rule_ids": ["DET-API"],
        "run_ids": ["run-demo-6h"],
        "technique_ids": ["T1059.007"],
        "asset_id": "asset-lab-decoy",
        "first_seen": t_6h,
        "last_seen": t_6h + timedelta(minutes=30),
        "occurrence_total": 60,
        "notes": [{"ts": now_utc, "author": "system", "text": "High rate API enumeration on user IDs."}],
        "response_state": "none",
    }
    db.incidents.update_one({"incident_id": inc_6["incident_id"]}, {"$set": inc_6}, upsert=True)

    db.events.update_one(
        {"_id": "fp:192.0.2.14:api"},
        {
            "$set": {
                "source_ip": "192.0.2.14",
                "endpoint": "/lab/api/v1/users",
                "method": "GET",
                "status_code": 200,
                "event_type": "api_abuse",
                "action": "pass",
                "severity": "medium",
                "rule_ids": ["DET-API"],
                "run_id": "run-demo-6h",
                "incident_id": "INC-API-6H",
                "occurrence_count": 60,
                "first_seen": t_6h,
                "last_seen": t_6h + timedelta(minutes=30),
                "expires_at": now_utc + timedelta(days=7),
            }
        },
        upsert=True,
    )

    # 4. 2h ago: Multi-vector SQLi injection campaign
    inc_2 = {
        "incident_id": "INC-INJ-2H",
        "source_ip": "198.51.100.77",
        "status": "open",
        "severity": "critical",
        "risk_score": 90,
        "risk_factors": [{"id": "category", "label": "Observed Categories", "points": 90, "detail": "injection, reconnaissance"}],
        "categories": ["injection", "reconnaissance"],
        "rule_ids": ["DET-INJ", "DET-RECON"],
        "run_ids": ["run-demo-2h"],
        "technique_ids": ["T1190"],
        "asset_id": "asset-lab-decoy",
        "first_seen": t_2h,
        "last_seen": t_2h + timedelta(minutes=10),
        "occurrence_total": 110,
        "notes": [{"ts": now_utc, "author": "system", "text": "SQL injection payloads detected across /lab/search."}],
        "response_state": "proposed",
    }
    db.incidents.update_one({"incident_id": inc_2["incident_id"]}, {"$set": inc_2}, upsert=True)

    db.events.update_one(
        {"_id": "fp:198.51.100.77:sqli"},
        {
            "$set": {
                "source_ip": "198.51.100.77",
                "endpoint": "/lab/search",
                "method": "GET",
                "status_code": 500,
                "event_type": "injection",
                "action": "pass",
                "severity": "critical",
                "rule_ids": ["DET-INJ"],
                "run_id": "run-demo-2h",
                "incident_id": "INC-INJ-2H",
                "occurrence_count": 110,
                "first_seen": t_2h,
                "last_seen": t_2h + timedelta(minutes=10),
                "expires_at": now_utc + timedelta(days=7),
            }
        },
        upsert=True,
    )

    print("Successfully seeded 24h SOC demonstration telemetry!")

if __name__ == "__main__":
    seed_24h_telemetry()

