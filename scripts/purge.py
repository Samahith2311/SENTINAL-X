#!/usr/bin/env python3
"""SENTINEL-X Retention Purge Utility per SPEC §17.

Deletes expired events and detection windows based on TTL/retention config.
Deletes audit records older than RETENTION_DAYS_AUDIT ONLY when --include-audit is explicitly specified.
Preserves open incidents, alerts of open incidents, and response action history.
"""
import argparse
import os
import sys
from datetime import datetime, timezone, timedelta

# Ensure backend modules can be imported
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))
from app.database import get_db, init_db
from app.config import settings
from app.clock import now

def run_purge(include_audit: bool = False, dry_run: bool = False) -> dict:
    """Execute retention purge against MongoDB.
    Returns dictionary with deleted record counts per collection.
    """
    init_db()
    db = get_db()
    current_time = now()
    
    events_cutoff = current_time - timedelta(days=settings.RETENTION_DAYS_EVENTS)
    audit_cutoff = current_time - timedelta(days=settings.RETENTION_DAYS_AUDIT)

    counts = {
        "events_expired": 0,
        "detection_windows_expired": 0,
        "audit_logs_purged": 0,
    }

    # 1. Expired Events Query: either past expires_at or older than RETENTION_DAYS_EVENTS
    event_filter = {
        "$or": [
            {"expires_at": {"$lt": current_time}},
            {"last_seen": {"$lt": events_cutoff}},
        ]
    }
    counts["events_expired"] = db.events.count_documents(event_filter)

    # 2. Expired Detection Windows Query
    window_filter = {
        "$or": [
            {"expires_at": {"$lt": current_time}},
            {"bucket_end": {"$lt": events_cutoff}},
        ]
    }
    counts["detection_windows_expired"] = db.detection_windows.count_documents(window_filter)

    # 3. Audit Logs (Only if explicitly requested)
    if include_audit:
        audit_filter = {"timestamp": {"$lt": audit_cutoff}}
        counts["audit_logs_purged"] = db.audit_logs.count_documents(audit_filter)

    if dry_run:
        print("[DRY-RUN] Purge preview:")
        print(f"  - Expired events candidate: {counts['events_expired']}")
        print(f"  - Expired detection windows candidate: {counts['detection_windows_expired']}")
        print(f"  - Audit logs older than {settings.RETENTION_DAYS_AUDIT}d candidate: {counts['audit_logs_purged']} (include_audit={include_audit})")
        return counts

    # Execute Deletions
    del_events = db.events.delete_many(event_filter)
    del_windows = db.detection_windows.delete_many(window_filter)
    del_audit = 0

    if include_audit:
        del_audit_res = db.audit_logs.delete_many(audit_filter)
        del_audit = del_audit_res.deleted_count

    real_counts = {
        "events_purged": del_events.deleted_count,
        "detection_windows_purged": del_windows.deleted_count,
        "audit_logs_purged": del_audit,
    }

    # Record purge action in audit logs per SPEC §11
    from app.audit import log_audit_event
    log_audit_event(
        actor="system:purge",
        action="retention_purge",
        target="mongodb:retention",
        outcome="success",
        detail={
            "events_purged": del_events.deleted_count,
            "detection_windows_purged": del_windows.deleted_count,
            "audit_logs_purged": del_audit,
            "include_audit": include_audit,
        },
    )


    print("[+] Retention purge completed:")
    print(f"  - Events purged: {real_counts['events_purged']}")
    print(f"  - Detection windows purged: {real_counts['detection_windows_purged']}")
    print(f"  - Audit logs purged: {real_counts['audit_logs_purged']}")

    return real_counts


def main():
    parser = argparse.ArgumentParser(description="SENTINEL-X Retention Purge Utility")
    parser.add_argument(
        "--include-audit",
        action="store_true",
        default=False,
        help="Purge audit log records older than RETENTION_DAYS_AUDIT (default: False)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Simulate purge and print candidate counts without deleting records",
    )
    args = parser.parse_args()
    run_purge(include_audit=args.include_audit, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
