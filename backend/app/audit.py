# Append-only audit logger per SPEC §5, §11, §20 with SHA-256 canonical hash chain
import hashlib
import json
import threading
from datetime import datetime
from typing import Any

from app.clock import now
from app.database import get_db

_audit_lock = threading.Lock()
GENESIS_HASH = "0" * 64


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize audit fields to canonical UTF-8 bytes for hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def log_audit_event(
    actor: str,
    action: str,
    target: str,
    outcome: str = "success",
    detail: dict[str, Any] | None = None,
    source_ip: str = "127.0.0.1",
    ts: datetime | None = None,
) -> dict:
    """Write an append-only audit log entry linked to prior hash.

    Ensures no passwords, tokens, or raw cookies are recorded.
    Thread-safe execution serializes concurrent writers to ensure chain monotonicity.
    """
    db = get_db()
    raw_time = ts or now()
    # MongoDB BSON stores datetime in milliseconds; truncate microseconds to preserve hash fidelity
    current_time = raw_time.replace(microsecond=raw_time.microsecond - raw_time.microsecond % 1000)

    # Sanitise detail to ensure no secret leakage
    sanitised_detail: dict[str, Any] = {}
    if detail:
        for k, v in detail.items():
            k_lower = k.lower()
            if any(secret_term in k_lower for secret_term in ("password", "token", "secret", "cookie", "auth")):
                sanitised_detail[k] = "[REDACTED]"
            else:
                sanitised_detail[k] = str(v)[:256] if isinstance(v, str) else v

    with _audit_lock:
        # Fetch the most recent audit record to link the chain
        last_doc = db.audit_logs.find_one(sort=[("_id", -1)])
        if last_doc and "record_hash" in last_doc:
            previous_hash = last_doc["record_hash"]
        else:
            previous_hash = GENESIS_HASH

        canonical_payload = {
            "ts": current_time.isoformat(),
            "actor": actor[:64],
            "action": action[:64],
            "target": target[:128],
            "outcome": outcome[:32],
            "detail": sanitised_detail,
            "source_ip": source_ip[:64],
            "previous_hash": previous_hash,
        }

        record_hash = hashlib.sha256(_canonical_bytes(canonical_payload)).hexdigest()

        doc = {
            "ts": current_time,
            "actor": actor[:64],
            "action": action[:64],
            "target": target[:128],
            "outcome": outcome[:32],
            "detail": sanitised_detail,
            "source_ip": source_ip[:64],
            "previous_hash": previous_hash,
            "record_hash": record_hash,
        }
        db.audit_logs.insert_one(doc)

    doc["_id"] = str(doc.get("_id", ""))
    return doc


def verify_audit_chain(db=None) -> dict[str, Any]:
    """Verify integrity of all records in the audit log chain.

    Returns verification report detailing chain validity, record count, and
    tampering location if corrupted.
    """
    if db is None:
        db = get_db()

    records = list(db.audit_logs.find().sort("_id", 1))
    if not records:
        return {
            "valid": True,
            "count": 0,
            "head_hash": GENESIS_HASH,
            "verified_at": now().isoformat(),
            "details": "Audit chain is empty; genesis state intact.",
        }

    expected_prev = GENESIS_HASH

    for idx, r in enumerate(records):
        # 1. Verify previous_hash link
        actual_prev = r.get("previous_hash", "")
        if actual_prev != expected_prev:
            return {
                "valid": False,
                "broken_at_index": idx,
                "record_id": str(r.get("_id")),
                "error": f"Broken chain link at index {idx}: expected previous_hash '{expected_prev}', got '{actual_prev}'",
            }

        # 2. Recompute and verify record_hash
        ts_val = r.get("ts")
        ts_str = ts_val.isoformat() if isinstance(ts_val, datetime) else str(ts_val)

        canonical_payload = {
            "ts": ts_str,
            "actor": r.get("actor", ""),
            "action": r.get("action", ""),
            "target": r.get("target", ""),
            "outcome": r.get("outcome", ""),
            "detail": r.get("detail", {}),
            "source_ip": r.get("source_ip", ""),
            "previous_hash": actual_prev,
        }

        expected_record_hash = hashlib.sha256(_canonical_bytes(canonical_payload)).hexdigest()
        actual_record_hash = r.get("record_hash", "")

        if actual_record_hash != expected_record_hash:
            return {
                "valid": False,
                "broken_at_index": idx,
                "record_id": str(r.get("_id")),
                "error": f"Tampered record at index {idx}: expected hash '{expected_record_hash}', got '{actual_record_hash}'",
            }

        expected_prev = actual_record_hash

    return {
        "valid": True,
        "count": len(records),
        "head_hash": expected_prev,
        "verified_at": now().isoformat(),
        "details": f"All {len(records)} audit records cryptographically verified via SHA-256 chain.",
    }
