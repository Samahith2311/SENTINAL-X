"""
services/containment.py — Application-level containment actions.

Blocking applies only to /lab/* routes.  The dashboard, admin API and
REDLAB UI are never blocked.  Expiry is configurable.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone, timedelta
from typing import Optional

from sqlalchemy.orm import Session

from config.settings import settings
from models.tables import BlockedSource, ResponseAction, AuditLog
from services import event_bus

logger = logging.getLogger(__name__)

# Configurable allowlist — IPs that are never blocked
_allowlist: list[str] = []


def set_allowlist(ips: list[str]) -> None:
    global _allowlist
    _allowlist = ips


async def apply_block(
    source_ip: str,
    rule_name: Optional[str],
    incident_id: Optional[str],
    db: Session,
    ttl_seconds: Optional[int] = None,
    triggered_by: str = "auto",
    approved_by: Optional[str] = None,
) -> Optional[BlockedSource]:
    """
    Block a source IP on /lab/* routes.

    Returns the BlockedSource row, or None if the IP is in the allowlist.
    """
    if source_ip in _allowlist:
        logger.info("Block skipped — %s is in allowlist", source_ip)
        return None

    ttl = ttl_seconds or settings.block_ttl_seconds
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=ttl)

    existing = db.query(BlockedSource).filter(
        BlockedSource.source_ip == source_ip
    ).first()

    if existing:
        existing.is_active = True
        existing.expires_at = expires_at
        existing.blocked_at = now
        existing.reason = f"Auto-blocked by rule: {rule_name}"
        existing.incident_id = incident_id
        block = existing
    else:
        block = BlockedSource(
            source_ip=source_ip,
            reason=f"Auto-blocked by rule: {rule_name}",
            rule_name=rule_name,
            incident_id=incident_id,
            blocked_at=now,
            expires_at=expires_at,
            is_active=True,
        )
        db.add(block)

    # Response action record
    action_row = ResponseAction(
        incident_id=incident_id,
        source_ip=source_ip,
        action_type="block",
        reason=f"Rule triggered: {rule_name}",
        triggered_by=triggered_by,
        approved_by=approved_by,
        executed_at=now,
        metadata_={"ttl_seconds": ttl, "expires_at": expires_at.isoformat()},
    )
    db.add(action_row)
    db.flush()

    await event_bus.broadcast("containment", {
        "action": "block",
        "source_ip": source_ip,
        "reason": f"Rule: {rule_name}",
        "expires_at": expires_at.isoformat(),
        "incident_id": incident_id,
    })
    logger.info("Blocked %s until %s (rule: %s)", source_ip, expires_at, rule_name)
    return block


async def apply_unblock(
    source_ip: str,
    db: Session,
    user_id: Optional[str] = None,
    analyst_ip: Optional[str] = None,
) -> bool:
    """
    Unblock a source IP.  Records an audit log entry.
    """
    block = db.query(BlockedSource).filter(
        BlockedSource.source_ip == source_ip,
        BlockedSource.is_active == True,
    ).first()
    if not block:
        return False

    block.is_active = False
    audit = AuditLog(
        user_id=user_id,
        action="unblock",
        target_type="blocked_source",
        target_id=block.id,
        detail={"source_ip": source_ip},
        source_ip=analyst_ip,
    )
    db.add(audit)
    db.flush()

    await event_bus.broadcast("containment", {
        "action": "unblock",
        "source_ip": source_ip,
    })
    return True


def expire_blocks(db: Session) -> int:
    """
    Deactivate blocks whose TTL has passed.
    Returns the count of expired blocks.
    """
    now = datetime.now(timezone.utc)
    expired = db.query(BlockedSource).filter(
        BlockedSource.is_active == True,
        BlockedSource.expires_at != None,
        BlockedSource.expires_at <= now,
    ).all()
    for b in expired:
        b.is_active = False
    db.commit()
    return len(expired)


def is_blocked(source_ip: str, db: Session) -> bool:
    block = db.query(BlockedSource).filter(
        BlockedSource.source_ip == source_ip,
        BlockedSource.is_active == True,
    ).first()
    if not block:
        return False
    if block.expires_at and block.expires_at <= datetime.now(timezone.utc):
        block.is_active = False
        db.commit()
        return False
    return True
