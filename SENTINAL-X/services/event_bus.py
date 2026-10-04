"""
services/event_bus.py — In-process SSE broadcast channel.

The Defense Center uses Server-Sent Events.  This module provides a simple
async broadcast queue that routers subscribe to and the ingest pipeline writes to.
"""
from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)

_subscribers: List[asyncio.Queue] = []


def subscribe() -> asyncio.Queue:
    """Register a new SSE subscriber and return its queue."""
    q: asyncio.Queue = asyncio.Queue(maxsize=200)
    _subscribers.append(q)
    return q


def unsubscribe(q: asyncio.Queue) -> None:
    """Remove a subscriber queue."""
    try:
        _subscribers.remove(q)
    except ValueError:
        pass


async def broadcast(event_type: str, data: Any) -> None:
    """Push a typed event to all current subscribers, dropping slow consumers."""
    payload = json.dumps({"type": event_type, "data": data, "ts": datetime.now(timezone.utc).isoformat()})
    dead = []
    for q in list(_subscribers):
        try:
            q.put_nowait(payload)
        except asyncio.QueueFull:
            dead.append(q)
            logger.warning("SSE subscriber queue full — dropping slow consumer")
    for q in dead:
        unsubscribe(q)


def subscriber_count() -> int:
    return len(_subscribers)
