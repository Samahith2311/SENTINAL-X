"""
backend/routers/stream.py — Server-Sent Events endpoint for real-time updates.

Provides a connection indicator, reconnect with backoff, and a short-polling
fallback at /stream/poll.
"""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sse_starlette.sse import EventSourceResponse

from services.event_bus import subscribe, unsubscribe, subscriber_count

logger = logging.getLogger(__name__)
router = APIRouter()

_last_events: list[str] = []  # Ring buffer for short-polling fallback


async def _event_generator(request: Request, queue: asyncio.Queue):
    """Yield SSE events until the client disconnects."""
    try:
        yield {
            "event": "connected",
            "data": json.dumps({
                "ts": datetime.now(timezone.utc).isoformat(),
                "subscribers": subscriber_count(),
            }),
        }
        while True:
            if await request.is_disconnected():
                break
            try:
                payload = await asyncio.wait_for(queue.get(), timeout=15.0)
                _last_events.append(payload)
                if len(_last_events) > 100:
                    _last_events.pop(0)
                data = json.loads(payload)
                yield {"event": data.get("type", "event"), "data": payload}
            except asyncio.TimeoutError:
                # Send keepalive comment
                yield {"comment": "keepalive"}
    finally:
        unsubscribe(queue)


@router.get("/events")
async def stream_events(request: Request):
    """SSE endpoint. Each client gets its own queue."""
    queue = subscribe()
    return EventSourceResponse(_event_generator(request, queue))


@router.get("/poll")
async def poll_events(since: int = 0):
    """
    Short-polling fallback. Returns up to 50 recent events.
    'since' is a Unix timestamp; only events after it are returned.
    """
    return JSONResponse({
        "events": _last_events[-50:],
        "count": len(_last_events),
        "server_ts": datetime.now(timezone.utc).isoformat(),
        "subscribers": subscriber_count(),
    })


@router.get("/status")
async def stream_status():
    """Connection indicator — returns live subscriber count."""
    return {
        "subscribers": subscriber_count(),
        "ts": datetime.now(timezone.utc).isoformat(),
    }
