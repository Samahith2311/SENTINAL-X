# Real-time SSE Hub and streaming endpoint per SPEC §5, §12
import asyncio
import json
import logging
import secrets
import threading
import time
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse

from app.auth import get_current_user
from app.database import get_db

logger = logging.getLogger(__name__)

router = APIRouter(tags=["realtime"])


class RealtimeHub:
    def __init__(self):
        self._subscribers: set[asyncio.Queue] = set()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._seq: int = 0
        self._seq_lock = threading.Lock()
        self.boot_id: str = secrets.token_hex(8)
        self._generation: int = 1
        self._generation_loaded: bool = False

        # Coalescing for 'event' messages per 500 ms (SPEC §12)
        self._coalesce_lock = threading.Lock()
        self._pending_event_data: Any = None
        self._last_event_time: float = 0.0
        self._event_timer: threading.Timer | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop):
        self._loop = loop

    def get_generation(self) -> int:
        if not self._generation_loaded:
            self.refresh_generation()
        return self._generation

    def refresh_generation(self) -> int:
        try:
            db = get_db()
            lab_doc = db.settings.find_one({"_id": "lab"}) or {}
            self._generation = int(lab_doc.get("generation", 1))
            self._generation_loaded = True
        except Exception:
            self._generation = 1
        return self._generation

    def set_generation(self, gen: int):
        self._generation = int(gen)
        self._generation_loaded = True

    def next_id(self) -> int:
        with self._seq_lock:
            self._seq += 1
            return self._seq

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=256)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue):
        self._subscribers.discard(q)

    def publish(self, event_type: str, data: Any):
        """Thread-safe publish to all active SSE subscribers."""
        if event_type == "reset" and isinstance(data, dict) and "generation" in data:
            self.set_generation(data["generation"])

        if not self._subscribers:
            return

        if event_type == "event":
            with self._coalesce_lock:
                now_ts = time.monotonic()
                self._pending_event_data = data
                if now_ts - self._last_event_time >= 0.5:
                    self._last_event_time = now_ts
                    self._broadcast("event", data)
                elif self._event_timer is None:
                    wait_time = max(0.01, 0.5 - (now_ts - self._last_event_time))
                    self._event_timer = threading.Timer(wait_time, self._flush_event)
                    self._event_timer.daemon = True
                    self._event_timer.start()
            return

        self._broadcast(event_type, data)

    def _flush_event(self):
        with self._coalesce_lock:
            data = self._pending_event_data
            self._pending_event_data = None
            self._event_timer = None
            self._last_event_time = time.monotonic()
        if data is not None and self._subscribers:
            self._broadcast("event", data)

    def _broadcast(self, event_type: str, data: Any):
        msg_id = self.next_id()
        gen = self.get_generation()
        payload = {
            "boot_id": self.boot_id,
            "id": msg_id,
            "generation": gen,
            "data": data,
        }
        sse_text = f"event: {event_type}\ndata: {json.dumps(payload, default=str)}\n\n"

        if self._loop and self._loop.is_running():
            for q in list(self._subscribers):
                try:
                    self._loop.call_soon_threadsafe(self._safe_put, q, sse_text)
                except Exception as e:
                    logger.debug("Failed to put message in subscriber queue: %s", e)
        else:
            for q in list(self._subscribers):
                self._safe_put(q, sse_text)

    def _safe_put(self, q: asyncio.Queue, msg: str):
        try:
            q.put_nowait(msg)
        except asyncio.QueueFull:
            try:
                q.get_nowait()
                q.put_nowait(msg)
            except Exception:
                logger.exception("Failed to replace message in full subscriber queue")


hub = RealtimeHub()


@router.get("/api/stream")
async def stream_events(
    request: Request,
    user: dict = Depends(get_current_user),
):
    """Server-Sent Events endpoint per SPEC §12. Requires authenticated session."""
    # Ensure hub has reference to running loop
    loop = asyncio.get_running_loop()
    hub.set_loop(loop)

    client_queue = hub.subscribe()

    async def event_generator():
        last_auth_check = time.monotonic()
        try:
            # Send initial connected event
            gen = hub.get_generation()
            init_payload = json.dumps({
                "boot_id": hub.boot_id,
                "id": hub.next_id(),
                "generation": gen,
                "data": {"status": "connected"},
            })
            yield f"event: health\ndata: {init_payload}\n\n"

            while True:
                # Wait for next event or 15s timeout for heartbeat
                try:
                    msg = await asyncio.wait_for(client_queue.get(), timeout=15.0)
                    yield msg
                except asyncio.TimeoutError:
                    # SPEC §12 & BUG-024: re-validate the session on each heartbeat; close stream when invalid
                    try:
                        from starlette.concurrency import run_in_threadpool
                        from app.auth import get_current_session
                        await run_in_threadpool(get_current_session, request)
                        last_auth_check = time.monotonic()
                    except Exception:
                        break
                    yield ": heartbeat\n\n"

                # Check if 15s have elapsed since last auth check even when messages stream continuously
                now_mono = time.monotonic()
                if now_mono - last_auth_check >= 15.0:
                    try:
                        from starlette.concurrency import run_in_threadpool
                        from app.auth import get_current_session
                        await run_in_threadpool(get_current_session, request)
                        last_auth_check = now_mono
                    except Exception:
                        break

                # Check if client disconnected
                if await request.is_disconnected():
                    break
        finally:
            hub.unsubscribe(client_queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
