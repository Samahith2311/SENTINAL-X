# System clock abstraction per SPEC §5 so tests can freeze and advance time
from datetime import datetime, timezone

_frozen_time: datetime | None = None


def now() -> datetime:
    if _frozen_time is not None:
        return _frozen_time
    return datetime.now(timezone.utc)


def set_clock(dt: datetime) -> None:
    global _frozen_time
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    _frozen_time = dt


def reset_clock() -> None:
    global _frozen_time
    _frozen_time = None


def as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
