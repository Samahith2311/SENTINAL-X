# Dashboard aggregations API router per SPEC §13 and §14
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query

from app.auth import get_current_user
from app.clock import as_utc, now
from app.config import settings
from app.database import get_db
from app.risk import compute_effective_risk

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])

# range -> (bucket count, bucket seconds)
BUCKET_PLAN = {
    "15m": (15, 60),
    "1h": (30, 120),
    "24h": (48, 1800),
    "7d": (56, 10800),
}


def parse_time_range(range_str: str):
    current = now()
    if range_str == "15m":
        return current - timedelta(minutes=15)
    elif range_str == "1h":
        return current - timedelta(hours=1)
    elif range_str == "7d":
        return current - timedelta(days=7)
    # Default 24h
    return current - timedelta(hours=24)


@router.get("")
def get_dashboard_data(
    time_range: str = Query("24h", alias="range", pattern="^(15m|1h|24h|7d)$"),
    user: dict = Depends(get_current_user),
):
    db = get_db()
    current_time = now()
    start_time = parse_time_range(time_range)

    # 1. KPI: Occurrences and Groups
    ev_pipeline = [
        {"$match": {"last_seen": {"$gte": start_time}}},
        {
            "$group": {
                "_id": None,
                "total_occurrences": {"$sum": "$occurrence_count"},
                "total_groups": {"$sum": 1},
            }
        },
    ]
    ev_stats = list(db.events.aggregate(ev_pipeline))
    occurrences = ev_stats[0]["total_occurrences"] if ev_stats else 0
    groups = ev_stats[0]["total_groups"] if ev_stats else 0

    # 2. KPI: Open Alerts (split critical and high)
    crit_alerts = db.alerts.count_documents({"status": "new", "severity": "critical", "last_seen": {"$gte": start_time}})
    high_alerts = db.alerts.count_documents({"status": "new", "severity": "high", "last_seen": {"$gte": start_time}})
    total_open_alerts = db.alerts.count_documents({"status": "new", "last_seen": {"$gte": start_time}})

    # 3. Unified Active Incident Definition (open, investigating, contained) per BUG-012
    active_incidents_filter = {
        "status": {"$in": ["open", "investigating", "contained"]},
        "last_seen": {"$gte": start_time},
    }
    open_incidents_count = db.incidents.count_documents(active_incidents_filter)

    # 4. KPI: Active Blocks
    active_blocks_count = db.blocked_sources.count_documents({
        "expires_at": {"$gt": current_time},
    })

    # 5. KPI: Latency metrics (median / p95)
    latency_alerts = list(
        db.alerts.find(
            {"last_seen": {"$gte": start_time}, "detection_latency_ms": {"$gt": 0}},
            {"detection_latency_ms": 1},
        ).sort("detection_latency_ms", 1)
    )
    latencies = [a["detection_latency_ms"] for a in latency_alerts]
    n_samples = len(latencies)
    median_lat = 0.0
    p95_lat = 0.0
    if n_samples > 0:
        median_lat = latencies[n_samples // 2]
        p95_idx = int(0.95 * n_samples)
        p95_lat = latencies[min(p95_idx, n_samples - 1)]

    # 6. Incident Queue ordered by risk in the query per BUG-012
    raw_incidents = list(
        db.incidents.find(
            active_incidents_filter,
            {"_id": 0},
        ).sort([("risk_score", -1), ("last_seen", -1)])
    )
    incident_queue = []
    for inc in raw_incidents:
        eff_risk = compute_effective_risk(
            raw_score=inc.get("risk_score", 0),
            last_seen=inc.get("last_seen", current_time),
            status=inc.get("status", "open"),
            as_of=current_time,
        )
        inc["risk_effective"] = eff_risk
        incident_queue.append(inc)
    incident_queue.sort(key=lambda x: x["risk_effective"], reverse=True)

    # 7. Volume and risk trend over wall-clock aligned buckets (the last bucket is "now")
    bucket_count, bucket_seconds = BUCKET_PLAN.get(time_range, BUCKET_PLAN["24h"])
    epoch = int(current_time.timestamp())
    last_start_ts = epoch - (epoch % bucket_seconds)
    grid_start = datetime.fromtimestamp(
        last_start_ts - (bucket_count - 1) * bucket_seconds, tz=timezone.utc
    )
    grid_end = grid_start + timedelta(seconds=bucket_count * bucket_seconds)

    def bucket_index(ts):
        ts = as_utc(ts)
        if ts is None:
            return None
        idx = int((ts - grid_start).total_seconds() // bucket_seconds)
        return idx if 0 <= idx < bucket_count else None

    volume = []
    for i in range(bucket_count):
        b_start = grid_start + timedelta(seconds=i * bucket_seconds)
        volume.append({
            "ts": b_start.isoformat(),
            "time": b_start.strftime("%H:%M"),
            "low": 0, "medium": 0, "high": 0, "critical": 0,
            "total": 0, "blocked": 0, "alerts": 0,
        })

    for ev in db.events.find(
        {"last_seen": {"$gte": grid_start, "$lt": grid_end}},
        {"last_seen": 1, "severity": 1, "occurrence_count": 1, "action": 1},
    ):
        idx = bucket_index(ev.get("last_seen"))
        if idx is None:
            continue
        sev = (ev.get("severity") or "low").lower()
        sev = sev if sev in ("critical", "high", "medium", "low") else "low"
        cnt = ev.get("occurrence_count", 1)
        volume[idx][sev] += cnt
        volume[idx]["total"] += cnt
        if (ev.get("action") or "").lower() in ("blocked", "denied", "contained"):
            volume[idx]["blocked"] += cnt

    for al in db.alerts.find(
        {"last_seen": {"$gte": grid_start, "$lt": grid_end}},
        {"last_seen": 1},
    ):
        idx = bucket_index(al.get("last_seen"))
        if idx is not None:
            volume[idx]["alerts"] += 1

    # Campaign risk: an incident contributes its risk to every bucket it was active in.
    # After it goes quiet, open/investigating incidents decay on the 30 minute half-life
    # (same rule as the incident queue); contained or resolved ones stop contributing.
    incidents_in_range = list(db.incidents.find(
        {"last_seen": {"$gte": grid_start}},
        {"first_seen": 1, "last_seen": 1, "risk_score": 1, "status": 1},
    ))
    risk_trend = []
    for i in range(bucket_count):
        b_start = grid_start + timedelta(seconds=i * bucket_seconds)
        b_end = b_start + timedelta(seconds=bucket_seconds)
        sample_at = min(b_end, current_time)
        active = []
        decaying = []
        for inc in incidents_in_range:
            first = as_utc(inc.get("first_seen")) or as_utc(inc.get("last_seen"))
            last = as_utc(inc.get("last_seen"))
            if not last or first >= b_end:
                continue
            raw = inc.get("risk_score", 0)
            if last >= b_start:
                active.append(raw)
            elif inc.get("status") in ("open", "investigating"):
                eff = compute_effective_risk(raw, last, inc.get("status"), as_of=sample_at)
                if eff > 0:
                    decaying.append(eff)
        scores = active + decaying
        risk_trend.append({
            "ts": b_start.isoformat(),
            "time": b_start.strftime("%H:%M"),
            "max_risk": max(scores) if scores else 0,
            "avg_risk": round(sum(scores) / len(scores), 1) if scores else 0.0,
            "incidents": len(active),
        })

    # 8. Top Rules
    top_rules_pipeline = [
        {"$match": {"last_seen": {"$gte": start_time}}},
        {"$group": {"_id": "$rule_id", "count": {"$sum": "$occurrence_count"}}},
        {"$sort": {"count": -1}},
        {"$limit": 6},
    ]
    top_rules_res = list(db.alerts.aggregate(top_rules_pipeline))
    top_rules = [{"rule_id": r["_id"], "count": r["count"]} for r in top_rules_res]

    # 9. Active Containment with countdown
    active_blocks = list(
        db.blocked_sources.find(
            {"expires_at": {"$gt": current_time}},
            {"_id": 0},
        ).sort("expires_at", 1).limit(10)
    )
    for b in active_blocks:
        b["remaining_seconds"] = max(0, int((b["expires_at"] - current_time).total_seconds()))

    # 10. Live Event Feed using settings.MAX_LIVE_FEED_ITEMS
    recent_events = list(
        db.events.find(
            {"last_seen": {"$gte": start_time}},
            {"_id": 1, "source_ip": 1, "endpoint": 1, "method": 1, "event_type": 1, "severity": 1, "action": 1, "status_code": 1, "rule_ids": 1, "last_seen": 1},
        ).sort("last_seen", -1).limit(settings.MAX_LIVE_FEED_ITEMS)
    )
    event_feed = []
    for ev in recent_events:
        event_feed.append({
            "fingerprint": ev["_id"],
            "source_ip": ev.get("source_ip"),
            "endpoint": ev.get("endpoint"),
            "method": ev.get("method"),
            "event_type": ev.get("event_type"),
            "severity": ev.get("severity", "low"),
            "action": ev.get("action", "allowed"),
            "status_code": ev.get("status_code", 200),
            "rule_ids": ev.get("rule_ids", []),
            "time": ev.get("last_seen").isoformat() if hasattr(ev.get("last_seen"), "isoformat") else str(ev.get("last_seen")),
        })

    return {
        "time_range": time_range,
        "generated_at": current_time.isoformat(),
        "kpi": {
            "occurrences": occurrences,
            "event_groups": groups,
            "open_alerts": {
                "total": total_open_alerts,
                "critical": crit_alerts,
                "high": high_alerts,
            },
            "open_incidents": open_incidents_count,
            "active_blocks": active_blocks_count,
            "detection_latency": {
                "median_ms": median_lat,
                "p95_ms": p95_lat,
                "sample_count": n_samples,
            },
        },
        "volume": volume,
        "risk_trend": risk_trend,
        "incident_queue": incident_queue,
        "top_rules": top_rules,
        "active_containment": active_blocks,
        "live_feed": event_feed,
    }
