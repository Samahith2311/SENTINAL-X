# Network aggregations API router per SPEC §13 and §14
from datetime import timedelta

from fastapi import APIRouter, Depends, Query

from app.auth import require_analyst
from app.clock import now
from app.database import get_db

router = APIRouter(prefix="/api/network", tags=["network"])


def parse_time_range(range_str: str):
    current = now()
    if range_str == "15m":
        return current - timedelta(minutes=15)
    elif range_str == "1h":
        return current - timedelta(hours=1)
    elif range_str == "7d":
        return current - timedelta(days=7)
    return current - timedelta(hours=24)


@router.get("/summary")
def get_network_summary(
    range: str = Query("24h", pattern="^(15m|1h|24h|7d)$"),
    user: dict = Depends(require_analyst),
):
    """Aggregate network telemetry over the events collection per SPEC §14."""
    db = get_db()
    start_time = parse_time_range(range)
    match_stage = {"$match": {"last_seen": {"$gte": start_time}}}

    # Top sources
    top_sources_pipeline = [
        match_stage,
        {
            "$group": {
                "_id": "$source_ip",
                "occurrences": {"$sum": "$occurrence_count"},
                "groups": {"$sum": 1},
                "blocked": {"$sum": {"$cond": [{"$eq": ["$action", "blocked"]}, "$occurrence_count", 0]}},
            }
        },
        {"$sort": {"occurrences": -1}},
        {"$limit": 10},
    ]
    sources_res = list(db.events.aggregate(top_sources_pipeline))
    top_sources = [
        {
            "source_ip": r["_id"],
            "occurrences": r["occurrences"],
            "groups": r["groups"],
            "blocked": r["blocked"],
        }
        for r in sources_res
    ]

    # Top endpoints
    top_endpoints_pipeline = [
        match_stage,
        {"$group": {"_id": "$endpoint", "occurrences": {"$sum": "$occurrence_count"}, "groups": {"$sum": 1}}},
        {"$sort": {"occurrences": -1}},
        {"$limit": 10},
    ]
    endpoints_res = list(db.events.aggregate(top_endpoints_pipeline))
    top_endpoints = [
        {"endpoint": r["_id"], "occurrences": r["occurrences"], "groups": r["groups"]}
        for r in endpoints_res
    ]

    # Methods
    methods_pipeline = [
        match_stage,
        {"$group": {"_id": "$method", "occurrences": {"$sum": "$occurrence_count"}}},
        {"$sort": {"occurrences": -1}},
    ]
    methods = [{"method": r["_id"], "count": r["occurrences"]} for r in db.events.aggregate(methods_pipeline)]

    # Status codes
    status_pipeline = [
        match_stage,
        {"$group": {"_id": "$status_code", "occurrences": {"$sum": "$occurrence_count"}}},
        {"$sort": {"occurrences": -1}},
    ]
    status_codes = [{"status_code": r["_id"], "count": r["occurrences"]} for r in db.events.aggregate(status_pipeline)]

    # Overall totals
    totals_pipeline = [
        match_stage,
        {
            "$group": {
                "_id": None,
                "total_occurrences": {"$sum": "$occurrence_count"},
                "total_groups": {"$sum": 1},
                "unique_sources": {"$addToSet": "$source_ip"},
                "unique_endpoints": {"$addToSet": "$endpoint"},
            }
        },
    ]
    totals_res = list(db.events.aggregate(totals_pipeline))
    if totals_res:
        t = totals_res[0]
        summary = {
            "total_occurrences": t.get("total_occurrences", 0),
            "total_groups": t.get("total_groups", 0),
            "distinct_sources": len(t.get("unique_sources", [])),
            "distinct_endpoints": len(t.get("unique_endpoints", [])),
        }
    else:
        summary = {
            "total_occurrences": 0,
            "total_groups": 0,
            "distinct_sources": 0,
            "distinct_endpoints": 0,
        }

    return {
        "range": range,
        "summary": summary,
        "top_sources": top_sources,
        "top_endpoints": top_endpoints,
        "methods": methods,
        "status_codes": status_codes,
    }
