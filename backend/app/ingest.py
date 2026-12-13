# Ingestion pipeline per SPEC §6 and §7
import hashlib
import logging
import time
from datetime import timedelta

from fastapi import Request

logger = logging.getLogger(__name__)

from app.clock import now
from app.config import settings
from app.database import get_db
from app.incidents import find_open_incident, get_or_create_open_incident, record_finding
from app.rules import (
    DECOY_PATHS,
    GENERIC_INJECTION_SHAPES,
    INERT_MARKER_REGEX,
    SCANNER_SIGNATURES,
    RuleContext,
    evaluate_rules,
)


def normalise_endpoint(path: str) -> str:
    """Normalise dynamic paths like /lab/api/items/123 -> /lab/api/items/{id}."""
    # Strip query parameters for endpoint normalisation
    base_path = path.split("?")[0].rstrip("/")
    if not base_path:
        return "/"

    parts = base_path.split("/")
    # Check for /lab/api/items/{id}
    if len(parts) >= 5 and parts[1] == "lab" and parts[2] == "api" and parts[3] == "items":
        parts[4] = "{id}"
        return "/".join(parts)
    return base_path


def check_containment(source_ip: str) -> tuple[str, dict | None]:
    """Check if source_ip is allowlisted, blocked, or rate limited.

    Returns (action, details):
      - ("allowed", None)
      - ("blocked", {until: ...})
      - ("rate_limited", {retry_after: 10})
    """
    from app.response import expire_stale_actions, is_ip_allowlisted

    if is_ip_allowlisted(source_ip):
        return "allowed", None

    db = get_db()
    current_time = now()

    # Blocked sources check
    block = db.blocked_sources.find_one({"source_ip": source_ip})
    if block:
        expires_at = block.get("expires_at")
        if expires_at and expires_at <= current_time:
            expire_stale_actions(current_time)
            return "allowed", None

        if expires_at and expires_at > current_time:
            if block.get("kind") == "rate_limit":
                current_sec = int(current_time.timestamp())
                min_sec = current_sec - 10
                pipeline = [
                    {
                        "$match": {
                            "source_ip": source_ip,
                            "category": "request_rate",
                            "bucket": {"$gte": min_sec},
                        }
                    },
                    {
                        "$group": {
                            "_id": None,
                            "total": {"$sum": "$count"},
                        }
                    },
                ]
                res = list(db.detection_windows.aggregate(pipeline))
                recent_requests = res[0]["total"] if res else 0
                if recent_requests >= settings.RATE_LIMIT_PER_10S:
                    return "rate_limited", {"retry_after": 10}
                return "allowed", None

            return "blocked", {"until": expires_at.isoformat()}

    return "allowed", None


def extract_matched_marker(text: str) -> str | None:
    """Check text for lab inert markers or generic injection shapes."""
    if not text:
        return None
    # Check for inert marker pattern
    m = INERT_MARKER_REGEX.search(text)
    if m:
        return m.group(0)
    # Check generic shapes
    for shape in GENERIC_INJECTION_SHAPES:
        if shape.search(text):
            return text[:120]
    return None


def extract_matched_ua(ua: str) -> str | None:
    """Check user agent string against scanner signatures."""
    if not ua:
        return None
    ua_lower = ua.lower()
    for sig in SCANNER_SIGNATURES:
        if sig in ua_lower:
            return sig
    return None


def create_window_reader():
    """Create a window reader function that aggregates detection_windows over the DB."""
    db = get_db()

    def window_reader(source_ip: str, category: str, seconds: int) -> tuple[int, set[str]]:
        current_bucket = int(now().timestamp())
        min_bucket = current_bucket - seconds

        pipeline = [
            {
                "$match": {
                    "source_ip": source_ip,
                    "category": category,
                    "bucket": {"$gte": min_bucket},
                }
            },
            {
                "$group": {
                    "_id": None,
                    "total_count": {"$sum": "$count"},
                    "all_keys": {"$push": "$keys"},
                }
            },
        ]
        results = list(db.detection_windows.aggregate(pipeline))
        if not results:
            return 0, set()

        total = results[0].get("total_count", 0)
        all_keys = results[0].get("all_keys", [])
        flattened_keys = set()
        for k_list in all_keys:
            if isinstance(k_list, list):
                flattened_keys.update(k_list)
        return total, flattened_keys

    return window_reader


def process_lab_request(
    request: Request,
    raw_path: str,
    method: str,
    status_code: int,
    username: str | None = None,
    item_id: str | None = None,
    raw_query: str = "",
    body_excerpt: str = "",
) -> tuple[str, str, dict | None]:
    """Execute steps 3-9 of ingestion pipeline.

    Returns:
      (action, fingerprint, containment_detail)
    """
    receipt_time = time.monotonic()
    current_time = now()
    db = get_db()

    # 2. Source IP
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host

    # Exempt endpoints skip steps 3-8
    path_no_query = raw_path.split("?")[0]
    if path_no_query in ("/lab/whoami", "/lab/health"):
        return "allowed", "", None

    # 3. Containment
    action, detail = check_containment(source_ip)

    # 4. Run attribution
    run_id = request.headers.get("x-lab-run-id")
    flags: list[str] = []
    run_doc = None
    if run_id:
        run_doc = db.lab_runs.find_one({"run_id": run_id})
        if not run_doc:
            flags.append("unregistered_run")
            run_id = None
        else:
            # Check state
            if run_doc.get("state") not in ("ready", "running"):
                db.lab_runs.update_one({"run_id": run_id}, {"$inc": {"observed.rejected": 1}})
                return "rejected_cancelled", "", {"error": "run_cancelled"}
            max_requests = run_doc.get("limits", {}).get("max_requests", settings.LAB_MAX_REQUESTS_PER_RUN)
            current_obs = run_doc.get("observed", {}).get("requests", 0)
            if current_obs >= max_requests:
                db.lab_runs.update_one({"run_id": run_id}, {"$inc": {"observed.rejected": 1}})
                return "rejected_budget", "", {"error": "run_budget_exceeded"}

            # Mark run as running if was ready and increment observed counts
            inc_dict = {"observed.requests": 1}
            if action == "blocked":
                inc_dict["observed.blocked"] = 1
            elif action == "rate_limited":
                inc_dict["observed.rate_limited"] = 1

            db.lab_runs.update_one(
                {"run_id": run_id},
                {
                    "$set": {"state": "running"},
                    "$inc": inc_dict,
                },
            )
            # The REDLAB runner never PATCHes state=running, so the first
            # observed request is the run's start. Filter keeps it set-once.
            if not run_doc.get("started_at"):
                db.lab_runs.update_one(
                    {"run_id": run_id, "started_at": None},
                    {"$set": {"started_at": current_time}},
                )
    else:
        flags.append("unregistered_run")

    # 5. Classify and Sanitise
    normalised = normalise_endpoint(raw_path)
    event_types: set[str] = {"request"}
    categories: set[str] = {"request_rate"}

    # Detection checks
    if path_no_query == "/lab/login":
        event_types.add("auth_failed")
        categories.add("authentication")

    if path_no_query in DECOY_PATHS:
        event_types.add("recon_probe")
        categories.add("reconnaissance")

    # Marker check across query, path, and body excerpt
    matched_marker = (
        extract_matched_marker(raw_query)
        or extract_matched_marker(raw_path)
        or (extract_matched_marker(body_excerpt) if body_excerpt else None)
    )
    if matched_marker:
        event_types.add("injection_marker")
        categories.add("injection")

    # UA check
    simulated_ua = request.headers.get("x-lab-simulated-ua")
    real_ua = request.headers.get("user-agent", "")
    matched_ua = extract_matched_ua(simulated_ua) if simulated_ua else None
    matched_ua_field = "X-Lab-Simulated-UA" if matched_ua else None
    if not matched_ua:
        matched_ua = extract_matched_ua(real_ua)
        matched_ua_field = "User-Agent" if matched_ua else None

    if matched_ua:
        event_types.add("suspicious_ua")
        categories.add("user_agent")

    # API check
    if path_no_query.startswith("/lab/api/items"):
        event_types.add("api_call")
        categories.add("api_abuse")
        if status_code >= 400:
            categories.add("api_4xx")

    # Primary event type for fingerprinting
    primary_event_type = sorted(event_types)[0]
    minute_bucket = current_time.replace(second=0, microsecond=0)

    # 6. Upsert Event Group
    fp_raw = f"{source_ip}|{normalised}|{method}|{primary_event_type}|{status_code}|{run_id}|{minute_bucket.isoformat()}"
    fingerprint = hashlib.sha1(fp_raw.encode("utf-8")).hexdigest()

    sample = {
        "ts": current_time,
        "path": raw_path[:200],
        "query_excerpt": raw_query[:120] if raw_query else "",
        "ua": (simulated_ua or real_ua)[:200],
        "step": request.headers.get("x-lab-step", ""),
        "matched_field": matched_marker or matched_ua or "",
    }
    if username:
        sample["username"] = username[:32]
    if body_excerpt:
        sample["body_excerpt"] = body_excerpt[:120]

    # Open incident lookup for association: attach to open incident if one exists
    incident = find_open_incident(source_ip, run_id)
    incident_id = incident.get("incident_id") if incident else None

    set_on_insert = {
        "source_ip": source_ip,
        "endpoint": normalised,
        "method": method,
        "status_code": status_code,
        "event_type": primary_event_type,
        "action": action,
        "severity": "low",
        "rule_ids": [],
        "run_id": run_id,
        "flags": flags,
        "expires_at": current_time + timedelta(days=settings.RETENTION_DAYS_EVENTS),
    }

    event_upsert = {
        "$inc": {"occurrence_count": 1},
        "$min": {"first_seen": current_time},
        "$max": {"last_seen": current_time},
        "$push": {"samples": {"$each": [sample], "$slice": -settings.EVENT_SAMPLE_LIMIT}},
    }
    if incident_id:
        event_upsert["$set"] = {"incident_id": incident_id}
    else:
        set_on_insert["incident_id"] = None

    event_upsert["$setOnInsert"] = set_on_insert

    db.events.update_one({"_id": fingerprint}, event_upsert, upsert=True)

    # 7. Update detection_windows (1-second buckets)
    bucket_sec = int(current_time.timestamp())
    ttl_expires = current_time + timedelta(hours=1)

    for cat in categories:
        win_id = f"{source_ip}|{cat}|{bucket_sec}"
        win_update: dict = {
            "$inc": {"count": 1},
            "$setOnInsert": {
                "source_ip": source_ip,
                "category": cat,
                "bucket": bucket_sec,
                "expires_at": ttl_expires,
            },
        }
        # Add distinct key if applicable
        distinct_key = None
        if cat == "reconnaissance":
            distinct_key = path_no_query
        elif cat == "api_abuse" and item_id:
            distinct_key = item_id

        if distinct_key:
            win_update["$addToSet"] = {"keys": distinct_key}

        db.detection_windows.update_one({"_id": win_id}, win_update, upsert=True)

    # 8. Evaluate rules
    window_reader = create_window_reader()
    current_categories = set(incident.get("categories", [])) if incident else set()

    ctx = RuleContext(
        source_ip=source_ip,
        endpoint_normalised=normalised,
        method=method,
        path=raw_path,
        status_code=status_code,
        event_types=event_types,
        window_reader=window_reader,
        incident_categories=current_categories,
        matched_marker=matched_marker,
        matched_ua=matched_ua,
        matched_ua_field=matched_ua_field,
    )

    findings = evaluate_rules(ctx)
    latency_ms = round((time.monotonic() - receipt_time) * 1000, 2)

    if findings:
        if not incident:
            prior_events = list(db.events.find({
                "source_ip": source_ip,
                "incident_id": None,
                "last_seen": {"$gte": current_time - timedelta(minutes=settings.CORRELATION_WINDOW_MINUTES)},
            }))
            prior_count = sum(ev.get("occurrence_count", 1) for ev in prior_events)
            incident = get_or_create_open_incident(source_ip, run_id)
            incident_id = incident.get("incident_id")
            if prior_count > 0:
                db.incidents.update_one(
                    {"incident_id": incident_id},
                    {"$inc": {"occurrence_total": prior_count}},
                )
                db.incident_logs.update_one(
                    {"incident_id": incident_id},
                    {"$inc": {"totals.observed": prior_count}},
                )
            # Retroactively associate recent events from this source IP that had no incident
            db.events.update_many(
                {
                    "source_ip": source_ip,
                    "incident_id": None,
                    "last_seen": {"$gte": current_time - timedelta(minutes=settings.CORRELATION_WINDOW_MINUTES)},
                },
                {"$set": {"incident_id": incident_id}},
            )

        for f in findings:
            cat_norm = f.category.replace(" ", "_")
            if f.category in ("multi-stage", "request rate") or cat_norm in categories or f.category in categories:
                record_finding(incident, f, evidence_event_id=fingerprint, latency_ms=latency_ms, run_id=run_id)
                # Update event's severity and rule_ids
                db.events.update_one(
                    {"_id": fingerprint},
                    {
                        "$addToSet": {"rule_ids": f.rule_id},
                        "$set": {"severity": f.severity, "incident_id": incident_id},
                    },
                )

    # Verification on subsequent blocked request per SPEC §6 step 3 & §10
    if action == "blocked":
        from app.response import verify_containment_action
        verify_containment_action(source_ip, fingerprint)

    try:
        from app.realtime import hub
        hub.publish("event", {
            "fingerprint": fingerprint,
            "source_ip": source_ip,
            "endpoint": normalised,
            "method": method,
            "event_type": primary_event_type,
            "action": action,
            "status_code": status_code,
            "severity": "high" if findings else "low",
            "rule_ids": [f.rule_id for f in findings],
            "incident_id": incident_id,
            "time": current_time.isoformat(),
        })
    except Exception:
        logger.exception("Failed to publish event to realtime hub")

    return action, fingerprint, detail


