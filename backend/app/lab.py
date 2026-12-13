# Lab Decoy Endpoints per SPEC §7 and §13
from fastapi import APIRouter, Request, Response
from pydantic import BaseModel

from app.clock import now
from app.database import get_db
from app.ingest import process_lab_request
from app.rules import SENSITIVE_PATHS

router = APIRouter(prefix="/lab", tags=["lab"])

# 20 Fixed Decoy Items per SPEC §7
DECOY_ITEMS = [
    {"id": i, "name": f"Sensor Asset #{i:02d}", "status": "active" if i % 2 == 0 else "idle", "zone": f"Zone-{(i % 4) + 1}"}
    for i in range(1, 21)
]


class LoginPayload(BaseModel):
    username: str = ""
    password: str = ""


def format_lab_response(
    request: Request,
    content: dict | str,
    status_code: int,
    username: str | None = None,
    item_id: str | None = None,
    body_excerpt: str = "",
) -> Response:
    """Run through the ingestion pipeline, handle containment and rejection,

    and attach X-Lab-Event header.
    """
    from app.labctl import dec_in_flight, inc_in_flight

    inc_in_flight()
    try:
        raw_path = request.url.path
        query = str(request.url.query)
        method = request.method

        action, fingerprint, detail = process_lab_request(
            request=request,
            raw_path=raw_path,
            method=method,
            status_code=status_code,
            username=username,
            item_id=item_id,
            raw_query=query,
            body_excerpt=body_excerpt,
        )

        # Check for run rejection
        if action == "rejected_cancelled":
            return Response(
                content='{"error":"run_cancelled"}',
                status_code=409,
                media_type="application/json",
                headers={"X-Lab-Event": fingerprint} if fingerprint else {},
            )
        if action == "rejected_budget":
            return Response(
                content='{"error":"run_budget_exceeded"}',
                status_code=409,
                media_type="application/json",
                headers={"X-Lab-Event": fingerprint} if fingerprint else {},
            )

        # Check containment response
        if action == "blocked":
            until = detail.get("until", "") if detail else ""
            return Response(
                content=f'{{"blocked":true,"until":"{until}"}}',
                status_code=403,
                media_type="application/json",
                headers={"X-Lab-Event": fingerprint},
            )
        if action == "rate_limited":
            return Response(
                content='{"error":"rate_limited"}',
                status_code=429,
                media_type="application/json",
                headers={"Retry-After": "10", "X-Lab-Event": fingerprint},
            )

        # Normal response with X-Lab-Event header
        import json
        body_bytes = json.dumps(content) if isinstance(content, dict) else content
        headers = {"X-Lab-Event": fingerprint} if fingerprint else {}
        return Response(
            content=body_bytes,
            status_code=status_code,
            media_type="application/json",
            headers=headers,
        )
    finally:
        dec_in_flight()


# --- Public / Exempt Endpoints ---

@router.get("/health")
def lab_health():
    return {"status": "ok", "service": "lab_decoy"}


@router.get("/whoami")
def lab_whoami(request: Request):
    """Exempt from containment per SPEC §6 step 1 & §20 pitfall 8."""
    source_ip = request.state.source_ip if hasattr(request.state, "source_ip") else request.client.host
    via = request.headers.get("x-forwarded-for") or "direct"

    db = get_db()
    lab_settings = db.settings.find_one({"_id": "lab"}) or {}
    lab_enabled = lab_settings.get("lab_enabled", True)

    block = db.blocked_sources.find_one({"source_ip": source_ip})
    current_time = now()
    is_blocked = False
    block_expires_at = None

    if block:
        exp = block.get("expires_at")
        if exp and exp > current_time:
            is_blocked = True
            block_expires_at = exp.isoformat()

    return {
        "source_ip": source_ip,
        "via": via,
        "server_time": current_time.isoformat(),
        "lab_enabled": lab_enabled,
        "blocked": is_blocked,
        "block_expires_at": block_expires_at,
    }


# --- Instrumented Decoy Endpoints ---

@router.get("/ping")
def lab_ping(request: Request):
    return format_lab_response(request, {"ping": "pong"}, 200)


@router.post("/login")
async def lab_login(request: Request):
    from starlette.concurrency import run_in_threadpool
    username = ""
    body_excerpt = ""
    try:
        body = await request.json()
        if isinstance(body, dict):
            username = str(body.get("username", ""))[:32]
            # NEVER store or scan password per BUG-020
            body_excerpt = f"username={username}"[:120]
    except Exception:
        pass
    # Always 401 per SPEC §13
    return await run_in_threadpool(
        format_lab_response,
        request,
        {"error": "invalid_credentials"},
        401,
        username=username,
        body_excerpt=body_excerpt,
    )


@router.get("/search")
@router.post("/search")
async def lab_search(request: Request):
    from starlette.concurrency import run_in_threadpool
    q = request.query_params.get("q", "")
    body_excerpt = ""
    if request.method == "POST":
        try:
            body = await request.json()
            if isinstance(body, dict):
                q = str(body.get("q", ""))
                body_excerpt = f"q={q}"[:120]
            elif isinstance(body, str):
                body_excerpt = body[:120]
        except Exception:
            pass
    return await run_in_threadpool(
        format_lab_response,
        request,
        {"query": q[:120], "results": []},
        200,
        body_excerpt=body_excerpt,
    )


@router.get("/api/items")
def lab_api_items(request: Request):
    return format_lab_response(request, {"items": DECOY_ITEMS, "count": len(DECOY_ITEMS)}, 200)


@router.get("/api/items/{item_id}")
def lab_api_item_detail(request: Request, item_id: str):
    matched = None
    try:
        idx = int(item_id)
        for it in DECOY_ITEMS:
            if it["id"] == idx:
                matched = it
                break
    except ValueError:
        matched = None

    if matched:
        return format_lab_response(request, matched, 200, item_id=item_id)
    return format_lab_response(request, {"error": "item_not_found"}, 404, item_id=item_id)


@router.get("/{path:path}")
def lab_catch_all_decoy(request: Request, path: str):
    full_path = f"/lab/{path}"
    if full_path in SENSITIVE_PATHS:
        return format_lab_response(request, {"error": "access_denied", "detail": "Restricted resource"}, 403)
    return format_lab_response(request, {"error": "not_found", "detail": "Resource not found"}, 404)
