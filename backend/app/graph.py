# Deterministic Attack Graph Derivation per SPEC §16
from typing import Optional

from fastapi import APIRouter, Depends

from app.auth import require_analyst
from app.database import get_db

router = APIRouter(prefix="/api", tags=["graph"])


@router.get("/graph")
def get_attack_graph(incident_id: Optional[str] = None, user: dict = Depends(require_analyst)):
    """Derive deterministic graph nodes and edges from stored database records only."""
    db = get_db()

    inc_filt = {"incident_id": incident_id} if incident_id else {}
    incidents = list(db.incidents.find(inc_filt, {"_id": 0}))

    # Set of sources and assets involved
    source_ips = set()
    asset_ids = set()
    incident_ids = set()

    for inc in incidents:
        incident_ids.add(inc["incident_id"])
        if inc.get("source_ip"):
            source_ips.add(inc["source_ip"])
        if inc.get("asset_id"):
            asset_ids.add(inc["asset_id"])

    # If no incidents filter, also pull from recent events
    if not incident_id:
        recent_events = list(db.events.find({}, {"_id": 0}).sort("ts", -1).limit(500))
        for ev in recent_events:
            if ev.get("source_ip"):
                source_ips.add(ev["source_ip"])
            if ev.get("asset_id"):
                asset_ids.add(ev["asset_id"])
    else:
        recent_events = list(db.events.find({"incident_id": incident_id}, {"_id": 0}).limit(500))

    # Fetch referenced assets
    assets = list(db.assets.find({"asset_id": {"$in": list(asset_ids)}}, {"_id": 0})) if asset_ids else []
    assets_by_id = {a["asset_id"]: a for a in assets}

    # Nodes dictionary keyed by node_id
    nodes = {}
    edges = []

    # 1. Source Nodes (Column 0: Sources)
    for ip in sorted(list(source_ips)):
        node_id = f"source:{ip}"
        nodes[node_id] = {
            "id": node_id,
            "type": "source",
            "column": 0,
            "label": ip,
            "record_ids": [ip],
            "metadata": {"ip": ip},
        }

    # 2. Service / API Nodes (Column 1: Services & APIs)
    services_seen = set()
    request_counts = {}  # (source_ip, target_service) -> count

    for ev in recent_events:
        ip = ev.get("source_ip")
        path = ev.get("path", "")

        # Group paths into service nodes
        if path.startswith("/lab/api"):
            svc = "API: /lab/api"
            svc_type = "api"
        elif path.startswith("/lab/admin"):
            svc = "Admin: /lab/admin"
            svc_type = "service"
        elif path.startswith("/lab/login"):
            svc = "Auth: /lab/login"
            svc_type = "service"
        elif path.startswith("/lab"):
            svc = "Decoy: /lab"
            svc_type = "service"
        else:
            svc = "Gateway: /"
            svc_type = "service"

        svc_node_id = f"service:{svc}"
        services_seen.add((svc_node_id, svc, svc_type))

        if ip:
            key = (f"source:{ip}", svc_node_id)
            request_counts[key] = request_counts.get(key, 0) + ev.get("occurrence_count", 1)

    for svc_node_id, svc_label, svc_type in sorted(list(services_seen)):
        nodes[svc_node_id] = {
            "id": svc_node_id,
            "type": svc_type,
            "column": 1,
            "label": svc_label,
            "record_ids": [],
            "metadata": {"service": svc_label},
        }

    # Edges: source -> service (requested)
    for (src_id, svc_id), count in request_counts.items():
        if src_id in nodes and svc_id in nodes:
            edges.append({
                "id": f"edge:{src_id}->{svc_id}",
                "source": src_id,
                "target": svc_id,
                "type": "requested",
                "label": f"{count} req",
                "count": count,
            })

    # 3. Incident Nodes (Column 2: Incidents)
    for inc in incidents:
        inc_id = inc["incident_id"]
        node_id = f"incident:{inc_id}"
        nodes[node_id] = {
            "id": node_id,
            "type": "incident",
            "column": 2,
            "label": inc_id,
            "record_ids": [inc_id],
            "metadata": {
                "incident_id": inc_id,
                "severity": inc.get("severity", "medium"),
                "risk_score": inc.get("risk_score", 0),
                "status": inc.get("status", "open"),
                "rule_ids": inc.get("rule_ids", []),
            },
        }

        # Edge: source -> incident (triggered)
        if inc.get("source_ip"):
            src_node_id = f"source:{inc['source_ip']}"
            if src_node_id in nodes:
                edges.append({
                    "id": f"edge:{src_node_id}->{node_id}",
                    "source": src_node_id,
                    "target": node_id,
                    "type": "triggered",
                    "label": "triggers",
                    "count": inc.get("occurrence_total", 1),
                })

        # Edge: incident -> asset (affected)
        if inc.get("asset_id"):
            asset_node_id = f"asset:{inc['asset_id']}"
            if asset_node_id not in nodes:
                asset_obj = assets_by_id.get(inc["asset_id"])
                nodes[asset_node_id] = {
                    "id": asset_node_id,
                    "type": "asset",
                    "column": 3,
                    "label": asset_obj["name"] if asset_obj else inc["asset_id"],
                    "record_ids": [inc["asset_id"]],
                    "metadata": asset_obj or {"asset_id": inc["asset_id"]},
                }

            edges.append({
                "id": f"edge:{node_id}->{asset_node_id}",
                "source": node_id,
                "target": asset_node_id,
                "type": "affected",
                "label": "affects",
                "count": 1,
            })

    # 4. Fallback Default Asset Node if none specified but assets exist
    if not asset_ids and assets:
        first_asset = assets[0]
        asset_node_id = f"asset:{first_asset['asset_id']}"
        nodes[asset_node_id] = {
            "id": asset_node_id,
            "type": "asset",
            "column": 3,
            "label": first_asset["name"],
            "record_ids": [first_asset["asset_id"]],
            "metadata": first_asset,
        }

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "total_nodes": len(nodes),
        "total_edges": len(edges),
    }
