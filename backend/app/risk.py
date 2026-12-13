# Deterministic, explainable risk engine per SPEC §8
import math
from datetime import datetime
from typing import Any

from app.clock import now
from app.config import settings

CATEGORY_POINTS = {
    "authentication": 20,
    "injection": 25,
    "reconnaissance": 10,
    "request rate": 15,
    "request_rate": 15,
    "api abuse": 15,
    "api_abuse": 15,
    "user agent": 5,
    "user_agent": 5,
}

SEVERITY_POINTS = {
    "low": 0,
    "medium": 5,
    "high": 10,
    "critical": 15,
}

ASSET_POINTS = {
    "low": 0,
    "medium": 5,
    "high": 10,
    "critical": 15,
}


def get_risk_level(score: int) -> str:
    """Return risk level label for a score (0-100)."""
    if score <= 24:
        return "low"
    if score <= 49:
        return "medium"
    if score <= 74:
        return "high"
    return "critical"


def compute_effective_risk(
    raw_score: int,
    last_seen: datetime,
    status: str,
    as_of: datetime | None = None,
) -> int:
    """Compute time-decayed effective risk per SPEC §8.

    Decay applies only to 'open' or 'investigating' incidents.
    risk_effective = round(raw * 0.5^(idle_minutes / RISK_HALF_LIFE_MINUTES))
    """
    if status not in ("open", "investigating"):
        return raw_score

    if isinstance(last_seen, str):
        try:
            last_seen = datetime.fromisoformat(last_seen.replace("Z", "+00:00"))
        except ValueError:
            return raw_score

    current_time = as_of or now()
    idle_seconds = max(0.0, (current_time - last_seen).total_seconds())
    idle_minutes = idle_seconds / 60.0

    half_life = max(1, settings.RISK_HALF_LIFE_MINUTES)
    decay_factor = math.pow(0.5, idle_minutes / half_life)
    return max(0, min(100, round(raw_score * decay_factor)))


def evaluate_risk(
    categories: list[str] | set[str],
    highest_severity: str = "low",
    max_repetition: tuple[int, int] | None = None,  # (count, threshold)
    earlier_incidents_count: int = 0,
    asset_criticality: str = "medium",
    threat_intel_match: bool = False,
) -> tuple[int, list[dict[str, Any]]]:
    """Calculate raw risk score (capped at 100) and factor list.

    Returns (raw_score, factors).
    """
    factors: list[dict[str, Any]] = []
    total_points = 0

    # 1. Categories
    norm_cats = set()
    for c in categories:
        norm = c.lower().replace("_", " ")
        if norm != "multi-stage" and norm != "multi stage":
            norm_cats.add(norm)

    cat_points = 0
    cat_details = []
    for c in sorted(norm_cats):
        pts = CATEGORY_POINTS.get(c, 0)
        if pts > 0:
            cat_points += pts
            cat_details.append(f"{c} (+{pts})")

    if cat_points > 0:
        factors.append({
            "id": "category",
            "label": "Observed Categories",
            "points": cat_points,
            "detail": ", ".join(cat_details),
        })
        total_points += cat_points

    # 2. Severity
    sev_pts = SEVERITY_POINTS.get(highest_severity.lower(), 0)
    if sev_pts > 0:
        factors.append({
            "id": "severity",
            "label": "Maximum Alert Severity",
            "points": sev_pts,
            "detail": f"Highest alert severity: {highest_severity.lower()} (+{sev_pts})",
        })
        total_points += sev_pts

    # 3. Repetition
    if max_repetition:
        count, threshold = max_repetition
        if threshold > 0 and count >= threshold:
            rep_pts = min(15, max(0, 5 * (math.floor(count / threshold) - 1)))
            if rep_pts > 0:
                factors.append({
                    "id": "repetition",
                    "label": "In-Window Repetition",
                    "points": rep_pts,
                    "detail": f"{count} occurrences vs threshold {threshold} (+{rep_pts})",
                })
                total_points += rep_pts

    # 4. History
    if earlier_incidents_count > 0:
        hist_pts = min(10, earlier_incidents_count * 5)
        factors.append({
            "id": "history",
            "label": "Historical Incidents",
            "points": hist_pts,
            "detail": f"{earlier_incidents_count} prior incidents from same source (+{hist_pts})",
        })
        total_points += hist_pts

    # 5. Asset Criticality
    asset_pts = ASSET_POINTS.get(asset_criticality.lower(), 0)
    if asset_pts > 0:
        factors.append({
            "id": "asset",
            "label": "Target Asset Criticality",
            "points": asset_pts,
            "detail": f"Target asset criticality: {asset_criticality.lower()} (+{asset_pts})",
        })
        total_points += asset_pts

    # 6. Threat Intel Match
    if threat_intel_match:
        factors.append({
            "id": "threat_intel",
            "label": "Threat Intelligence Match",
            "points": 15,
            "detail": "Source IP, UA signature or marker matches known threat indicator (+15)",
        })
        total_points += 15

    # 7. Multi-Stage
    num_cats = len(norm_cats)
    if num_cats >= 2:
        ms_pts = 15
        if num_cats >= 3:
            ms_pts += 10
        factors.append({
            "id": "multi_stage",
            "label": "Multi-Stage Attack Pattern",
            "points": ms_pts,
            "detail": f"Compound activity across {num_cats} categories (+{ms_pts})",
        })
        total_points += ms_pts

    raw_score = max(0, min(100, total_points))
    return raw_score, factors
