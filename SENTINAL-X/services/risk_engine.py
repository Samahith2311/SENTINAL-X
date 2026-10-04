"""
services/risk_engine.py — Deterministic, additive risk scorer.

Each score is accompanied by a factor list explaining the contribution.
Weights live in settings.  Cap is 100.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from config.settings import settings


SEVERITY_WEIGHTS: Dict[str, int] = {
    "critical": settings.risk_weight_severity_critical,
    "high": settings.risk_weight_severity_high,
    "medium": settings.risk_weight_severity_medium,
    "low": settings.risk_weight_severity_low,
}

RULE_WEIGHTS: Dict[str, int] = {
    "auth_burst": settings.risk_weight_auth_burst,
    "recon": settings.risk_weight_recon,
    "injection_marker": settings.risk_weight_injection,
    "rate_abuse": settings.risk_weight_rate_abuse,
    "suspicious_ua": settings.risk_weight_ua_suspicious,
    "api_abuse": settings.risk_weight_api_abuse,
    "multistage": settings.risk_weight_multistage_bonus,
}


def compute_risk(
    rule_name: str,
    severity: str,
    repeat_count: int = 1,
    prior_history: bool = False,
    ti_match: bool = False,
    extra_factors: Optional[List[Dict[str, Any]]] = None,
) -> tuple[int, List[Dict[str, Any]]]:
    """
    Compute a risk score for a single detection.

    Returns (score, factors) where factors is a list of
    {factor, points, detail} dicts explaining each contributor.
    Score is capped at 100.
    """
    factors: List[Dict[str, Any]] = []
    score = 0

    base = RULE_WEIGHTS.get(rule_name, 0)
    if base:
        factors.append({
            "factor": "attack_type",
            "points": base,
            "detail": f"+{base} attack type weight for rule '{rule_name}'",
        })
        score += base

    sev_pts = SEVERITY_WEIGHTS.get(severity, 0)
    if sev_pts:
        factors.append({
            "factor": "severity",
            "points": sev_pts,
            "detail": f"+{sev_pts} severity ({severity})",
        })
        score += sev_pts

    if repeat_count > 1:
        repeat_pts = min(repeat_count * 2, 20)
        factors.append({
            "factor": "repeat_count",
            "points": repeat_pts,
            "detail": f"+{repeat_pts} repeat count ({repeat_count} events)",
        })
        score += repeat_pts

    if prior_history:
        pts = settings.risk_weight_prior_history
        factors.append({
            "factor": "prior_history",
            "points": pts,
            "detail": f"+{pts} prior history of this source",
        })
        score += pts

    if ti_match:
        pts = settings.risk_weight_ti_match
        factors.append({
            "factor": "ti_match",
            "points": pts,
            "detail": f"+{pts} threat intelligence match",
        })
        score += pts

    if extra_factors:
        for ef in extra_factors:
            factors.append(ef)
            score += ef.get("points", 0)

    score = min(score, 100)
    return score, factors


def risk_level(score: int) -> str:
    """Map a numeric score to a severity level string."""
    thresholds = settings.risk_levels
    if score >= thresholds["critical"]:
        return "critical"
    if score >= thresholds["high"]:
        return "high"
    if score >= thresholds["medium"]:
        return "medium"
    return "low"
