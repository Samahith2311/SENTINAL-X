# Tests for deterministic risk engine per SPEC §8
from datetime import timedelta

from app.clock import now
from app.risk import compute_effective_risk, evaluate_risk, get_risk_level


def test_risk_test_vector_a():
    """Test vector (a): 8 failed logins, asset medium, no history, no intel

    auth category (20) + high severity (10) + repetition (0) + asset medium (5) = 35 (medium)
    """
    score, factors = evaluate_risk(
        categories=["authentication"],
        highest_severity="high",
        max_repetition=(8, 5),  # floor(8/5) = 1 -> 5*(1-1) = 0
        earlier_incidents_count=0,
        asset_criticality="medium",
        threat_intel_match=False,
    )
    assert score == 35
    assert get_risk_level(score) == "medium"
    factor_ids = [f["id"] for f in factors]
    assert "category" in factor_ids
    assert "severity" in factor_ids
    assert "asset" in factor_ids


def test_risk_test_vector_b():
    """Test vector (b): authentication + reconnaissance + DET-MULTI, asset medium

    (20+10) + 15 (critical) + 15 (multi) + 0 + 5 = 65 (high)
    """
    score, factors = evaluate_risk(
        categories=["authentication", "reconnaissance"],
        highest_severity="critical",
        max_repetition=(8, 5),
        earlier_incidents_count=0,
        asset_criticality="medium",
        threat_intel_match=False,
    )
    assert score == 65
    assert get_risk_level(score) == "high"


def test_risk_boundaries_and_cap():
    assert get_risk_level(0) == "low"
    assert get_risk_level(24) == "low"
    assert get_risk_level(25) == "medium"
    assert get_risk_level(49) == "medium"
    assert get_risk_level(50) == "high"
    assert get_risk_level(74) == "high"
    assert get_risk_level(75) == "critical"
    assert get_risk_level(100) == "critical"

    # Extreme inputs capped at 100
    score, _ = evaluate_risk(
        categories=["authentication", "injection", "reconnaissance", "request rate", "api abuse"],
        highest_severity="critical",
        max_repetition=(100, 5),
        earlier_incidents_count=10,
        asset_criticality="critical",
        threat_intel_match=True,
    )
    assert score == 100


def test_risk_decay():
    current_time = now()
    # At t=0, effective == raw
    assert compute_effective_risk(80, current_time, "open", as_of=current_time) == 80

    # At t=30 min (1 half-life with RISK_HALF_LIFE_MINUTES=30), effective == 40
    t_30m = current_time + timedelta(minutes=30)
    assert compute_effective_risk(80, current_time, "open", as_of=t_30m) == 40

    # At t=60 min (2 half-lives), effective == 20
    t_60m = current_time + timedelta(minutes=60)
    assert compute_effective_risk(80, current_time, "open", as_of=t_60m) == 20

    # Resolved incidents do NOT decay
    assert compute_effective_risk(80, current_time, "resolved", as_of=t_60m) == 80
