"""
tests/test_cors.py — Test CORS policy enforcement on Defense Center.
"""
import pytest
from fastapi.testclient import TestClient

from backend.main import app, get_allowed_origins
from config.settings import settings


@pytest.fixture
def client():
    return TestClient(app)


def test_allowed_origin_preflight(client):
    """Allowed origin (REDLAB on 9000) receives valid preflight CORS headers."""
    allowed = get_allowed_origins()
    assert len(allowed) > 0
    test_origin = allowed[0]

    headers = {
        "Origin": test_origin,
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "Content-Type, X-Lab-Run-Id, X-Lab-Scenario, X-Lab-Step, X-Lab-Simulated-UA",
    }
    response = client.options("/lab/ping", headers=headers)
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == test_origin
    allow_headers = response.headers.get("access-control-allow-headers", "").lower()
    assert "x-lab-run-id" in allow_headers
    assert "x-lab-scenario" in allow_headers
    assert "x-lab-step" in allow_headers
    assert "x-lab-simulated-ua" in allow_headers


def test_rejected_origin_preflight(client):
    """Unauthorized origin does not receive Access-Control-Allow-Origin."""
    bad_origin = "http://malicious-external-site.com"
    headers = {
        "Origin": bad_origin,
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "X-Lab-Run-Id",
    }
    response = client.options("/lab/ping", headers=headers)
    assert response.headers.get("access-control-allow-origin") is None or response.headers.get("access-control-allow-origin") != bad_origin


def test_rejected_origin_direct_request(client):
    """Direct request with unauthorized Origin does not get CORS permission."""
    bad_origin = "http://evil-attacker.io"
    response = client.get("/lab/ping", headers={"Origin": bad_origin})
    assert response.headers.get("access-control-allow-origin") != bad_origin
