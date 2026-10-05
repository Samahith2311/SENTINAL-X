"""
tests/test_redlab_safety.py — Test REDLAB target safety enforcement and parameter caps.
"""
import pytest
from fastapi.testclient import TestClient

from backend.redlab_server import app
from services.ip_utils import is_safe_target_url


@pytest.fixture
def client():
    return TestClient(app)


def test_loopback_target_allowed():
    """Loopback IPv4 and localhost are allowed targets."""
    ok, _ = is_safe_target_url("http://127.0.0.1:8000")
    assert ok is True
    ok, _ = is_safe_target_url("http://localhost:8000")
    assert ok is True


def test_rfc1918_private_targets_allowed():
    """RFC 1918 private subnets (10.x, 172.16-31.x, 192.168.x) are allowed."""
    ok, _ = is_safe_target_url("http://10.0.0.5:8000")
    assert ok is True
    ok, _ = is_safe_target_url("http://172.16.50.12:8000")
    assert ok is True
    ok, _ = is_safe_target_url("http://192.168.1.100:8000")
    assert ok is True


def test_public_target_rejected_by_default():
    """Public IPs and public domain names are rejected when LAB_ALLOW_NON_PRIVATE_TARGETS is false."""
    ok, reason = is_safe_target_url("http://8.8.8.8:8000", allow_non_private=False)
    assert ok is False
    assert "forbidden" in reason.lower()

    ok, reason = is_safe_target_url("http://google.com", allow_non_private=False)
    assert ok is False
    assert "forbidden" in reason.lower() or "not allowed" in reason.lower()


def test_invalid_schemes_rejected():
    """Protocols other than http/https (e.g. file, ftp, gopher) are rejected."""
    ok, reason = is_safe_target_url("file:///etc/passwd")
    assert ok is False
    ok, reason = is_safe_target_url("ftp://192.168.1.1")
    assert ok is False


def test_target_check_api_endpoint(client):
    """REDLAB /api/target/check returns safety decision."""
    resp = client.get("/api/target/check", params={"url": "http://127.0.0.1:8000"})
    assert resp.status_code == 200
    assert resp.json()["safe"] is True

    resp = client.get("/api/target/check", params={"url": "http://1.1.1.1"})
    assert resp.status_code == 200
    assert resp.json()["safe"] is False
