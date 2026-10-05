"""
tests/test_xff.py — Test X-Forwarded-For resolution and trusted proxy enforcement.
"""
import pytest
from fastapi.testclient import TestClient

from backend.main import app
from services.ip_utils import resolve_source_ip


def test_untrusted_xff_by_default():
    """Default TRUSTED_PROXIES is empty, so XFF header is ignored and untrusted."""
    peer = "192.168.1.55"
    xff = "203.0.113.195"
    trusted_proxies = []

    resolved_ip, was_trusted = resolve_source_ip(peer, xff, trusted_proxies)
    assert resolved_ip == "192.168.1.55"
    assert was_trusted is False


def test_trusted_proxy_single_ip():
    """When peer matches trusted proxy IP, leftmost XFF client IP is used."""
    peer = "10.0.0.1"
    xff = "198.51.100.42"
    trusted_proxies = ["10.0.0.1"]

    resolved_ip, was_trusted = resolve_source_ip(peer, xff, trusted_proxies)
    assert resolved_ip == "198.51.100.42"
    assert was_trusted is True


def test_trusted_proxy_cidr_network():
    """When peer is inside a trusted proxy CIDR block, XFF is trusted."""
    peer = "172.20.5.10"
    xff = "203.0.113.99, 172.20.5.10"
    trusted_proxies = ["172.20.0.0/16"]

    resolved_ip, was_trusted = resolve_source_ip(peer, xff, trusted_proxies)
    assert resolved_ip == "203.0.113.99"
    assert was_trusted is True


def test_untrusted_peer_spoofed_xff():
    """When peer is NOT in trusted proxy list, spoofed XFF is rejected."""
    peer = "192.168.1.77"
    xff = "1.1.1.1"
    trusted_proxies = ["10.0.0.1"]

    resolved_ip, was_trusted = resolve_source_ip(peer, xff, trusted_proxies)
    assert resolved_ip == "192.168.1.77"
    assert was_trusted is False


def test_whoami_endpoint_reports_real_peer():
    """Defense Center /lab/whoami returns resolved source IP and trust status."""
    client = TestClient(app)
    response = client.get("/lab/whoami", headers={"X-Forwarded-For": "8.8.8.8"})
    assert response.status_code == 200
    data = response.json()
    assert "source_ip" in data
    assert "xff_trusted" in data
    # By default, testclient peer (testclient) is not in TRUSTED_PROXIES
    assert data["xff_trusted"] is False
