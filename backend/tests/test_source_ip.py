# Unit tests for app.main.resolve_source_ip (CLIENT_IP_HEADER and X-Forwarded-For handling).
import os

os.environ["MONGODB_DATABASE"] = "sentinel_x_test"

from starlette.requests import Request

from app.config import settings
from app.main import resolve_source_ip


def _request(peer: str, headers: dict[str, str] | None = None) -> Request:
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/lab/whoami",
        "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
        "client": (peer, 12345),
    }
    return Request(scope)


def _set(monkeypatch, client_ip_header="", trusted=""):
    monkeypatch.setattr(settings, "CLIENT_IP_HEADER", client_ip_header)
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", trusted)


# --- CLIENT_IP_HEADER set (Render: CF-Connecting-IP) ---

def test_client_ip_header_used_when_set(monkeypatch):
    _set(monkeypatch, client_ip_header="CF-Connecting-IP")
    req = _request("10.0.0.1", {"CF-Connecting-IP": "198.51.100.7", "X-Forwarded-For": "6.6.6.6, 198.51.100.7"})
    assert resolve_source_ip(req) == "198.51.100.7"


def test_client_ip_header_name_is_case_insensitive(monkeypatch):
    _set(monkeypatch, client_ip_header="cf-connecting-ip")
    req = _request("10.0.0.1", {"CF-Connecting-IP": "198.51.100.8"})
    assert resolve_source_ip(req) == "198.51.100.8"


def test_client_ip_header_strips_ipv4_mapped_prefix(monkeypatch):
    _set(monkeypatch, client_ip_header="CF-Connecting-IP")
    req = _request("10.0.0.1", {"CF-Connecting-IP": "::ffff:198.51.100.9"})
    assert resolve_source_ip(req) == "198.51.100.9"


def test_client_ip_header_missing_falls_back_to_peer(monkeypatch):
    _set(monkeypatch, client_ip_header="CF-Connecting-IP")
    req = _request("10.0.0.1", {"X-Forwarded-For": "6.6.6.6"})
    assert resolve_source_ip(req) == "10.0.0.1"


def test_client_ip_header_invalid_value_falls_back_to_peer(monkeypatch):
    _set(monkeypatch, client_ip_header="CF-Connecting-IP")
    req = _request("10.0.0.1", {"CF-Connecting-IP": "not-an-ip"})
    assert resolve_source_ip(req) == "10.0.0.1"


# --- CLIENT_IP_HEADER empty: X-Forwarded-For only via TRUSTED_PROXIES, never leftmost ---

def test_xff_ignored_without_trusted_proxies(monkeypatch):
    _set(monkeypatch)
    req = _request("10.0.0.1", {"X-Forwarded-For": "6.6.6.6"})
    assert resolve_source_ip(req) == "10.0.0.1"


def test_xff_ignored_when_peer_not_trusted(monkeypatch):
    _set(monkeypatch, trusted="10.0.0.2")
    req = _request("10.0.0.1", {"X-Forwarded-For": "6.6.6.6"})
    assert resolve_source_ip(req) == "10.0.0.1"


def test_single_xff_entry_from_trusted_peer(monkeypatch):
    _set(monkeypatch, trusted="10.0.0.1")
    req = _request("10.0.0.1", {"X-Forwarded-For": "198.51.100.10"})
    assert resolve_source_ip(req) == "198.51.100.10"


def test_spoofed_leftmost_xff_entry_is_not_trusted(monkeypatch):
    # Client sends "X-Forwarded-For: 6.6.6.6"; the trusted proxy appends the real client IP.
    _set(monkeypatch, trusted="10.0.0.1")
    req = _request("10.0.0.1", {"X-Forwarded-For": "6.6.6.6, 198.51.100.11"})
    assert resolve_source_ip(req) == "198.51.100.11"


def test_xff_skips_chained_trusted_proxies_from_the_right(monkeypatch):
    _set(monkeypatch, trusted="10.0.0.1,10.0.0.2")
    req = _request("10.0.0.1", {"X-Forwarded-For": "6.6.6.6, 198.51.100.12, 10.0.0.2"})
    assert resolve_source_ip(req) == "198.51.100.12"


def test_xff_invalid_entry_stops_at_last_trusted_hop(monkeypatch):
    _set(monkeypatch, trusted="10.0.0.1")
    req = _request("10.0.0.1", {"X-Forwarded-For": "198.51.100.13, garbage"})
    assert resolve_source_ip(req) == "10.0.0.1"


def test_client_ip_header_takes_precedence_over_trusted_proxies(monkeypatch):
    _set(monkeypatch, client_ip_header="CF-Connecting-IP", trusted="10.0.0.1")
    req = _request("10.0.0.1", {"CF-Connecting-IP": "198.51.100.14", "X-Forwarded-For": "198.51.100.15"})
    assert resolve_source_ip(req) == "198.51.100.14"
