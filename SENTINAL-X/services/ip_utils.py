"""
services/ip_utils.py — IP address helpers for source resolution and validation.
"""
from __future__ import annotations

import ipaddress
from typing import List, Optional


def is_private_or_loopback(address: str) -> bool:
    """
    Return True if address is RFC 1918 private or loopback.
    Used to enforce REDLAB's target restriction.
    """
    try:
        ip = ipaddress.ip_address(address)
        return ip.is_private or ip.is_loopback
    except ValueError:
        return False


def is_safe_target_url(target_url: str, allow_non_private: bool = False) -> tuple[bool, str]:
    """
    Validate that a simulation target URL is safe:
    - Must be HTTP or HTTPS
    - Must be localhost, 127.0.0.1, or an RFC 1918 private network IP (unless explicitly overridden)
    - Rejects arbitrary public internet targets to prevent abuse
    """
    import urllib.parse
    import socket

    try:
        parsed = urllib.parse.urlparse(target_url)
    except Exception as e:
        return False, f"Invalid URL syntax: {e}"

    if parsed.scheme not in ("http", "https"):
        return False, f"Invalid scheme '{parsed.scheme}': only http and https are allowed."

    host = parsed.hostname
    if not host:
        return False, "Target URL missing hostname."

    if host.lower() == "localhost":
        return True, "Loopback target allowed."

    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_private:
            return True, "Private/loopback target allowed."
        if allow_non_private:
            return True, "Non-private target allowed by explicit override."
        return False, f"Public IP target '{host}' is forbidden in lab mode."
    except ValueError:
        # Hostname resolution check
        try:
            resolved_ip = socket.gethostbyname(host)
            ip = ipaddress.ip_address(resolved_ip)
            if ip.is_loopback or ip.is_private:
                return True, f"Resolved to private IP {resolved_ip}."
            if allow_non_private:
                return True, "Non-private target allowed by explicit override."
            return False, f"Target hostname '{host}' resolves to public IP {resolved_ip}, which is forbidden."
        except Exception as e:
            return False, f"Could not resolve host '{host}': {e}"


def resolve_source_ip(
    peer_addr: str,
    xff_header: Optional[str],
    trusted_proxies: List[str],
) -> tuple[str, bool]:
    """
    Resolve the effective source IP.

    Rules:
    - Use the socket peer address by default.
    - Honor X-Forwarded-For ONLY if the peer address is in TRUSTED_PROXIES.
    - Never trust XFF otherwise.

    Returns (resolved_ip, xff_was_trusted).
    """
    peer_ip = peer_addr.split(":")[0] if ":" in peer_addr and not peer_addr.startswith("[") else peer_addr
    # Strip IPv6 brackets
    peer_ip = peer_ip.strip("[]")

    if not xff_header or not trusted_proxies:
        return peer_ip, False

    # Check if peer is in trusted list
    peer_in_trusted = any(
        _ip_in_network(peer_ip, proxy) for proxy in trusted_proxies
    )
    if not peer_in_trusted:
        return peer_ip, False

    # Take the leftmost (client) IP from XFF
    xff_ips = [x.strip() for x in xff_header.split(",")]
    if xff_ips and xff_ips[0]:
        return xff_ips[0], True

    return peer_ip, False


def _ip_in_network(ip: str, network: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(network, strict=False)
    except ValueError:
        return ip == network
