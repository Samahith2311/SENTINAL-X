"""
services/ip_utils.py — IP address helpers for source resolution, LAN detection, and target safety.
"""
from __future__ import annotations

import ipaddress
import socket
import urllib.parse
from typing import List, Optional

# Standard RFC 1918 + loopback networks allowed for lab targets
ALLOWED_PRIVATE_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
]


def is_private_or_loopback(address: str) -> bool:
    """
    Return True if address is RFC 1918 private or loopback.
    Used to enforce REDLAB's target restriction.
    """
    try:
        ip = ipaddress.ip_address(address)
        return any(ip in net for net in ALLOWED_PRIVATE_NETWORKS) or ip.is_loopback or ip.is_private
    except ValueError:
        return False


def is_safe_target_url(target_url: str, allow_non_private: bool = False) -> tuple[bool, str]:
    """
    Validate that a simulation target URL is safe:
    - Must be HTTP or HTTPS
    - Must be localhost, 127.0.0.1, or an RFC 1918 private network IP (unless explicitly overridden)
    - Rejects arbitrary public internet targets to prevent abuse
    - Avoids unnecessary external DNS lookups
    """
    if not target_url or not isinstance(target_url, str):
        return False, "Target URL must be a non-empty string."

    try:
        parsed = urllib.parse.urlparse(target_url.strip())
    except Exception as e:
        return False, f"Invalid URL syntax: {e}"

    if parsed.scheme not in ("http", "https"):
        return False, f"Invalid scheme '{parsed.scheme}': only http and https are allowed."

    host = parsed.hostname
    if not host:
        return False, "Target URL missing hostname."

    # Immediate loopback check
    if host.lower() in ("localhost", "127.0.0.1", "::1"):
        return True, "Loopback target allowed."

    try:
        ip = ipaddress.ip_address(host)
        if any(ip in net for net in ALLOWED_PRIVATE_NETWORKS) or ip.is_loopback or ip.is_private:
            return True, "Private/loopback target allowed."
        if allow_non_private:
            return True, "Non-private target allowed by explicit override."
        return False, f"Public IP target '{host}' is forbidden in lab mode."
    except ValueError:
        # Hostname provided (e.g. defense-center.local or host.docker.internal)
        # Avoid external DNS resolution if it ends with standard public TLDs without override
        if not allow_non_private and host.endswith((".com", ".org", ".net", ".io", ".gov", ".edu", ".mil")):
            return False, f"Public domain target '{host}' is forbidden in lab mode."

        try:
            resolved_ip = socket.gethostbyname(host)
            ip = ipaddress.ip_address(resolved_ip)
            if any(ip in net for net in ALLOWED_PRIVATE_NETWORKS) or ip.is_loopback or ip.is_private:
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
    if not peer_addr:
        return "0.0.0.0", False

    peer_ip = peer_addr.split(":")[0] if ":" in peer_addr and not peer_addr.startswith("[") else peer_addr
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


def detect_lan_ip(override: str = "") -> str:
    """
    Detect the most appropriate local LAN IPv4 address for mobile access.

    1. Returns override if provided and non-empty.
    2. Tries a UDP socket connection to an external address to get routing IP.
    3. If offline/fails, enumerates host IP addresses to find a private RFC 1918 address.
    4. Falls back to 127.0.0.1.
    """
    if override and override.strip():
        return override.strip()

    # Method 1: UDP connect check (doesn't send packets, queries OS routing table)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass

    # Method 2: Inspect host network addresses for private RFC 1918 IP
    try:
        hostname = socket.gethostname()
        addr_infos = socket.getaddrinfo(hostname, None, socket.AF_INET)
        for info in addr_infos:
            ip_str = info[4][0]
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                if ip_obj.is_private and not ip_obj.is_loopback:
                    return ip_str
            except ValueError:
                continue
    except Exception:
        pass

    return "127.0.0.1"
