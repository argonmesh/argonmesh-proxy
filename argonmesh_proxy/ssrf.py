"""SSRF & egress host guard for ArgonMesh Runtime Firewall Proxy."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("fd00:ec2::254"),
}


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if ip_obj in _METADATA_IPS:
        return True
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return True
    return False


def validate_egress_url(
    url: str,
    *,
    allow_private: bool = False,
    allow_hosts: tuple[str, ...] = (),
) -> tuple[bool, str]:
    """Validate an outbound URL against SSRF, scheme, and host allowlist rules.

    Returns ``(True, "ok")`` if allowed, or ``(False, reason)`` if blocked.
    """
    if not url or not isinstance(url, str):
        return False, "SSRF_EMPTY_URL"
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        return False, f"SSRF_DISALLOWED_SCHEME:{parsed.scheme or 'none'}"
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "SSRF_MISSING_HOST"
    if parsed.username or parsed.password:
        return False, "SSRF_EMBEDDED_CREDENTIALS"

    if allow_hosts:
        matched = any(
            host == allowed or host.endswith("." + allowed)
            for allowed in (h.strip().lower() for h in allow_hosts if h.strip())
        )
        if not matched:
            return False, f"EGRESS_HOST_NOT_ALLOWLISTED:{host}"

    if allow_private:
        return True, "ok"

    # Reject explicit IP literals immediately if forbidden
    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_forbidden_ip(literal_ip):
            return False, f"SSRF_BLOCKED_IP:{literal_ip}"
        return True, "ok"

    if host in ("localhost", "metadata.google.internal", "metadata"):
        return False, f"SSRF_BLOCKED_HOST:{host}"

    # Resolve DNS to prevent DNS-rebinding to private/metadata addresses
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError:
        return False, f"SSRF_DNS_RESOLUTION_FAILED:{host}"

    if not infos:
        return False, f"SSRF_DNS_EMPTY:{host}"

    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        resolved_str = sockaddr[0]
        try:
            resolved_ip = ipaddress.ip_address(resolved_str)
        except ValueError:
            return False, f"SSRF_INVALID_RESOLVED_IP:{resolved_str}"
        if _is_forbidden_ip(resolved_ip):
            return False, f"SSRF_BLOCKED_RESOLVED_IP:{resolved_ip}"

    return True, "ok"
