"""SSRF, obfuscated-IP & DNS-pinning egress guard for ArgonMesh Runtime Firewall Proxy."""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlsplit

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_ZERO_NET = ipaddress.ip_network("0.0.0.0/8")
_METADATA_IPS = frozenset({
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
})
_BLOCKED_HOSTS = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "instance-data",
})
_HEX_PART_RE = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)
_OCT_PART_RE = re.compile(r"^0[0-7]+$")
_DEC_PART_RE = re.compile(r"^[0-9]+$")


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse 1-to-4 dot-separated decimal, hex (`0x...`), or octal (`0...`) IPv4 labels."""
    h = host.strip().lower().rstrip(".")
    if not h or ":" in h:
        return None
    parts = h.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    vals: list[int] = []
    for p in parts:
        if not p:
            return None
        if _HEX_PART_RE.match(p):
            vals.append(int(p, 16))
        elif _OCT_PART_RE.match(p):
            vals.append(int(p, 8))
        elif _DEC_PART_RE.match(p):
            vals.append(int(p, 10))
        else:
            return None
    for pv in vals[:-1]:
        if pv < 0 or pv > 255:
            return None
    max_last = (1 << (8 * (5 - len(vals)))) - 1
    if vals[-1] < 0 or vals[-1] > max_last:
        return None
    acc = 0
    for idx, pv in enumerate(vals[:-1]):
        acc |= pv << (8 * (3 - idx))
    acc |= vals[-1]
    return ipaddress.IPv4Address(acc)


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_forbidden_ip(ip_obj.ipv4_mapped)
    if ip_obj in _METADATA_IPS:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and (ip_obj in _CGNAT_NET or ip_obj in _ZERO_NET):
        return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_egress_url_with_pin(
    url: str,
    *,
    allow_private: bool = False,
    allow_hosts: tuple[str, ...] = (),
) -> tuple[bool, str, str]:
    """Validate an outbound URL against SSRF, scheme, and host allowlist rules and return a pinned IP."""
    if not url or not isinstance(url, str):
        return False, "SSRF_EMPTY_URL", ""
    try:
        parsed = urlsplit(url.strip())
    except Exception:
        return False, "SSRF_MALFORMED_URL", ""

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False, f"SSRF_DISALLOWED_SCHEME:{scheme or 'none'}", ""
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "SSRF_MISSING_HOST", ""
    if parsed.username or parsed.password:
        return False, "SSRF_EMBEDDED_CREDENTIALS", ""
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return False, "SSRF_INVALID_PORT", ""

    if allow_hosts:
        matched = any(
            host == allowed or host.endswith("." + allowed)
            for allowed in (h.strip().lower().rstrip(".") for h in allow_hosts if h.strip())
        )
        if not matched:
            return False, f"EGRESS_HOST_NOT_ALLOWLISTED:{host}", ""

    literal_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = _parse_obfuscated_ipv4(host)

    if allow_private:
        return True, "ok", (str(literal_ip) if literal_ip is not None else "")

    if literal_ip is not None:
        if _is_forbidden_ip(literal_ip):
            return False, f"SSRF_BLOCKED_IP:{literal_ip}", ""
        return True, "ok", str(literal_ip)

    if host in _BLOCKED_HOSTS or host.endswith((".localhost", ".local", ".internal")):
        return False, f"SSRF_BLOCKED_HOST:{host}", ""

    last_label = host.rsplit(".", 1)[-1]
    if _DEC_PART_RE.match(last_label) or _HEX_PART_RE.match(last_label):
        return False, f"SSRF_MALFORMED_NUMERIC_HOST:{host}", ""

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return False, f"SSRF_DNS_RESOLUTION_FAILED:{host}", ""

    if not infos:
        return False, f"SSRF_DNS_EMPTY:{host}", ""

    pinned_ip = ""
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        resolved_str = str(sockaddr[0]).split("%", 1)[0]
        try:
            resolved_ip = ipaddress.ip_address(resolved_str)
        except ValueError:
            return False, f"SSRF_INVALID_RESOLVED_IP:{resolved_str}", ""
        if _is_forbidden_ip(resolved_ip):
            return False, f"SSRF_BLOCKED_RESOLVED_IP:{resolved_ip}", ""
        if not pinned_ip:
            pinned_ip = str(resolved_ip)

    if not pinned_ip:
        return False, f"SSRF_DNS_EMPTY:{host}", ""
    return True, "ok", pinned_ip


def validate_egress_url(
    url: str,
    *,
    allow_private: bool = False,
    allow_hosts: tuple[str, ...] = (),
) -> tuple[bool, str]:
    """Validate an outbound URL against SSRF, scheme, and host allowlist rules."""
    ok, reason, _ = validate_egress_url_with_pin(url, allow_private=allow_private, allow_hosts=allow_hosts)
    return ok, reason
