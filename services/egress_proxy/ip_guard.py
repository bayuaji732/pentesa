"""IP/hostname validation, anti-rebinding DNS resolution, and IP pinning for NI-03 egress proxy."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Iterable, List, Optional, Set, Tuple

# Cloud metadata & IMDS addresses (always blocked regardless of allow_internal_networks)
ALWAYS_BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),   # Link-local & AWS/GCP/Azure IMDS (169.254.169.254)
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba Cloud IMDS
    ipaddress.ip_network("fe80::/10"),        # IPv6 link-local
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
    ipaddress.ip_network("ff00::/8"),         # IPv6 multicast
    ipaddress.ip_network("224.0.0.0/4"),      # IPv4 multicast
    ipaddress.ip_network("0.0.0.0/8"),        # "This" network
    ipaddress.ip_network("::/128"),           # IPv6 unspecified
)

PRIVATE_LOOPBACK_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),    # CGNAT
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),         # IPv6 ULA
)

_HEX_IP_RE = re.compile(r"^0x[0-9a-fA-F]{1,8}$")
_DEC_IP_RE = re.compile(r"^\d{1,10}$")


def strip_host_brackets(host: str) -> str:
    h = (host or "").strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if "%" in h:
        h = h.split("%", 1)[0]
    return h.lower()


def parse_obfuscated_or_standard_ip(host: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Parse standard IPv4/IPv6, IPv4-mapped IPv6, decimal, hex, or octal IPv4 literals."""
    clean = strip_host_brackets(host)
    if not clean:
        return None

    # 1. Standard IPv4 or IPv6
    try:
        ip_obj = ipaddress.ip_address(clean)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            return ip_obj.ipv4_mapped
        return ip_obj
    except ValueError:
        pass

    # 2. Pure decimal 32-bit IP (e.g. 2130706433)
    if _DEC_IP_RE.match(clean):
        val = int(clean, 10)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)

    # 3. Pure hex 32-bit IP (e.g. 0x7f000001)
    if _HEX_IP_RE.match(clean):
        val = int(clean, 16)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)

    # 4. Dotted octal/hex/shorthand IPv4 (e.g. 0177.0.0.1, 0x7f.0.0.1, 127.1)
    parts = clean.split(".")
    if 2 <= len(parts) <= 4 and all(
        re.match(r"^(0x[0-9a-fA-F]+|0[0-7]*|\d+)$", p) for p in parts
    ):
        try:
            nums = [int(p, 0) for p in parts]
            if len(nums) == 4 and all(0 <= n <= 255 for n in nums):
                return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
            if len(nums) == 2 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 0xFFFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
            if len(nums) == 3 and 0 <= nums[0] <= 255 and 0 <= nums[1] <= 255 and 0 <= nums[2] <= 0xFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
        except ValueError:
            pass

    return None


def _ip_in_cidrs(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, cidrs: Iterable[str]) -> bool:
    for raw in cidrs:
        try:
            net = ipaddress.ip_network(str(raw).strip(), strict=False)
            if ip_obj.version == net.version and ip_obj in net:
                return True
        except ValueError:
            continue
    return False


def is_ip_blocked(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_internal_networks: bool = False,
    allowed_cidrs: Iterable[str] = (),
    explicitly_allowed_ips: Set[str] = frozenset(),
) -> Tuple[bool, str]:
    """Check whether a resolved or literal IP is blocked under ADR-011 C4."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    # Always block link-local, cloud metadata, multicast, unspecified
    for net in ALWAYS_BLOCKED_NETWORKS:
        if ip_obj.version == net.version and ip_obj in net:
            return True, f"always-blocked range {net}"

    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        return True, "link-local/multicast/unspecified IP blocked"

    is_loopback = ip_obj.is_loopback or (ip_obj.version == 4 and ip_obj in ipaddress.ip_network("127.0.0.0/8")) or (ip_obj.version == 6 and ip_obj in ipaddress.ip_network("::1/128"))
    if is_loopback:
        if not allow_internal_networks:
            return True, f"loopback IP {ip_obj} blocked (allow_internal_networks=False)"
        if str(ip_obj) in explicitly_allowed_ips or _ip_in_cidrs(ip_obj, allowed_cidrs):
            return False, "allowlisted loopback IP"
        return True, f"loopback IP {ip_obj} not in job allowlisted CIDRs/IPs"

    is_priv = ip_obj.is_private or any(
        ip_obj.version == net.version and ip_obj in net for net in PRIVATE_LOOPBACK_NETWORKS
    )
    if is_priv:
        if not allow_internal_networks:
            return True, f"private/loopback IP {ip_obj} blocked (allow_internal_networks=False)"
        cidrs_list = list(allowed_cidrs)
        if str(ip_obj) in explicitly_allowed_ips or _ip_in_cidrs(ip_obj, cidrs_list) or (not cidrs_list and not explicitly_allowed_ips):
            return False, "allowlisted internal IP"
        return True, f"private IP {ip_obj} not in job allowlisted CIDRs/IPs"

    return False, "public IP"


def is_host_or_ip_blocked(
    host: str,
    *,
    allow_internal_networks: bool = False,
    allowed_cidrs: Iterable[str] = (),
    explicitly_allowed_ips: Set[str] = frozenset(),
) -> Tuple[bool, str]:
    """Check a raw host string (including obfuscated decimal/hex/octal/IPv6 literals)."""
    clean = strip_host_brackets(host)
    if clean in ("localhost", "localhost.localdomain", "metadata.google.internal", "metadata"):
        if not allow_internal_networks or clean.startswith("metadata"):
            return True, f"blocked special hostname '{clean}'"
    ip_obj = parse_obfuscated_or_standard_ip(clean)
    if ip_obj is not None:
        return is_ip_blocked(
            ip_obj,
            allow_internal_networks=allow_internal_networks,
            allowed_cidrs=allowed_cidrs,
            explicitly_allowed_ips=explicitly_allowed_ips,
        )
    return False, "hostname"


def resolve_and_pin_host(
    host: str,
    port: int,
    *,
    allow_internal_networks: bool = False,
    allowed_cidrs: Iterable[str] = (),
    explicitly_allowed_ips: Set[str] = frozenset(),
) -> Tuple[str, int]:
    """Re-resolve hostname per connection, validate ALL returned IPs, and return pinned IP + family."""
    clean = strip_host_brackets(host)
    ip_obj = parse_obfuscated_or_standard_ip(clean)
    if ip_obj is not None:
        blocked, reason = is_ip_blocked(
            ip_obj,
            allow_internal_networks=allow_internal_networks,
            allowed_cidrs=allowed_cidrs,
            explicitly_allowed_ips=explicitly_allowed_ips,
        )
        if blocked:
            raise PermissionError(reason)
        fam = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
        return str(ip_obj), fam

    try:
        infos = socket.getaddrinfo(clean, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise PermissionError(f"DNS resolution failed for '{clean}': {exc}") from exc

    if not infos:
        raise PermissionError(f"DNS returned no addresses for '{clean}'")

    pinned_ip: Optional[str] = None
    pinned_fam: int = socket.AF_INET
    for fam, _, _, _, sockaddr in infos:
        raw_ip = sockaddr[0]
        resolved_obj = parse_obfuscated_or_standard_ip(raw_ip)
        if resolved_obj is None:
            raise PermissionError(f"Unparseable resolved IP '{raw_ip}' for '{clean}'")
        blocked, reason = is_ip_blocked(
            resolved_obj,
            allow_internal_networks=allow_internal_networks,
            allowed_cidrs=allowed_cidrs,
            explicitly_allowed_ips=explicitly_allowed_ips,
        )
        if blocked:
            raise PermissionError(f"DNS rebinding / blocked resolved IP {resolved_obj} for '{clean}': {reason}")
        if pinned_ip is None:
            pinned_ip = str(resolved_obj)
            pinned_fam = fam

    assert pinned_ip is not None
    return pinned_ip, pinned_fam
