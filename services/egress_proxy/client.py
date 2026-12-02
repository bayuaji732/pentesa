"""Client helpers for pushing per-job allowlists to pentesa-egress-proxy (ADR-011 C3/C8)."""

from __future__ import annotations

import ipaddress
import os
import secrets
import time
import uuid
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlsplit

import httpx

from packages.common.config import settings
from packages.common.exceptions import ScopeViolationError


class EgressProxyUnavailableError(ScopeViolationError):
    """Raised when Layer-2 egress control is enabled but the proxy or control channel is unreachable (fail closed)."""


def is_layer2_egress_enabled() -> bool:
    env_val = os.getenv("PENTESA_LAYER2_EGRESS_ENABLED")
    if env_val is not None:
        return env_val.strip().lower() in ("1", "true", "yes")
    return bool(getattr(settings, "layer2_egress_enabled", False))


def _proxy_host_port() -> Tuple[str, int]:
    host = os.getenv("PENTESA_EGRESS_PROXY_HOST") or getattr(settings, "egress_proxy_host", "egress-proxy")
    port = int(os.getenv("PENTESA_EGRESS_PROXY_PORT") or getattr(settings, "egress_proxy_port", 3128))
    return host, port


def _control_base_url() -> str:
    return (
        os.getenv("PENTESA_EGRESS_CONTROL_URL")
        or getattr(settings, "egress_control_url", "http://egress-proxy:3129")
    ).rstrip("/")


def _control_secret() -> str:
    return (
        os.getenv("PENTESA_EGRESS_CONTROL_SECRET")
        or getattr(settings, "egress_control_secret", "")
        or settings.secret_key
    )


def get_control_plane_proxy_url() -> str:
    """Return authenticated proxy URL for control-plane AI gateway traffic (C5)."""
    host, port = _proxy_host_port()
    token = (
        os.getenv("PENTESA_EGRESS_CONTROL_TOKEN")
        or getattr(settings, "egress_control_token", "")
        or settings.secret_key
    )
    return f"http://control:{token}@{host}:{port}"


def extract_job_allowlist(
    *,
    project: Any,
    rules: Iterable[Any],
    target_url: Optional[str] = None,
    rate_limit_rps: float = 25.0,
) -> Dict[str, Any]:
    """Build deterministic host/port/CIDR allowlist from Project + ScopeRule objects."""
    allowed_hosts: Set[str] = set()
    allowed_ports: Set[int] = {80, 443}
    allowed_cidrs: List[str] = [str(c) for c in (getattr(project, "allowed_cidrs", None) or []) if c]
    allowed_ips: Set[str] = set()

    for dom in (getattr(project, "target_domains", None) or []):
        parsed = urlsplit(dom if "://" in str(dom) else f"http://{dom}")
        if parsed.hostname:
            allowed_hosts.add(parsed.hostname.lower())
        if parsed.port:
            allowed_ports.add(int(parsed.port))

    out_of_scope_hosts: Set[str] = set()
    for r in rules:
        rtype = (getattr(r, "rule_type", "") or "").upper()
        ttype = (getattr(r, "target_type", "IN_SCOPE") or "IN_SCOPE").upper()
        pattern = (getattr(r, "pattern", "") or "").strip()
        if not pattern:
            continue
        if ttype == "OUT_OF_SCOPE":
            if rtype in ("EXACT_DOMAIN", "DOMAIN", "WILDCARD_DOMAIN", "EXACT_IP"):
                out_of_scope_hosts.add(pattern.lower())
            continue
        if rtype in ("EXACT_DOMAIN", "DOMAIN", "WILDCARD_DOMAIN"):
            allowed_hosts.add(pattern.lower())
        elif rtype == "EXACT_IP":
            allowed_hosts.add(pattern.lower())
            allowed_ips.add(pattern.lower())
        elif rtype == "CIDR":
            allowed_cidrs.append(pattern)

        port_range = (getattr(r, "port_range", "") or "").strip()
        if port_range:
            for part in port_range.split(","):
                part = part.strip()
                if part.isdigit():
                    allowed_ports.add(int(part))

    if target_url:
        p = urlsplit(target_url)
        if p.port:
            allowed_ports.add(int(p.port))

    allowed_hosts -= out_of_scope_hosts
    # If allow_internal_networks=True and an allowed_host is a literal IP, include it in allowed_ips
    for h in list(allowed_hosts):
        try:
            ipaddress.ip_address(h)
            allowed_ips.add(h)
        except ValueError:
            pass

    return {
        "allowed_hosts": sorted(allowed_hosts),
        "allowed_ports": sorted(allowed_ports),
        "allowed_cidrs": allowed_cidrs,
        "allowed_ips": sorted(allowed_ips),
        "allow_internal_networks": bool(getattr(project, "allow_internal_networks", False)),
        "rate_limit_rps": float(rate_limit_rps),
    }


async def register_egress_job(
    *,
    project: Any,
    rules: Iterable[Any],
    target_url: Optional[str] = None,
    rate_limit_rps: float = 25.0,
    ttl_seconds: int = 300,
) -> Tuple[str, str]:
    """Push per-job allowlist to egress proxy and return `(job_id, proxy_url_with_cred)`.

    Fails closed (raises EgressProxyUnavailableError) if the control channel is unreachable.
    """
    job_id = f"job-{uuid.uuid4().hex[:12]}"
    token = secrets.token_urlsafe(24)
    allow = extract_job_allowlist(
        project=project,
        rules=rules,
        target_url=target_url,
        rate_limit_rps=rate_limit_rps,
    )
    payload = {
        "job_id": job_id,
        "project_id": str(getattr(project, "id", uuid.uuid4())),
        "token": token,
        **allow,
        "exp_unix": time.time() + max(10, int(ttl_seconds)),
    }
    ctrl_url = _control_base_url()
    secret = _control_secret()
    try:
        async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
            resp = await client.post(
                f"{ctrl_url}/control/jobs",
                headers={"Authorization": f"Bearer {secret}"},
                json=payload,
            )
            if resp.status_code != 200:
                raise EgressProxyUnavailableError(
                    f"Egress proxy control channel rejected job registration (HTTP {resp.status_code}): {resp.text[:200]}"
                )
    except EgressProxyUnavailableError:
        raise
    except Exception as exc:
        raise EgressProxyUnavailableError(
            f"Egress proxy control channel unreachable at {ctrl_url} (fail-closed): {exc}"
        ) from exc

    host, port = _proxy_host_port()
    return job_id, f"http://job:{token}@{host}:{port}"


async def close_egress_job(job_id: Optional[str]) -> None:
    """Deregister job and trigger EGRESS_SUMMARY flush on the egress proxy."""
    if not job_id:
        return
    ctrl_url = _control_base_url()
    secret = _control_secret()
    try:
        async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
            await client.delete(
                f"{ctrl_url}/control/jobs/{job_id}",
                headers={"Authorization": f"Bearer {secret}"},
            )
    except Exception:
        pass
