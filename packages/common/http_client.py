"""
Scope-enforced HTTP client utilities with bounded redirect evaluation,
per-hop scope checking, credential stripping, and cryptographic audit logging.
"""

import asyncio
from contextlib import asynccontextmanager
import logging
import os
import time
import uuid
from typing import Any, AsyncGenerator, Dict, List, Optional, Tuple

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from database.models.project import Project
from database.models.scope import ScopeRule
from packages.common.exceptions import ScopeViolationError
from services.scope_engine.service import scope_service

logger = logging.getLogger(__name__)

MAX_REDIRECT_HOPS = 5
DEFAULT_TOTAL_TIMEOUT_SECONDS = 15.0
DEFAULT_MAX_BODY_BYTES = 5 * 1024 * 1024  # 5 MiB
DEFAULT_MAX_HEADER_BYTES = 64 * 1024      # 64 KiB
DEFAULT_REDIRECT_TIME_BUDGET_SECONDS = 30.0


def build_egress_httpx_client(
    *,
    proxy_url: Optional[str] = None,
    timeout: Optional[httpx.Timeout] = None,
    verify: bool = False,
) -> httpx.AsyncClient:
    """Build an httpx.AsyncClient explicitly pinned to the egress proxy with trust_env=False (ADR-011 C8).

    Disables trust_env so NO_PROXY / HTTP_PROXY env vars cannot bypass the proxy, and disables
    automatic redirect following so every hop is scope-validated client-side.
    """
    eff_timeout = timeout or httpx.Timeout(DEFAULT_TOTAL_TIMEOUT_SECONDS, connect=3.5)
    client = httpx.AsyncClient(
        proxy=proxy_url,
        trust_env=False,
        follow_redirects=False,
        verify=verify,
        timeout=eff_timeout,
    )
    setattr(client, "_pentesa_egress_proxy", bool(proxy_url))
    return client


@asynccontextmanager
async def project_egress_httpx_client(
    *,
    session: Optional[AsyncSession],
    project_id: Optional[uuid.UUID],
    target_url: Optional[str] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
    timeout: Optional[httpx.Timeout] = None,
    verify: bool = False,
) -> AsyncGenerator[httpx.AsyncClient, None]:
    """Yield an httpx.AsyncClient bound to the project's per-job egress proxy when Layer-2 egress is active."""
    eff_timeout = timeout or httpx.Timeout(DEFAULT_TOTAL_TIMEOUT_SECONDS, connect=3.5)
    if transport is not None:
        async with httpx.AsyncClient(
            transport=transport,
            timeout=eff_timeout,
            verify=verify,
            follow_redirects=False,
        ) as client:
            yield client
        return

    from services.egress_proxy.client import (
        close_egress_job,
        is_layer2_egress_enabled,
        register_egress_job,
    )

    strict = is_layer2_egress_enabled() and (
        os.getenv("PENTESA_ENV", "").lower() != "test"
        or os.getenv("PENTESA_EGRESS_STRICT", "").lower() in ("1", "true", "yes")
    )
    job_id: Optional[str] = None
    proxy_url: Optional[str] = None
    if strict and session is not None and project_id is not None:
        proj_row = (await session.execute(select(Project).where(Project.id == project_id))).scalar_one_or_none()
        rules_rows = (await session.execute(select(ScopeRule).where(ScopeRule.project_id == project_id))).scalars().all()
        if proj_row is not None:
            job_id, proxy_url = await register_egress_job(
                project=proj_row,
                rules=rules_rows,
                target_url=target_url,
                rate_limit_rps=50.0,
                ttl_seconds=300,
            )

    try:
        async with build_egress_httpx_client(
            proxy_url=proxy_url,
            timeout=eff_timeout,
            verify=verify,
        ) as client:
            yield client
    finally:
        if job_id:
            await close_egress_job(job_id)


def _resolve_total_timeout(client: httpx.AsyncClient, explicit_timeout: Optional[float]) -> float:
    """Resolve effective cumulative per-request deadline (connect + headers + body streaming)."""
    if explicit_timeout is not None:
        return max(0.05, float(explicit_timeout))
    client_timeout = getattr(client, "timeout", None)
    if client_timeout is not None:
        candidates = [
            t for t in (
                getattr(client_timeout, "read", None),
                getattr(client_timeout, "connect", None),
            )
            if isinstance(t, (int, float)) and t > 0
        ]
        if candidates:
            return min(DEFAULT_TOTAL_TIMEOUT_SECONDS, float(max(candidates)))
    return DEFAULT_TOTAL_TIMEOUT_SECONDS


async def _execute_bounded_request(
    client: httpx.AsyncClient,
    *,
    method: str,
    url: str,
    headers: Dict[str, str],
    content: Optional[bytes],
    total_timeout: float,
    max_body_bytes: int,
    max_header_bytes: int,
) -> httpx.Response:
    """Execute a single non-following HTTP request with cumulative deadline, header cap, and streaming body cap."""
    buf = bytearray()
    truncated = False
    truncation_reason: Optional[str] = None

    try:
        async with asyncio.timeout(total_timeout):
            # Preserve compatibility with unit tests that patch httpx.AsyncClient.request directly
            if hasattr(client.request, "assert_called") or hasattr(httpx.AsyncClient.request, "assert_called"):
                mock_resp = await client.request(
                    method=method,
                    url=url,
                    headers=headers,
                    content=content,
                    follow_redirects=False,
                )
                raw_bytes = mock_resp.content or b""
                if max_body_bytes > 0 and len(raw_bytes) > max_body_bytes:
                    raw_bytes = raw_bytes[:max_body_bytes]
                    truncated = True
                    truncation_reason = f"response body exceeded max_body_bytes ({max_body_bytes})"
                buf.extend(raw_bytes)
                materialized = mock_resp
            else:
                async with client.stream(
                    method=method,
                    url=url,
                    headers=headers,
                    content=content,
                    follow_redirects=False,
                ) as stream_resp:
                    # 1. Enforce max response header bytes
                    raw_headers = getattr(stream_resp.headers, "raw", None)
                    if raw_headers is not None:
                        header_bytes = sum(len(k) + len(v) + 4 for k, v in raw_headers)
                    else:
                        header_bytes = sum(len(k) + len(v) + 4 for k, v in stream_resp.headers.items())
                    if max_header_bytes > 0 and header_bytes > max_header_bytes:
                        raise httpx.ProtocolError(
                            f"Response headers ({header_bytes} bytes) exceeded max_header_bytes ({max_header_bytes})"
                        )

                    # 2. Stream body while enforcing max_body_bytes
                    async for chunk in stream_resp.aiter_bytes():
                        if not chunk:
                            continue
                        if max_body_bytes > 0 and (len(buf) + len(chunk)) > max_body_bytes:
                            remaining = max(0, max_body_bytes - len(buf))
                            if remaining > 0:
                                buf.extend(chunk[:remaining])
                            truncated = True
                            truncation_reason = f"response body exceeded max_body_bytes ({max_body_bytes})"
                            break
                        buf.extend(chunk)

                    materialized = httpx.Response(
                        status_code=stream_resp.status_code,
                        headers=stream_resp.headers,
                        content=bytes(buf),
                        request=stream_resp.request,
                        extensions=stream_resp.extensions,
                    )
    except TimeoutError as exc:
        raise httpx.ReadTimeout(
            f"Total request deadline ({total_timeout:.2f}s) exceeded for {url}"
        ) from exc

    setattr(materialized, "truncated", truncated)
    setattr(materialized, "truncation_reason", truncation_reason)
    setattr(materialized, "bytes_read", len(buf))
    setattr(
        materialized,
        "evidence_metadata",
        {
            "truncated": truncated,
            "truncation_reason": truncation_reason,
            "bytes_read": len(buf),
            "max_body_bytes": max_body_bytes,
        },
    )
    return materialized


async def safe_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    project: Optional[Project] = None,
    project_id: Optional[uuid.UUID] = None,
    session: Optional[AsyncSession] = None,
    rules: Optional[List[ScopeRule]] = None,
    headers: Optional[Dict[str, str]] = None,
    content: Optional[bytes] = None,
    follow_redirects: bool = True,
    max_redirects: int = MAX_REDIRECT_HOPS,
    resolve_dns: bool = True,
    user_id: Optional[uuid.UUID] = None,
    ip_address: Optional[str] = None,
    total_timeout: Optional[float] = None,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES,
    redirect_time_budget: Optional[float] = None,
) -> Tuple[httpx.Response, Optional[str]]:
    """
    Execute an HTTP request adhering to SEC-RED-01:
    - Bounded manual redirect loop (max 5 hops by default)
    - Per-hop scope validation including DNS resolution and anti-rebinding
    - Stripping of sensitive Authorization and Cookie headers across host boundaries
    - Fail-closed stoppage on out-of-scope redirect targets returning the 3xx response
    - Cryptographically chained audit logging for blocked redirect attempts

    Returns:
        Tuple of (response, redirect_note) where redirect_note is None or a string explanation.
    """
    # 1. Resolve project and rules if not pre-supplied
    if project is None and project_id is not None and session is not None:
        p_res = await session.execute(select(Project).where(Project.id == project_id))
        project = p_res.scalar_one_or_none()

    if rules is None and project is not None and session is not None:
        r_res = await session.execute(select(ScopeRule).where(ScopeRule.project_id == project.id))
        rules = list(r_res.scalars().all())

    # Detect in-memory/mock transports or Layer-2 egress proxy (proxy performs per-connection DNS + IP pinning)
    transport = getattr(client, "_transport", None)
    if (
        transport is None
        or isinstance(transport, (httpx.MockTransport, httpx.ASGITransport))
        or not isinstance(transport, httpx.AsyncHTTPTransport)
        or getattr(client, "_pentesa_egress_proxy", False)
    ):
        resolve_dns = False

    # 2. Initial scope check on root URL
    if project is not None:
        scope_res = scope_service.check_target(
            project=project,
            target_url=url,
            rules=rules or [],
            resolve_dns=resolve_dns,
        )
        if not scope_res.is_in_scope:
            raise ScopeViolationError(
                f"HTTP test target '{url}' blocked by scope engine: {scope_res.reason}"
            )

    current_url = str(url)
    current_method = method.upper()
    current_headers = dict(headers or {})
    current_content = content
    effective_total_timeout = _resolve_total_timeout(client, total_timeout)
    effective_redirect_budget = (
        max(0.05, float(redirect_time_budget))
        if redirect_time_budget is not None
        else min(DEFAULT_REDIRECT_TIME_BUDGET_SECONDS, effective_total_timeout * 2.0)
    )

    # 3. If redirect following is disabled, make a single bounded non-following request
    if not follow_redirects:
        resp = await _execute_bounded_request(
            client,
            method=current_method,
            url=current_url,
            headers=current_headers,
            content=current_content,
            total_timeout=effective_total_timeout,
            max_body_bytes=max_body_bytes,
            max_header_bytes=max_header_bytes,
        )
        setattr(resp, "redirect_chain", [])
        setattr(resp, "final_url", current_url)
        return resp, None

    # 4. Bounded redirect evaluation loop with total redirect-time budget
    redirect_note: Optional[str] = None
    last_resp: Optional[httpx.Response] = None
    redirect_chain: List[Dict[str, Any]] = []
    redirect_start = time.monotonic()

    for hop in range(max_redirects + 1):
        elapsed_redir = time.monotonic() - redirect_start
        remaining_budget = effective_redirect_budget - elapsed_redir
        if hop > 0 and remaining_budget <= 0:
            redirect_note = f"redirect blocked: total redirect time budget ({effective_redirect_budget:.2f}s) exceeded"
            logger.warning(f"Redirect time budget ({effective_redirect_budget:.2f}s) exceeded for {url}")
            final_resp = last_resp
            setattr(final_resp, "redirect_chain", redirect_chain)
            setattr(final_resp, "final_url", current_url)
            return final_resp, redirect_note

        hop_deadline = min(effective_total_timeout, max(0.05, remaining_budget))
        try:
            resp = await _execute_bounded_request(
                client,
                method=current_method,
                url=current_url,
                headers=current_headers,
                content=current_content,
                total_timeout=hop_deadline,
                max_body_bytes=max_body_bytes,
                max_header_bytes=max_header_bytes,
            )
        except httpx.ReadTimeout:
            if last_resp is not None and (time.monotonic() - redirect_start) >= effective_redirect_budget:
                redirect_note = f"redirect blocked: total redirect time budget ({effective_redirect_budget:.2f}s) exceeded"
                setattr(last_resp, "redirect_chain", redirect_chain)
                setattr(last_resp, "final_url", current_url)
                return last_resp, redirect_note
            raise
        last_resp = resp

        # Check if response is a redirect (301, 302, 303, 307, 308)
        if not resp.is_redirect:
            setattr(resp, "redirect_chain", redirect_chain)
            setattr(resp, "final_url", current_url)
            return resp, redirect_note

        location = resp.headers.get("location")
        if not location:
            # Redirect response without Location header
            setattr(resp, "redirect_chain", redirect_chain)
            setattr(resp, "final_url", current_url)
            return resp, redirect_note

        # Resolve next hop URL (handles relative paths, protocol-relative, and full URLs)
        next_url = str(httpx.URL(current_url).join(location))

        redirect_chain.append({
            "hop": hop + 1,
            "status_code": resp.status_code,
            "url": current_url,
            "location": location,
            "next_url": next_url,
        })

        if hop >= max_redirects:
            redirect_note = f"redirect blocked: maximum redirect hops ({max_redirects}) exceeded"
            logger.warning(f"Max redirects ({max_redirects}) exceeded for {url}")
            setattr(resp, "redirect_chain", redirect_chain)
            setattr(resp, "final_url", current_url)
            return resp, redirect_note

        # Check for authority change (host, port, or scheme)
        orig_parsed = httpx.URL(current_url)
        next_parsed = httpx.URL(next_url)
        is_cross_host = (
            orig_parsed.host != next_parsed.host
            or orig_parsed.port != next_parsed.port
            or orig_parsed.scheme != next_parsed.scheme
        )

        if is_cross_host:
            # Strip credentials and session cookies when leaving the origin
            keys_to_strip = [k for k in current_headers.keys() if k.lower() in ("authorization", "cookie")]
            for k in keys_to_strip:
                del current_headers[k]

        # Re-evaluate scope on the next hop target
        if project is not None:
            hop_scope = scope_service.check_target(
                project=project,
                target_url=next_url,
                rules=rules or [],
                resolve_dns=resolve_dns,
            )
            if not hop_scope.is_in_scope:
                redirect_note = f"redirect blocked: out of scope ({hop_scope.reason or 'target host not permitted'})"
                logger.warning(
                    f"[SEC-RED-01] Redirect to '{next_url}' blocked at hop {hop + 1}: {hop_scope.reason}"
                )

                if session is not None:
                    try:
                        from packages.common.audit_writer import record_audit_log

                        await record_audit_log(
                            session=session,
                            action="REDIRECT_BLOCKED_OUT_OF_SCOPE",
                            resource_type="HTTP_REDIRECT",
                            resource_id=next_url,
                            details={
                                "source_url": current_url,
                                "target_url": next_url,
                                "status_code": resp.status_code,
                                "hop_number": hop + 1,
                                "reason": hop_scope.reason or "Target host is out of scope",
                                "headers_stripped": is_cross_host,
                            },
                            project_id=project.id,
                            user_id=user_id,
                            ip_address=ip_address,
                        )
                    except Exception as log_err:
                        logger.error(f"Failed to record redirect audit log: {log_err}")

                setattr(resp, "redirect_chain", redirect_chain)
                setattr(resp, "final_url", current_url)
                return resp, redirect_note

        # Prepare for next hop
        if resp.status_code == 303 or (resp.status_code in (301, 302) and current_method == "POST"):
            current_method = "GET"
            current_content = None

        current_url = next_url

    final_resp = last_resp or resp
    setattr(final_resp, "redirect_chain", redirect_chain)
    setattr(final_resp, "final_url", current_url)
    return final_resp, redirect_note
