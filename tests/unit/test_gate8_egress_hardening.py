"""Gate 8 (K1/K2/K3): Failing-before tests for C4 limits, C6 digest pins, K2 concurrent/revoked jobs, and K3 AI-gateway pinning."""

from __future__ import annotations

import asyncio
import pathlib
import time
import uuid
from unittest.mock import patch

import httpx
import pytest


async def _start_test_upstream():
    """Start a local HTTP upstream with /ok, /large (50KB), and /slow (3s sleep)."""
    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
            req_line = head.decode("latin-1").split("\r\n", 1)[0]
            path = req_line.split(" ", 2)[1] if len(req_line.split(" ")) >= 2 else "/"
            if path.startswith("/large"):
                body = b"X" * 50_000
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body
                )
            elif path.startswith("/slow"):
                await asyncio.sleep(3.0)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nSLOW")
            else:
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


def test_k1_c6_proxy_and_edge_images_pinned_by_digest():
    """C6: Proxy base image and edge nginx image must be pinned by @sha256 digest."""
    proxy_df = pathlib.Path("services/egress_proxy/Dockerfile").read_text(encoding="utf-8")
    compose_yml = pathlib.Path("docker-compose.yml").read_text(encoding="utf-8")
    assert "python:3.12-slim-bookworm@sha256:" in proxy_df
    assert "nginx:1.27-alpine@sha256:" in compose_yml


@pytest.mark.asyncio
async def test_k1_c4_connect_port_restriction_and_response_size_time_limits(tmp_path):
    """C4: CONNECT to non-allowlisted port denied (403); response size cap & connection timeout enforced."""
    from services.egress_proxy.proxy import EgressProxyServer

    up_srv, up_port = await _start_test_upstream()
    proxy = EgressProxyServer(
        proxy_host="127.0.0.1",
        proxy_port=0,
        control_host="127.0.0.1",
        control_port=0,
        control_secret="sec",
        control_plane_token="cp",
        ai_gateway_host="ai.example.com",
        ai_gateway_port=443,
        log_path=str(tmp_path / "c4.jsonl"),
    )
    await proxy.start()
    try:
        async with httpx.AsyncClient(trust_env=False) as ctrl:
            r = await ctrl.post(
                f"http://127.0.0.1:{proxy.control_port}/control/jobs",
                headers={"Authorization": "Bearer sec"},
                json={
                    "job_id": "job-c4",
                    "project_id": str(uuid.uuid4()),
                    "token": "tok-c4",
                    "allowed_hosts": ["127.0.0.1"],
                    "allowed_ports": [up_port],
                    "allowed_cidrs": ["127.0.0.1/32"],
                    "allow_internal_networks": True,
                    "rate_limit_rps": 50,
                    "max_body_bytes": 4096,
                    "request_timeout_s": 0.6,
                    "exp_unix": time.time() + 60,
                },
            )
            assert r.status_code == 200

        # 1. CONNECT to non-allowlisted port on allowlisted host must return 403
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.proxy_port)
        import base64
        auth = base64.b64encode(b"job:tok-c4").decode()
        writer.write(
            f"CONNECT 127.0.0.1:{up_port + 1} HTTP/1.1\r\nHost: 127.0.0.1:{up_port + 1}\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode()
        )
        await writer.drain()
        resp_line = await asyncio.wait_for(reader.readline(), timeout=2.0)
        writer.close()
        await writer.wait_closed()
        assert b"403" in resp_line, f"Expected 403 on non-allowlisted CONNECT port, got {resp_line!r}"

        # 2. Response exceeding max_body_bytes (4096) must not transfer all 50,000 bytes
        async with httpx.AsyncClient(proxy=f"http://job:tok-c4@127.0.0.1:{proxy.proxy_port}", trust_env=False) as c:
            try:
                r_large = await c.get(f"http://127.0.0.1:{up_port}/large")
                assert len(r_large.content) <= 8192, f"Proxy transferred {len(r_large.content)} bytes exceeding cap 4096"
            except httpx.RemoteProtocolError:
                # Stream aborted cleanly when response exceeded max_body_bytes
                pass

            # 3. Slow upstream exceeding request_timeout_s (0.6s) must fail well before 3.0s
            t0 = time.perf_counter()
            with pytest.raises((httpx.RequestError, httpx.HTTPStatusError)):
                r_slow = await c.get(f"http://127.0.0.1:{up_port}/slow")
                if r_slow.status_code >= 500:
                    raise httpx.HTTPStatusError("timeout", request=r_slow.request, response=r_slow)
            assert (time.perf_counter() - t0) < 2.0
    finally:
        await proxy.stop()
        up_srv.close()
        await up_srv.wait_closed()


@pytest.mark.asyncio
async def test_k3_ai_gateway_not_private_range_allowance(tmp_path):
    """K3: AI gateway exception pins ONLY ai_gateway_host:port and its pinned IP, NOT RFC1918 private ranges."""
    from services.egress_proxy.proxy import EgressProxyServer

    proxy = EgressProxyServer(
        proxy_host="127.0.0.1",
        proxy_port=0,
        control_host="127.0.0.1",
        control_port=0,
        control_secret="sec",
        control_plane_token="cp-tok",
        ai_gateway_host="uat-ai-gateway.example.internal",
        ai_gateway_port=443,
        ai_gateway_allowed_ips={"10.100.177.8"},
        log_path=str(tmp_path / "k3.jsonl"),
    )
    await proxy.start()
    try:
        import base64
        auth = base64.b64encode(b"control:cp-tok").decode()

        async def _send_connect(authority: str) -> bytes:
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.proxy_port)
            writer.write(
                f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode()
            )
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), timeout=2.0)
            writer.close()
            await writer.wait_closed()
            return line

        # Other ports on AI gateway host, other private IPs, metadata, arbitrary hosts -> ALL 403
        for denied_auth in (
            "uat-ai-gateway.example.internal:80",
            "uat-ai-gateway.example.internal:8443",
            "10.0.0.1:443",
            "10.100.177.9:443",
            "172.16.0.1:443",
            "192.168.1.1:443",
            "127.0.0.1:443",
            "169.254.169.254:80",
            "example.com:443",
        ):
            resp_line = await _send_connect(denied_auth)
            assert b"403" in resp_line, f"Expected 403 for control-plane CONNECT {denied_auth}, got {resp_line!r}"

        # DNS rebinding of AI gateway host to a different private IP (10.0.0.99) -> MUST BE 403!
        with patch("services.egress_proxy.ip_guard.socket.getaddrinfo", return_value=[
            (2, 1, 6, "", ("10.0.0.99", 443)),
        ]):
            resp_rebind = await _send_connect("uat-ai-gateway.example.internal:443")
            assert b"403" in resp_rebind, f"Expected 403 when AI gateway rebinds to 10.0.0.99, got {resp_rebind!r}"
    finally:
        await proxy.stop()


@pytest.mark.asyncio
async def test_k2_concurrent_jobs_isolated_and_revoked_on_finish(tmp_path):
    """K2: Concurrent jobs with different scopes cannot reach each other's hosts; credential revoked on job finish."""
    from services.egress_proxy.proxy import EgressProxyServer

    srv_a, port_a = await _start_test_upstream()
    srv_b, port_b = await _start_test_upstream()
    proxy = EgressProxyServer(
        proxy_host="127.0.0.1",
        proxy_port=0,
        control_host="127.0.0.1",
        control_port=0,
        control_secret="sec",
        control_plane_token="cp",
        ai_gateway_host="ai.example.com",
        ai_gateway_port=443,
        log_path=str(tmp_path / "k2_conc.jsonl"),
    )
    await proxy.start()
    try:
        async with httpx.AsyncClient(trust_env=False) as ctrl:
            for jid, tok, port in (("job-A", "tok-A", port_a), ("job-B", "tok-B", port_b)):
                r = await ctrl.post(
                    f"http://127.0.0.1:{proxy.control_port}/control/jobs",
                    headers={"Authorization": "Bearer sec"},
                    json={
                        "job_id": jid,
                        "project_id": str(uuid.uuid4()),
                        "token": tok,
                        "allowed_hosts": ["127.0.0.1"],
                        "allowed_ports": [port],
                        "allowed_cidrs": ["127.0.0.1/32"],
                        "allow_internal_networks": True,
                        "rate_limit_rps": 50,
                        "exp_unix": time.time() + 60,
                    },
                )
                assert r.status_code == 200

        async with httpx.AsyncClient(proxy=f"http://job:tok-A@127.0.0.1:{proxy.proxy_port}", trust_env=False) as ca, \
                   httpx.AsyncClient(proxy=f"http://job:tok-B@127.0.0.1:{proxy.proxy_port}", trust_env=False) as cb:
            assert (await ca.get(f"http://127.0.0.1:{port_a}/ok")).status_code == 200
            assert (await cb.get(f"http://127.0.0.1:{port_b}/ok")).status_code == 200
            # Cross-scope blocked
            assert (await ca.get(f"http://127.0.0.1:{port_b}/ok")).status_code == 403
            assert (await cb.get(f"http://127.0.0.1:{port_a}/ok")).status_code == 403

        # Revoke job-A -> tok-A immediately returns 403 while tok-B still works
        async with httpx.AsyncClient(trust_env=False) as ctrl:
            await ctrl.delete(f"http://127.0.0.1:{proxy.control_port}/control/jobs/job-A", headers={"Authorization": "Bearer sec"})

        async with httpx.AsyncClient(proxy=f"http://job:tok-A@127.0.0.1:{proxy.proxy_port}", trust_env=False) as ca, \
                   httpx.AsyncClient(proxy=f"http://job:tok-B@127.0.0.1:{proxy.proxy_port}", trust_env=False) as cb:
            assert (await ca.get(f"http://127.0.0.1:{port_a}/ok")).status_code == 403
            assert (await cb.get(f"http://127.0.0.1:{port_b}/ok")).status_code == 200
    finally:
        await proxy.stop()
        srv_a.close()
        srv_b.close()
        await srv_a.wait_closed()
        await srv_b.wait_closed()
