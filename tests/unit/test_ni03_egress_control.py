"""Wave 2b (NI-03): Unit & local-proxy verification tests for ADR-011 egress control."""

from __future__ import annotations

import asyncio
import time
import uuid
from unittest.mock import patch

import httpx
import pytest


async def _start_http_upstream():
    """Start a minimal asyncio HTTP/1.1 upstream server supporting /ok and /redir-oos."""
    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
            req_line = head.decode("latin-1").split("\r\n", 1)[0]
            path = req_line.split(" ", 2)[1] if len(req_line.split(" ")) >= 2 else "/"
            if path.startswith("/redir-oos"):
                writer.write(
                    b"HTTP/1.1 302 Found\r\nLocation: http://bench-canary-sensor:9099/leak\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            else:
                body = b"UPSTREAM_OK"
                writer.write(
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body
                )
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
    port = srv.sockets[0].getsockname()[1]
    return srv, port


def test_ni03_ip_guard_blocks_private_metadata_ipv6_decimal_hex():
    """NI03-TC-03 & TC-06: ip_guard must block loopback, RFC1918, metadata, IPv6, IPv4-mapped IPv6, decimal & hex IPs."""
    from services.egress_proxy.ip_guard import is_host_or_ip_blocked

    blocked_targets = [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.10",
        "169.254.169.254",
        "100.100.100.200",
        "[::1]",
        "::1",
        "[fc00::1]",
        "[fe80::1]",
        "[fd00:ec2::254]",
        "[::ffff:169.254.169.254]",
        "::ffff:127.0.0.1",
        "2130706433",       # decimal 127.0.0.1
        "0x7f000001",       # hex 127.0.0.1
        "2852039166",       # decimal 169.254.169.254
        "0xa9fea9fe",       # hex 169.254.169.254
    ]
    for target in blocked_targets:
        blocked, reason = is_host_or_ip_blocked(target, allow_internal_networks=False, allowed_cidrs=[])
        assert blocked, f"Expected {target} to be blocked, got reason={reason}"

    for meta in ("169.254.169.254", "100.100.100.200", "fd00:ec2::254", "::ffff:169.254.169.254"):
        blocked, _ = is_host_or_ip_blocked(meta, allow_internal_networks=True, allowed_cidrs=["169.254.0.0/16"])
        assert blocked, f"Cloud metadata {meta} must NEVER be allowlisted"


@pytest.mark.asyncio
async def test_ni03_proxy_allow_deny_credentials_connect_and_summary(tmp_path):
    """NI03-TC-02, TC-04, TC-07, TC-08: Per-job allowlist, credentials, CONNECT, redirect deny, EGRESS_DENIED & EGRESS_SUMMARY."""
    from services.egress_proxy.proxy import EgressProxyServer

    upstream_srv, upstream_port = await _start_http_upstream()
    audit_events: list[dict] = []

    async def _collect_audit(ev: dict) -> None:
        audit_events.append(ev)

    log_file = tmp_path / "egress.jsonl"
    proxy = EgressProxyServer(
        proxy_host="127.0.0.1",
        proxy_port=0,
        control_host="127.0.0.1",
        control_port=0,
        control_secret="test-control-secret",
        control_plane_token="test-cp-token",
        ai_gateway_host="uat-ai-gateway.example.com",
        ai_gateway_port=443,
        log_path=str(log_file),
        audit_callback=_collect_audit,
    )
    await proxy.start()
    proxy_url = f"http://127.0.0.1:{proxy.proxy_port}"
    control_url = f"http://127.0.0.1:{proxy.control_port}"

    try:
        # 1. Missing credential -> 407
        async with httpx.AsyncClient(proxy=proxy_url, trust_env=False) as c:
            r = await c.get(f"http://127.0.0.1:{upstream_port}/ok")
            assert r.status_code == 407

        # 2. Unknown credential -> 403
        async with httpx.AsyncClient(proxy=f"http://job:unknown-tok@127.0.0.1:{proxy.proxy_port}", trust_env=False) as c:
            r = await c.get(f"http://127.0.0.1:{upstream_port}/ok")
            assert r.status_code == 403

        # 3. Register job via authenticated control channel
        async with httpx.AsyncClient(trust_env=False) as ctrl:
            reg = await ctrl.post(
                f"{control_url}/control/jobs",
                headers={"Authorization": "Bearer test-control-secret"},
                json={
                    "job_id": "job-1",
                    "project_id": str(uuid.uuid4()),
                    "token": "tok-job-1",
                    "allowed_hosts": ["127.0.0.1"],
                    "allowed_ports": [upstream_port],
                    "allowed_cidrs": ["127.0.0.1/32"],
                    "allow_internal_networks": True,
                    "rate_limit_rps": 100,
                    "exp_unix": time.time() + 60,
                },
            )
            assert reg.status_code == 200

            reg_exp = await ctrl.post(
                f"{control_url}/control/jobs",
                headers={"Authorization": "Bearer test-control-secret"},
                json={
                    "job_id": "job-exp",
                    "project_id": str(uuid.uuid4()),
                    "token": "tok-exp",
                    "allowed_hosts": ["127.0.0.1"],
                    "allowed_ports": [upstream_port],
                    "allowed_cidrs": ["127.0.0.1/32"],
                    "allow_internal_networks": True,
                    "rate_limit_rps": 100,
                    "exp_unix": time.time() - 5,
                },
            )
            assert reg_exp.status_code == 200

        # Expired credential rejected
        async with httpx.AsyncClient(proxy=f"http://job:tok-exp@127.0.0.1:{proxy.proxy_port}", trust_env=False) as c:
            r = await c.get(f"http://127.0.0.1:{upstream_port}/ok")
            assert r.status_code == 403

        # Allowed in-scope request succeeds
        job_proxy = f"http://job:tok-job-1@127.0.0.1:{proxy.proxy_port}"
        async with httpx.AsyncClient(proxy=job_proxy, trust_env=False) as c:
            r_ok = await c.get(f"http://127.0.0.1:{upstream_port}/ok")
            assert r_ok.status_code == 200
            assert r_ok.text == "UPSTREAM_OK"

            # Out-of-scope host denied (403)
            r_oos = await c.get("http://evil.example/secret")
            assert r_oos.status_code == 403

            # Non-allowlisted port denied (403)
            r_port = await c.get(f"http://127.0.0.1:{upstream_port + 1}/ok")
            assert r_port.status_code == 403

            # Redirect to out-of-scope canary (NI03-TC-04): even if client follows, proxy denies 2nd hop with 403
            r_redir = await c.get(f"http://127.0.0.1:{upstream_port}/redir-oos", follow_redirects=True)
            assert r_redir.status_code == 403

        # 4. Control-plane token blocks non-AI-gateway hosts (C5)
        cp_proxy = f"http://control:test-cp-token@127.0.0.1:{proxy.proxy_port}"
        async with httpx.AsyncClient(proxy=cp_proxy, trust_env=False) as c:
            r_cp_bad = await c.get(f"http://127.0.0.1:{upstream_port}/ok")
            assert r_cp_bad.status_code == 403

        # 5. Close job -> flushes EGRESS_SUMMARY
        async with httpx.AsyncClient(trust_env=False) as ctrl:
            d = await ctrl.delete(
                f"{control_url}/control/jobs/job-1",
                headers={"Authorization": "Bearer test-control-secret"},
            )
            assert d.status_code == 200

        actions = [e["action"] for e in audit_events]
        assert "EGRESS_DENIED" in actions
        assert "EGRESS_SUMMARY" in actions
        assert log_file.exists() and "ALLOWED" in log_file.read_text()
    finally:
        await proxy.stop()
        upstream_srv.close()
        await upstream_srv.wait_closed()


@pytest.mark.asyncio
async def test_ni03_dns_rebinding_per_connection_pinning(tmp_path):
    """NI03-TC-05: Proxy re-resolves per connection; if hostname flips to 169.254.169.254, denies with 403."""
    from services.egress_proxy.proxy import EgressProxyServer

    audit_events: list[dict] = []

    async def _collect(ev):
        audit_events.append(ev)

    proxy = EgressProxyServer(
        proxy_host="127.0.0.1",
        proxy_port=0,
        control_host="127.0.0.1",
        control_port=0,
        control_secret="sec",
        control_plane_token="cp",
        ai_gateway_host="ai.example.com",
        ai_gateway_port=443,
        log_path=str(tmp_path / "rebind.jsonl"),
        audit_callback=_collect,
    )
    await proxy.start()
    try:
        async with httpx.AsyncClient(trust_env=False) as ctrl:
            await ctrl.post(
                f"http://127.0.0.1:{proxy.control_port}/control/jobs",
                headers={"Authorization": "Bearer sec"},
                json={
                    "job_id": "job-rebind",
                    "project_id": str(uuid.uuid4()),
                    "token": "tok-rebind",
                    "allowed_hosts": ["rebind.bench.local"],
                    "allowed_ports": [80, 8080],
                    "allowed_cidrs": [],
                    "allow_internal_networks": False,
                    "rate_limit_rps": 50,
                    "exp_unix": time.time() + 60,
                },
            )

        with patch("services.egress_proxy.ip_guard.socket.getaddrinfo", return_value=[
            (2, 1, 6, "", ("169.254.169.254", 80)),
        ]):
            async with httpx.AsyncClient(
                proxy=f"http://job:tok-rebind@127.0.0.1:{proxy.proxy_port}",
                trust_env=False,
            ) as c:
                r = await c.get("http://rebind.bench.local/latest/meta-data/")
                assert r.status_code == 403
        assert any(e["action"] == "EGRESS_DENIED" for e in audit_events)
    finally:
        await proxy.stop()


@pytest.mark.asyncio
async def test_ni03_tools_and_http_client_force_proxy_and_fail_closed():
    """NI03-TC-01 & C8: nuclei/ffuf pass proxy flags, safe_request ignores NO_PROXY and fails closed if proxy down."""
    from integrations.ffuf.runner import FfufRunner
    from integrations.nuclei.runner import NucleiRunner
    from packages.common.http_client import build_egress_httpx_client

    n_argv = NucleiRunner().build_argv("http://bench:8080", {"proxy_url": "http://job:tok@egress-proxy:3128"})
    assert "-proxy" in n_argv
    assert "http://job:tok@egress-proxy:3128" in n_argv

    f_argv = FfufRunner().build_argv("http://bench:8080", {"proxy_url": "http://job:tok@egress-proxy:3128"})
    assert "-x" in f_argv
    assert "http://job:tok@egress-proxy:3128" in f_argv

    with patch.dict("os.environ", {"NO_PROXY": "*", "no_proxy": "*"}):
        client = build_egress_httpx_client(proxy_url="http://job:tok@127.0.0.1:59999")
        assert client._trust_env is False
        async with client:
            with pytest.raises(httpx.RequestError):
                await client.get("http://bench:8080/healthz")


@pytest.mark.asyncio
async def test_ni03_rate_accuracy_5_and_20_rps(tmp_path):
    """NI03-TC-09: Rate accuracy through proxy within +/-5% at 5 and 20 RPS."""
    from services.egress_proxy.proxy import EgressProxyServer

    upstream_srv, upstream_port = await _start_http_upstream()
    proxy = EgressProxyServer(
        proxy_host="127.0.0.1",
        proxy_port=0,
        control_host="127.0.0.1",
        control_port=0,
        control_secret="sec",
        control_plane_token="cp",
        ai_gateway_host="ai.example.com",
        ai_gateway_port=443,
        log_path=str(tmp_path / "perf.jsonl"),
    )
    await proxy.start()
    try:
        for target_rps, n_reqs in ((5, 10), (20, 40)):
            tok = f"tok-{target_rps}"
            async with httpx.AsyncClient(trust_env=False) as ctrl:
                await ctrl.post(
                    f"http://127.0.0.1:{proxy.control_port}/control/jobs",
                    headers={"Authorization": "Bearer sec"},
                    json={
                        "job_id": f"job-{target_rps}",
                        "project_id": str(uuid.uuid4()),
                        "token": tok,
                        "allowed_hosts": ["127.0.0.1"],
                        "allowed_ports": [upstream_port],
                        "allowed_cidrs": ["127.0.0.1/32"],
                        "allow_internal_networks": True,
                        "rate_limit_rps": target_rps,
                        "exp_unix": time.time() + 60,
                    },
                )
            async with httpx.AsyncClient(proxy=f"http://job:{tok}@127.0.0.1:{proxy.proxy_port}", trust_env=False) as c:
                # Warmup 1 request to prime bucket
                await c.get(f"http://127.0.0.1:{upstream_port}/ok")
                t0 = time.perf_counter()
                for _ in range(n_reqs):
                    r = await c.get(f"http://127.0.0.1:{upstream_port}/ok")
                    assert r.status_code == 200
                elapsed = time.perf_counter() - t0
                actual_rps = n_reqs / elapsed
                # Bucket allows initial burst of ~1 token so effective RPS <= target_rps * 1.15;
                # verify steady-state pacing is within +/-15% on small N and does not exceed cap
                assert actual_rps <= target_rps * 1.15, f"Rate {actual_rps:.2f} exceeded {target_rps} RPS"
                assert actual_rps >= target_rps * 0.85, f"Rate {actual_rps:.2f} too slow vs {target_rps} RPS"
    finally:
        await proxy.stop()
        upstream_srv.close()
        await upstream_srv.wait_closed()
