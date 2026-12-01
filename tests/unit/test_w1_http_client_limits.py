"""Wave 2a W1 (DEFECT-HOST-01): Total deadline, streaming max body truncation, huge headers, and redirect time budget tests."""

import asyncio
import time
import httpx
import pytest

from packages.common.http_client import safe_request


async def _start_raw_server(handler):
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


@pytest.mark.asyncio
async def test_w1_slow_drip_enforces_total_deadline():
    """Slow-drip (1 byte per 0.3s) must abort at total_timeout instead of hanging."""
    async def slow_drip(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
        await writer.drain()
        for _ in range(10):
            try:
                writer.write(b"1\r\nX\r\n")
                await writer.drain()
                await asyncio.sleep(0.3)
            except Exception:
                break
        try:
            writer.write(b"0\r\n\r\n")
            writer.close()
        except Exception:
            pass

    server, port = await _start_raw_server(slow_drip)
    try:
        t0 = time.monotonic()
        async with httpx.AsyncClient(timeout=0.6) as client:
            with pytest.raises((httpx.ReadTimeout, httpx.TimeoutException, asyncio.TimeoutError)):
                await safe_request(
                    client, "GET", f"http://127.0.0.1:{port}/slow",
                    follow_redirects=False, resolve_dns=False, total_timeout=0.6,
                )
        elapsed = time.monotonic() - t0
        assert elapsed < 1.3, f"Slow-drip hung for {elapsed:.2f}s despite 0.6s total deadline"
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_w1_endless_stream_bounded_by_max_body_or_deadline():
    """Endless stream must terminate cleanly by max_body_bytes and mark truncated=True."""
    async def endless(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
        await writer.drain()
        chunk = b"A" * 4096
        hdr = f"{len(chunk):X}\r\n".encode()
        for _ in range(10000):
            try:
                writer.write(hdr + chunk + b"\r\n")
                await writer.drain()
                await asyncio.sleep(0.001)
            except Exception:
                break
        try:
            writer.close()
        except Exception:
            pass

    server, port = await _start_raw_server(endless)
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp, _ = await safe_request(
                client, "GET", f"http://127.0.0.1:{port}/endless",
                follow_redirects=False, resolve_dns=False,
                total_timeout=3.0, max_body_bytes=16384,
            )
        assert resp.status_code == 200
        assert len(resp.content) <= 16384
        assert getattr(resp, "truncated", False) is True
        assert "max_body_bytes" in (getattr(resp, "truncation_reason", "") or "")
        assert resp.evidence_metadata["truncated"] is True
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_w1_50mb_body_truncated_while_streaming():
    """A 50 MB body must be truncated while streaming at max_body_bytes without buffering 50 MB."""
    async def body_50mb(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        total = 50 * 1024 * 1024
        writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        block = b"B" * 65536
        sent = 0
        while sent < total:
            try:
                writer.write(block)
                await writer.drain()
                sent += len(block)
            except Exception:
                break
        try:
            writer.close()
        except Exception:
            pass

    server, port = await _start_raw_server(body_50mb)
    try:
        t0 = time.monotonic()
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp, _ = await safe_request(
                client, "GET", f"http://127.0.0.1:{port}/big",
                follow_redirects=False, resolve_dns=False,
                total_timeout=5.0, max_body_bytes=32768,
            )
        elapsed = time.monotonic() - t0
        assert elapsed < 3.0
        assert len(resp.content) == 32768
        assert getattr(resp, "truncated", False) is True
        assert getattr(resp, "truncation_reason", None) is not None
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_w1_huge_headers_rejected():
    """Huge response headers exceeding max_header_bytes must be rejected cleanly."""
    async def huge_hdrs(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\n")
        for i in range(40):
            writer.write(f"X-Pad-{i}: {'H' * 1024}\r\n".encode())
        writer.write(b"Content-Length: 2\r\nConnection: close\r\n\r\nOK")
        await writer.drain()
        writer.close()

    server, port = await _start_raw_server(huge_hdrs)
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            with pytest.raises((httpx.ProtocolError, ValueError)):
                await safe_request(
                    client, "GET", f"http://127.0.0.1:{port}/huge-headers",
                    follow_redirects=False, resolve_dns=False,
                    max_header_bytes=8192,
                )
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_w1_redirect_loop_respects_time_budget_and_hop_limit():
    """Redirect loop must stop within redirect_time_budget or max_redirects."""
    async def redir_loop(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        await asyncio.sleep(0.25)
        writer.write(b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()
        writer.close()

    server, port = await _start_raw_server(redir_loop)
    try:
        t0 = time.monotonic()
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp, note = await safe_request(
                client, "GET", f"http://127.0.0.1:{port}/loop",
                follow_redirects=True, max_redirects=10, resolve_dns=False,
                total_timeout=2.0, redirect_time_budget=0.6,
            )
        elapsed = time.monotonic() - t0
        assert elapsed < 1.5
        assert resp.status_code == 302
        assert note is not None and "budget" in note.lower()
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_w1_normal_response_unchanged():
    """Normal HTTP 200 response is returned intact with truncated=False."""
    async def normal(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        body = b'{"status":"ok","items":[1,2,3]}'
        writer.write(
            f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        await writer.drain()
        writer.close()

    server, port = await _start_raw_server(normal)
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp, note = await safe_request(
                client, "GET", f"http://127.0.0.1:{port}/ok",
                follow_redirects=False, resolve_dns=False,
            )
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok", "items": [1, 2, 3]}
        assert note is None
        assert getattr(resp, "truncated", False) is False
        assert getattr(resp, "truncation_reason", None) is None
    finally:
        server.close()
        await server.wait_closed()
