"""Purpose-built asyncio HTTP/CONNECT Scope-Aware Egress Proxy (ADR-011 / NI-03)."""

from __future__ import annotations

import asyncio
import base64
import datetime
import hmac
import json
import logging
import os
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from services.egress_proxy.ip_guard import (
    is_host_or_ip_blocked,
    resolve_and_pin_host,
    strip_host_brackets,
)

logger = logging.getLogger("pentesa.egress_proxy")


class _TokenBucket:
    """Asyncio token-bucket rate limiter with smooth pacing (accurate within +/-5% at 5-50 RPS)."""

    def __init__(self, rate_rps: float):
        self.rate = max(0.5, float(rate_rps))
        self.capacity = max(1.0, min(2.0, self.rate * 0.25))
        self.tokens = self.capacity
        self.last = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        while True:
            async with self._lock:
                now = time.monotonic()
                elapsed = now - self.last
                self.last = now
                self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return
                wait_s = (1.0 - self.tokens) / self.rate
            await asyncio.sleep(wait_s)


@dataclass
class JobAllowlist:
    job_id: str
    project_id: str
    token: str
    allowed_hosts: Set[str]
    allowed_ports: Set[int]
    allowed_cidrs: List[str]
    allowed_ips: Set[str]
    allow_internal_networks: bool
    rate_limit_rps: float
    max_connections: int
    max_body_bytes: int
    request_timeout_s: float
    exp_unix: float
    bucket: _TokenBucket = field(init=False)
    sem: asyncio.Semaphore = field(init=False)
    # Aggregated per-host stats for EGRESS_SUMMARY (C7)
    summary_by_host: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.bucket = _TokenBucket(self.rate_limit_rps)
        self.sem = asyncio.Semaphore(max(1, self.max_connections))

    def host_allowed(self, host: str) -> bool:
        clean = strip_host_brackets(host)
        if clean in self.allowed_hosts:
            return True
        for pattern in self.allowed_hosts:
            if pattern.startswith("*.") and clean.endswith(pattern[1:]):
                return True
        return False

    def record_allowed(self, host: str, bytes_count: int) -> None:
        clean = strip_host_brackets(host)
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        entry = self.summary_by_host.get(clean)
        if entry is None:
            self.summary_by_host[clean] = {
                "host": clean,
                "count": 1,
                "bytes": bytes_count,
                "first_seen": now_iso,
                "last_seen": now_iso,
            }
        else:
            entry["count"] += 1
            entry["bytes"] += bytes_count
            entry["last_seen"] = now_iso


class EgressProxyServer:
    """Hardened HTTP/1.1 + CONNECT forward proxy with authenticated per-job control channel."""

    def __init__(
        self,
        *,
        proxy_host: str = "0.0.0.0",
        proxy_port: int = 3128,
        control_host: str = "0.0.0.0",
        control_port: int = 3129,
        control_secret: str = "",
        control_plane_token: str = "",
        ai_gateway_host: str = "",
        ai_gateway_port: int = 443,
        ai_gateway_allowed_ips: Optional[Set[str]] = None,
        log_path: str = "/app/data/evidence/egress_proxy.jsonl",
        audit_api_url: Optional[str] = None,
        audit_callback: Optional[Callable[[Dict[str, Any]], Awaitable[None]]] = None,
    ):
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.control_host = control_host
        self.control_port = control_port
        self.control_secret = control_secret
        self.control_plane_token = control_plane_token
        self.ai_gateway_host = strip_host_brackets(ai_gateway_host)
        self.ai_gateway_port = int(ai_gateway_port or 443)
        self.ai_gateway_allowed_ips: Set[str] = set(ai_gateway_allowed_ips or set())
        self.log_path = Path(log_path)
        self.audit_api_url = audit_api_url
        self.audit_callback = audit_callback

        self._jobs_by_token: Dict[str, JobAllowlist] = {}
        self._jobs_by_id: Dict[str, JobAllowlist] = {}
        self._proxy_server: Optional[asyncio.AbstractServer] = None
        self._control_server: Optional[asyncio.AbstractServer] = None

    async def start(self) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        # Pin exact AI gateway IP(s) at startup (K3: never a broad RFC1918 private-range allowance)
        if self.ai_gateway_host and not self.ai_gateway_allowed_ips:
            env_ips = os.getenv("PENTESA_AI_GATEWAY_ALLOWED_IPS", "").strip()
            if env_ips:
                self.ai_gateway_allowed_ips = {ip.strip() for ip in env_ips.split(",") if ip.strip()}
            else:
                import socket as _sock
                try:
                    infos = _sock.getaddrinfo(self.ai_gateway_host, self.ai_gateway_port, type=_sock.SOCK_STREAM)
                    self.ai_gateway_allowed_ips = {info[4][0] for info in infos if info and info[4]}
                except Exception as exc:
                    logger.warning("Could not pre-pin AI gateway IP for %s: %s", self.ai_gateway_host, exc)
        self._proxy_server = await asyncio.start_server(
            self._handle_proxy_client, self.proxy_host, self.proxy_port
        )
        self._control_server = await asyncio.start_server(
            self._handle_control_client, self.control_host, self.control_port
        )
        if self._proxy_server.sockets:
            self.proxy_port = self._proxy_server.sockets[0].getsockname()[1]
        if self._control_server.sockets:
            self.control_port = self._control_server.sockets[0].getsockname()[1]
        logger.info("EgressProxy listening on proxy=%s:%s control=%s:%s", self.proxy_host, self.proxy_port, self.control_host, self.control_port)

    async def stop(self) -> None:
        for srv in (self._proxy_server, self._control_server):
            if srv is not None:
                srv.close()
                await srv.wait_closed()

    def _write_jsonl(self, record: Dict[str, Any]) -> None:
        try:
            with self.log_path.open("a", encoding="utf-8") as fp:
                fp.write(json.dumps(record, default=str) + "\n")
        except Exception as exc:
            logger.warning("Failed writing proxy jsonl log: %s", exc)

    async def _emit_audit(self, event: Dict[str, Any]) -> None:
        if self.audit_callback is not None:
            try:
                res = self.audit_callback(event)
                if asyncio.iscoroutine(res):
                    await res
            except Exception as exc:
                logger.warning("audit_callback failed: %s", exc)
        if self.audit_api_url:
            await self._post_audit_to_api(event)

    async def _post_audit_to_api(self, event: Dict[str, Any]) -> None:
        try:
            parsed = urlsplit(self.audit_api_url)
            host = parsed.hostname or "api"
            port = parsed.port or (443 if parsed.scheme == "https" else 8000)
            path = parsed.path or "/api/v1/internal/egress/audit"
            body = json.dumps(event, default=str).encode("utf-8")
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=3.0)
            try:
                req = (
                    f"POST {path} HTTP/1.1\r\n"
                    f"Host: {host}:{port}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"X-Egress-Control-Secret: {self.control_secret}\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii") + body
                writer.write(req)
                await writer.drain()
                await asyncio.wait_for(reader.read(512), timeout=3.0)
            finally:
                writer.close()
                await writer.wait_closed()
        except Exception as exc:
            logger.warning("Failed posting audit event to API: %s", exc)

    # -----------------------------------------------------------------------
    # Control Plane HTTP Server (/healthz, POST /control/jobs, DELETE /control/jobs/{id})
    # -----------------------------------------------------------------------
    async def _handle_control_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
        except Exception:
            writer.close()
            return
        try:
            lines = raw_head.decode("latin-1").split("\r\n")
            req_parts = lines[0].split(" ", 2)
            if len(req_parts) < 2:
                await self._send_json(writer, 400, {"error": "bad request"})
                return
            method, path = req_parts[0].upper(), req_parts[1].split("?", 1)[0]
            headers: Dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if method == "GET" and path == "/healthz":
                await self._send_json(writer, 200, {"status": "ok", "active_jobs": len(self._jobs_by_id)})
                return

            auth = headers.get("authorization", "")
            supplied = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            if not self.control_secret or not hmac.compare_digest(supplied, self.control_secret):
                await self._send_json(writer, 401, {"error": "unauthorized"})
                return

            content_len = int(headers.get("content-length") or "0")
            body = await asyncio.wait_for(reader.readexactly(content_len), timeout=5.0) if content_len > 0 else b""

            if method == "POST" and path == "/control/jobs":
                data = json.loads(body.decode("utf-8"))
                job = JobAllowlist(
                    job_id=str(data["job_id"]),
                    project_id=str(data["project_id"]),
                    token=str(data["token"]),
                    allowed_hosts={strip_host_brackets(h) for h in data.get("allowed_hosts", []) if h},
                    allowed_ports={int(p) for p in data.get("allowed_ports", [80, 443, 8080, 8443])},
                    allowed_cidrs=[str(c) for c in data.get("allowed_cidrs", [])],
                    allowed_ips={str(ip) for ip in data.get("allowed_ips", [])},
                    allow_internal_networks=bool(data.get("allow_internal_networks", False)),
                    rate_limit_rps=float(data.get("rate_limit_rps", 25.0)),
                    max_connections=int(data.get("max_connections", 32)),
                    max_body_bytes=int(data.get("max_body_bytes", 10 * 1024 * 1024)),
                    request_timeout_s=float(data.get("request_timeout_s", 15.0)),
                    exp_unix=float(data.get("exp_unix", time.time() + 300.0)),
                )
                self._jobs_by_token[job.token] = job
                self._jobs_by_id[job.job_id] = job
                await self._send_json(writer, 200, {"status": "registered", "job_id": job.job_id})
                return

            if method == "DELETE" and path.startswith("/control/jobs/"):
                job_id = path[len("/control/jobs/"):].strip("/")
                job = self._jobs_by_id.pop(job_id, None)
                if job is not None:
                    self._jobs_by_token.pop(job.token, None)
                    await self._flush_job_summary(job)
                await self._send_json(writer, 200, {"status": "closed", "job_id": job_id})
                return

            await self._send_json(writer, 404, {"error": "not found"})
        except Exception as exc:
            await self._send_json(writer, 500, {"error": str(exc)})
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _flush_job_summary(self, job: JobAllowlist) -> None:
        for host, stats in job.summary_by_host.items():
            await self._emit_audit({
                "action": "EGRESS_SUMMARY",
                "resource_type": "EGRESS_PROXY",
                "resource_id": job.job_id,
                "details": {
                    "project_id": job.project_id,
                    "job_id": job.job_id,
                    "host": host,
                    "request_count": stats["count"],
                    "bytes_total": stats["bytes"],
                    "first_seen": stats["first_seen"],
                    "last_seen": stats["last_seen"],
                },
            })

    async def _send_json(self, writer: asyncio.StreamWriter, code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        writer.write(
            f"HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + body
        )
        await writer.drain()

    # -----------------------------------------------------------------------
    # Proxy Auth & Request Handling
    # -----------------------------------------------------------------------
    def _extract_proxy_credential(self, headers: Dict[str, str]) -> Tuple[Optional[str], Optional[str]]:
        raw = headers.get("proxy-authorization") or ""
        if not raw:
            return None, None
        parts = raw.split(" ", 1)
        if len(parts) != 2:
            return None, None
        scheme, val = parts[0].lower(), parts[1].strip()
        if scheme == "bearer":
            return "job", val
        if scheme == "basic":
            try:
                decoded = base64.b64decode(val).decode("utf-8")
                if ":" in decoded:
                    u, p = decoded.split(":", 1)
                    return u, p
            except Exception:
                return None, None
        return None, None

    async def _send_proxy_error(
        self,
        writer: asyncio.StreamWriter,
        status_code: int,
        reason: str,
        *,
        job_id: str = "unknown",
        project_id: Optional[str] = None,
        authority: str = "",
        method: str = "",
    ) -> None:
        self._write_jsonl({
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "decision": "DENIED",
            "status_code": status_code,
            "reason": reason,
            "job_id": job_id,
            "project_id": project_id,
            "method": method,
            "authority": authority,
        })
        await self._emit_audit({
            "action": "EGRESS_DENIED",
            "resource_type": "EGRESS_PROXY",
            "resource_id": job_id,
            "details": {
                "project_id": project_id,
                "job_id": job_id,
                "method": method,
                "authority": authority,
                "decision": "DENIED",
                "status_code": status_code,
                "reason": reason,
            },
        })
        msg = f"Egress Proxy Denied ({status_code}): {reason}\n".encode("utf-8")
        extra = "Proxy-Authenticate: Basic realm=\"pentesa-egress\"\r\n" if status_code == 407 else ""
        writer.write(
            f"HTTP/1.1 {status_code} {'Proxy Authentication Required' if status_code == 407 else 'Forbidden'}\r\n"
            f"{extra}Content-Type: text/plain\r\nContent-Length: {len(msg)}\r\nProxy-Connection: close\r\nConnection: close\r\n\r\n".encode("ascii")
            + msg
        )
        await writer.drain()

    async def _handle_proxy_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
        except Exception:
            writer.close()
            return

        try:
            text_head = raw_head.decode("latin-1")
            lines = text_head.split("\r\n")
            req_parts = lines[0].split(" ", 2)
            if len(req_parts) != 3:
                await self._send_proxy_error(writer, 400, "malformed request line")
                return
            method, target, _proto = req_parts[0].upper(), req_parts[1], req_parts[2]

            headers_list: List[Tuple[str, str]] = []
            headers_map: Dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers_list.append((k, v.strip()))
                    headers_map[k.strip().lower()] = v.strip()

            # Parse target host & port
            if method == "CONNECT":
                if ":" in target:
                    h_part, p_part = target.rsplit(":", 1)
                    host = strip_host_brackets(h_part)
                    port = int(p_part)
                else:
                    host = strip_host_brackets(target)
                    port = 443
                upstream_path = ""
            else:
                try:
                    parsed = urlsplit(target)
                    host = strip_host_brackets(parsed.hostname or "")
                    port = parsed.port or (443 if parsed.scheme == "https" else 80)
                    upstream_path = parsed.path or "/"
                    if parsed.query:
                        upstream_path += f"?{parsed.query}"
                except ValueError:
                    # Fallback for unbracketed IPv6 literals sent by some HTTP clients (e.g. httpcore)
                    raw_host = headers_map.get("host", "")
                    if raw_host.startswith("[") and "]" in raw_host:
                        host = strip_host_brackets(raw_host.split("]", 1)[0] + "]")
                        rest = raw_host.split("]", 1)[1]
                        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else 80
                    else:
                        host = strip_host_brackets(raw_host)
                        port = 80
                    upstream_path = "/"
                if not host:
                    host = strip_host_brackets(headers_map.get("host", "").split(":")[0])

            authority = f"{host}:{port}"

            # 1. Authenticate credential
            cred_user, cred_token = self._extract_proxy_credential(headers_map)
            if not cred_token:
                await self._send_proxy_error(writer, 407, "missing Proxy-Authorization", authority=authority, method=method)
                return

            # 2. Control-plane AI gateway static policy (C5)
            is_control_plane = (
                self.control_plane_token
                and cred_user == "control"
                and hmac.compare_digest(cred_token, self.control_plane_token)
            )
            if is_control_plane:
                if not self.ai_gateway_host or host != self.ai_gateway_host or port != self.ai_gateway_port:
                    await self._send_proxy_error(
                        writer, 403, f"control-plane policy permits {self.ai_gateway_host}:{self.ai_gateway_port} only",
                        job_id="control-plane", authority=authority, method=method,
                    )
                    return
                try:
                    pinned_ip, pinned_fam = resolve_and_pin_host(
                        host,
                        port,
                        allow_internal_networks=bool(self.ai_gateway_allowed_ips),
                        allowed_cidrs=[],
                        explicitly_allowed_ips=self.ai_gateway_allowed_ips,
                    )
                except PermissionError as exc:
                    await self._send_proxy_error(writer, 403, str(exc), job_id="control-plane", authority=authority, method=method)
                    return
                await self._forward_allowed(
                    reader, writer, method=method, host=host, port=port, pinned_ip=pinned_ip,
                    pinned_fam=pinned_fam, upstream_path=upstream_path, headers_list=headers_list,
                    headers_map=headers_map, job=None,
                )
                return

            # 3. Per-job allowlist verification (C3)
            job = self._jobs_by_token.get(cred_token)
            if job is None:
                await self._send_proxy_error(writer, 403, "unknown job proxy credential", authority=authority, method=method)
                return
            if time.time() > job.exp_unix:
                await self._send_proxy_error(
                    writer, 403, "expired job proxy credential",
                    job_id=job.job_id, project_id=job.project_id, authority=authority, method=method,
                )
                return

            # 4. Host & Port allowlist + IP/obfuscation guard (C4)
            blocked_lit, lit_reason = is_host_or_ip_blocked(
                host,
                allow_internal_networks=job.allow_internal_networks,
                allowed_cidrs=job.allowed_cidrs,
                explicitly_allowed_ips=job.allowed_ips,
            )
            if blocked_lit:
                await self._send_proxy_error(
                    writer, 403, lit_reason,
                    job_id=job.job_id, project_id=job.project_id, authority=authority, method=method,
                )
                return

            if not job.host_allowed(host):
                await self._send_proxy_error(
                    writer, 403, f"host '{host}' not in job allowlist",
                    job_id=job.job_id, project_id=job.project_id, authority=authority, method=method,
                )
                return

            if port not in job.allowed_ports:
                await self._send_proxy_error(
                    writer, 403, f"port {port} not in job allowlist",
                    job_id=job.job_id, project_id=job.project_id, authority=authority, method=method,
                )
                return

            # 5. Per-connection DNS re-resolution & IP pinning (C4 anti-rebinding)
            try:
                pinned_ip, pinned_fam = resolve_and_pin_host(
                    host,
                    port,
                    allow_internal_networks=job.allow_internal_networks,
                    allowed_cidrs=job.allowed_cidrs,
                    explicitly_allowed_ips=job.allowed_ips,
                )
            except PermissionError as exc:
                await self._send_proxy_error(
                    writer, 403, str(exc),
                    job_id=job.job_id, project_id=job.project_id, authority=authority, method=method,
                )
                return

            # 6. Per-job rate limit & concurrency limit
            await job.bucket.acquire()
            async with job.sem:
                await self._forward_allowed(
                    reader, writer, method=method, host=host, port=port, pinned_ip=pinned_ip,
                    pinned_fam=pinned_fam, upstream_path=upstream_path, headers_list=headers_list,
                    headers_map=headers_map, job=job,
                )
        except Exception as exc:
            logger.debug("Proxy client error: %s", exc)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _forward_allowed(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        *,
        method: str,
        host: str,
        port: int,
        pinned_ip: str,
        pinned_fam: int,
        upstream_path: str,
        headers_list: List[Tuple[str, str]],
        headers_map: Dict[str, str],
        job: Optional[JobAllowlist],
    ) -> None:
        timeout_s = job.request_timeout_s if job else 120.0
        max_body = job.max_body_bytes if job else 10 * 1024 * 1024
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(pinned_ip, port, family=pinned_fam),
                timeout=min(10.0, timeout_s),
            )
        except Exception as exc:
            msg = f"Upstream connect failed to {host}:{port}: {exc}\n".encode("utf-8")
            client_writer.write(
                f"HTTP/1.1 502 Bad Gateway\r\nContent-Length: {len(msg)}\r\nConnection: close\r\n\r\n".encode("ascii") + msg
            )
            await client_writer.drain()
            return

        total_bytes = 0
        try:
            if method == "CONNECT":
                client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await client_writer.drain()
                b1, b2 = await asyncio.gather(
                    self._pipe(client_reader, up_writer, timeout_s),
                    self._pipe(up_reader, client_writer, timeout_s),
                )
                total_bytes = b1 + b2
            else:
                req_lines = [f"{method} {upstream_path} HTTP/1.1"]
                has_host = False
                for k, v in headers_list:
                    kl = k.lower()
                    if kl in ("proxy-authorization", "proxy-connection", "connection"):
                        continue
                    if kl == "host":
                        has_host = True
                    req_lines.append(f"{k}: {v}")
                if not has_host:
                    req_lines.append(f"Host: {host}:{port}")
                req_lines.append("Connection: close")
                up_writer.write(("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1"))

                content_len = int(headers_map.get("content-length") or "0")
                if content_len > max_body:
                    raise ValueError(f"Request body {content_len} exceeds max_body_bytes {max_body}")
                if content_len > 0:
                    req_body = await asyncio.wait_for(client_reader.readexactly(content_len), timeout=timeout_s)
                    up_writer.write(req_body)
                    total_bytes += len(req_body)
                await up_writer.drain()

                resp_bytes = 0
                async with asyncio.timeout(timeout_s):
                    while True:
                        chunk = await up_reader.read(min(65536, max(1024, max_body)))
                        if not chunk:
                            break
                        if resp_bytes + len(chunk) > max_body:
                            allowed_rem = max(0, max_body - resp_bytes)
                            if allowed_rem > 0:
                                client_writer.write(chunk[:allowed_rem])
                                await client_writer.drain()
                                total_bytes += allowed_rem
                            break
                        client_writer.write(chunk)
                        await client_writer.drain()
                        resp_bytes += len(chunk)
                        total_bytes += len(chunk)
        finally:
            try:
                up_writer.close()
                await up_writer.wait_closed()
            except Exception:
                pass

        if job is not None:
            job.record_allowed(host, total_bytes)
        self._write_jsonl({
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "decision": "ALLOWED",
            "job_id": job.job_id if job else "control-plane",
            "project_id": job.project_id if job else None,
            "method": method,
            "host": host,
            "port": port,
            "pinned_ip": pinned_ip,
            "bytes": total_bytes,
        })

    async def _pipe(self, src: asyncio.StreamReader, dst: asyncio.StreamWriter, timeout_s: float) -> int:
        total = 0
        try:
            while True:
                data = await asyncio.wait_for(src.read(65536), timeout=timeout_s)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
                total += len(data)
        except Exception:
            pass
        return total


async def _run_main() -> None:
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
    ai_url = (
        os.getenv("PENTESA_LITELLM_BASE_URL")
        or os.getenv("LITELLM_BASE_URL")
        or os.getenv("LITELLM_URL")
        or ""
    )
    ai_host = urlsplit(ai_url).hostname or "" if ai_url else ""
    ai_port = urlsplit(ai_url).port or (443 if ai_url.startswith("https") else 80) if ai_url else 443

    srv = EgressProxyServer(
        proxy_host="0.0.0.0",
        proxy_port=int(os.getenv("EGRESS_PROXY_PORT", "3128")),
        control_host="0.0.0.0",
        control_port=int(os.getenv("EGRESS_CONTROL_PORT", "3129")),
        control_secret=os.getenv("PENTESA_EGRESS_CONTROL_SECRET", ""),
        control_plane_token=os.getenv("PENTESA_EGRESS_CONTROL_TOKEN", ""),
        ai_gateway_host=ai_host,
        ai_gateway_port=ai_port,
        log_path=os.getenv("PENTESA_EGRESS_LOG_PATH", "/app/data/evidence/egress_proxy.jsonl"),
        audit_api_url=os.getenv("PENTESA_EGRESS_AUDIT_API_URL", "http://api:8000/api/v1/internal/egress/audit"),
    )
    await srv.start()
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass
    await stop_event.wait()
    await srv.stop()


if __name__ == "__main__":
    asyncio.run(_run_main())
