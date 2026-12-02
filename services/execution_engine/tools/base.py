"""Base security tool execution wrapper with strict sandboxing and scope enforcement."""

import abc
import asyncio
import logging
import os
import shutil
import signal
import subprocess
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from database.models.project import Project
from database.models.scope import ScopeRule
from packages.common.exceptions import ScopeViolationError, ToolNotAvailableError
from services.scope_engine.service import scope_service

logger = logging.getLogger(__name__)


class ToolExecutionResult:
    """Normalized result returned by all security tool wrappers."""

    def __init__(
        self,
        tool_name: str,
        target_url: str,
        argv: List[str],
        status: str,  # SUCCESS, FAILED, TIMEOUT, CANCELLED, SCOPE_REJECTED, NOT_EXECUTED
        exit_code: Optional[int] = None,
        duration_ms: Optional[int] = None,
        stdout: str = "",
        stderr: str = "",
        findings: Optional[List[Dict[str, Any]]] = None,
        error_message: Optional[str] = None,
        is_simulated: bool = False
    ):
        self.tool_name = tool_name
        self.target_url = target_url
        self.argv = argv
        self.status = status
        self.exit_code = exit_code
        self.duration_ms = duration_ms
        self.stdout = stdout
        self.stderr = stderr
        self.findings = findings or []
        self.error_message = error_message
        self.is_simulated = is_simulated


class BaseToolWrapper(abc.ABC):
    """Abstract base tool runner enforcing zero shell execution and scope pre-validation."""

    def __init__(self, tool_name: str, binary_name: str):
        self.tool_name = tool_name
        self.binary_name = binary_name

    def is_installed(self) -> bool:
        """Check if binary exists on system PATH."""
        return shutil.which(self.binary_name) is not None

    def get_binary_path(self) -> Optional[str]:
        """Return absolute path to binary."""
        return shutil.which(self.binary_name)

    async def validate_scope(
        self,
        session: AsyncSession,
        project_id: uuid.UUID,
        target_url: str
    ) -> None:
        """Enforce Layer 1 & 2 scope rules before spawning any tool subprocess."""
        proj_stmt = select(Project).where(Project.id == project_id)
        proj = (await session.execute(proj_stmt)).scalar_one_or_none()
        if not proj:
            raise ScopeViolationError(f"Project {project_id} not found.")

        # V7 Lab-Only Guardrail (NI-03 interim enforcement without containerized Layer-2 egress proxy)
        layer2_enabled = os.getenv("PENTESA_LAYER2_EGRESS_ENABLED", "").lower() in ("1", "true", "yes")
        if not layer2_enabled:
            from urllib.parse import urlparse
            import ipaddress
            parsed_host = urlparse(target_url).hostname or target_url

            is_private = False
            if (
                parsed_host in ("localhost", "127.0.0.1", "::1", "target-juiceshop", "redirector", "canary", "test-server")
                or parsed_host.startswith("bench-")
                or parsed_host.endswith(".test")
                or parsed_host.endswith(".internal")
            ):
                is_private = True
            else:
                try:
                    ip_obj = ipaddress.ip_address(parsed_host)
                    if ip_obj.is_private or ip_obj.is_loopback:
                        is_private = True
                except ValueError:
                    pass

            if not (proj.allow_internal_networks and is_private):
                raise ScopeViolationError(
                    f"Layer-2 egress proxy not active (PENTESA_LAYER2_EGRESS_ENABLED!=true): "
                    f"Tool execution against '{target_url}' refused with HTTP 403. Subprocess tools are restricted to "
                    f"authorized private lab targets with allow_internal_networks=True."
                )

        rules_stmt = select(ScopeRule).where(ScopeRule.project_id == project_id)
        rules = (await session.execute(rules_stmt)).scalars().all()

        res = scope_service.check_target(
            project=proj,
            target_url=target_url,
            rules=rules,
            resolve_dns=False
        )
        if not res.is_in_scope:
            raise ScopeViolationError(
                f"Tool execution target '{target_url}' blocked by scope engine: {res.reason}"
            )

    def build_sanitized_env(self, proxy_url: Optional[str] = None) -> Dict[str, str]:
        """Construct sanitized environment variables, purging database keys, secrets, and NO_PROXY bypasses."""
        allowed_keys = ["PATH", "SYSTEMROOT", "TMP", "TEMP", "USERPROFILE", "HOME", "LANG", "TZ"]
        clean_env = {k: os.environ[k] for k in allowed_keys if k in os.environ}
        if proxy_url:
            clean_env["HTTP_PROXY"] = proxy_url
            clean_env["HTTPS_PROXY"] = proxy_url
            clean_env["ALL_PROXY"] = proxy_url
            clean_env["http_proxy"] = proxy_url
            clean_env["https_proxy"] = proxy_url
            clean_env["all_proxy"] = proxy_url
        return clean_env

    @abc.abstractmethod
    def build_argv(self, target_url: str, options: Dict[str, Any]) -> List[str]:
        """Compile strongly-typed argv array without shell interpolation."""
        pass

    @abc.abstractmethod
    def parse_output(self, stdout: str) -> List[Dict[str, Any]]:
        """Parse tool output into normalized finding dictionaries."""
        pass

    async def execute(
        self,
        session: AsyncSession,
        project_id: uuid.UUID,
        target_url: str,
        options: Optional[Dict[str, Any]] = None,
        timeout_seconds: int = 180
    ) -> ToolExecutionResult:
        """Execute sandboxed subprocess with scope check, timeout, and output parsing."""
        opts = options or {}

        # 1. Scope Enforcement Gate
        await self.validate_scope(session, project_id, target_url)

        start_time = time.time()
        binary_path = self.get_binary_path()

        # If binary is not installed, verify whether simulation is allowed under strict test constraints
        if not binary_path:
            is_test_env = os.getenv("PENTESA_ENV") == "test"
            allow_sim_env = os.getenv("PENTESA_ALLOW_TOOL_SIMULATION", "").lower() in ("1", "true")
            allow_sim_opt = bool(opts.get("allow_simulation") or opts.get("simulate_finding"))

            # Simulation is strictly disallowed in production or when not explicitly flagged for tests
            if is_test_env and allow_sim_env and allow_sim_opt:
                logger.warning(
                    f"Tool '{self.tool_name}' binary not installed. Running simulated execution under explicit TEST mode."
                )
                argv = self.build_argv(target_url, opts)
                return await self.simulate_execution(target_url, argv, opts)
            else:
                logger.error(
                    f"Security tool '{self.tool_name}' binary is not installed or accessible on system PATH. "
                    f"Simulation is prohibited (PENTESA_ENV='{os.getenv('PENTESA_ENV')}', allow_sim={allow_sim_env})."
                )
                raise ToolNotAvailableError(self.tool_name)

        # 1b. Layer-2 Egress Proxy Job Registration (ADR-011 C3/C8)
        from services.egress_proxy.client import (
            close_egress_job,
            is_layer2_egress_enabled,
            register_egress_job,
        )

        egress_job_id: Optional[str] = None
        proxy_url: Optional[str] = opts.get("proxy_url")
        require_proxy = (
            is_layer2_egress_enabled()
            and (
                os.getenv("PENTESA_ENV", "").lower() != "test"
                or os.getenv("PENTESA_EGRESS_STRICT", "").lower() in ("1", "true", "yes")
            )
        )
        if require_proxy and not proxy_url:
            proj_row = (await session.execute(select(Project).where(Project.id == project_id))).scalar_one_or_none()
            rules_rows = (await session.execute(select(ScopeRule).where(ScopeRule.project_id == project_id))).scalars().all()
            egress_job_id, proxy_url = await register_egress_job(
                project=proj_row,
                rules=rules_rows,
                target_url=target_url,
                rate_limit_rps=float(opts.get("rate_limit", 25)),
                ttl_seconds=max(60, int(timeout_seconds) + 60),
            )
            opts = {**opts, "proxy_url": proxy_url}

        # 2. Build typed argv
        argv = self.build_argv(target_url, opts)

        clean_env = self.build_sanitized_env(proxy_url=proxy_url)
        proc: Optional[asyncio.subprocess.Process] = None

        spawn_kwargs: Dict[str, Any] = {
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.PIPE,
            "env": clean_env,
        }
        if os.name == "posix":
            spawn_kwargs["start_new_session"] = True
        elif hasattr(subprocess, "CREATE_NEW_PROCESS_GROUP"):
            spawn_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

        try:
            # 3. Spawn subprocess in its own process group/session (NO shell=True)
            proc = await asyncio.create_subprocess_exec(*argv, **spawn_kwargs)

            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(),
                timeout=float(timeout_seconds)
            )

            duration_ms = int((time.time() - start_time) * 1000)
            stdout_str = stdout_bytes.decode("utf-8", errors="replace")
            stderr_str = stderr_bytes.decode("utf-8", errors="replace")

            status = "SUCCESS" if proc.returncode == 0 else "FAILED"
            try:
                findings = self.parse_output(stdout_str, baseline=opts.get("baseline"))
            except TypeError:
                findings = self.parse_output(stdout_str)

            return ToolExecutionResult(
                tool_name=self.tool_name,
                target_url=target_url,
                argv=argv,
                status=status,
                exit_code=proc.returncode,
                duration_ms=duration_ms,
                stdout=stdout_str,
                stderr=stderr_str,
                findings=findings
            )

        except asyncio.CancelledError:
            if proc is not None:
                await self._terminate_process_group(proc, grace_seconds=0.5)
            raise

        except asyncio.TimeoutError:
            duration_ms = int((time.time() - start_time) * 1000)
            stdout_str = ""
            stderr_str = ""
            if proc is not None:
                stdout_str, stderr_str = await self._terminate_process_group(proc, grace_seconds=0.5)

            findings = []
            if stdout_str:
                try:
                    findings = self.parse_output(stdout_str, baseline=opts.get("baseline"))
                except TypeError:
                    findings = self.parse_output(stdout_str)
                except Exception:
                    pass

            timeout_note = f"Tool execution timed out after {timeout_seconds}s. Partial execution parsed: {len(findings)} finding(s) ingested prior to termination."
            combined_stderr = f"{stderr_str}\n[TIMEOUT_NOTICE] {timeout_note}".strip() if stderr_str else f"[TIMEOUT_NOTICE] {timeout_note}"

            return ToolExecutionResult(
                tool_name=self.tool_name,
                target_url=target_url,
                argv=argv,
                status="TIMEOUT",
                exit_code=124,
                duration_ms=duration_ms,
                stdout=stdout_str,
                stderr=combined_stderr,
                findings=findings,
                error_message=f"Tool execution timed out after {timeout_seconds} seconds"
            )

        except Exception as e:
            if proc is not None and proc.returncode is None:
                await self._terminate_process_group(proc, grace_seconds=0.5)
            duration_ms = int((time.time() - start_time) * 1000)
            return ToolExecutionResult(
                tool_name=self.tool_name,
                target_url=target_url,
                argv=argv,
                status="FAILED",
                exit_code=1,
                duration_ms=duration_ms,
                error_message=str(e)
            )
        finally:
            if egress_job_id:
                await close_egress_job(egress_job_id)
            self._cleanup_temp_paths(opts)

    async def _terminate_process_group(
        self,
        proc: asyncio.subprocess.Process,
        grace_seconds: float = 0.5,
    ) -> Tuple[str, str]:
        """SIGTERM process group, wait short grace, SIGKILL if needed, await & reap to prevent orphans/zombies."""
        if proc.returncode is None:
            # Step 1: Graceful SIGTERM to process group (POSIX) or process (Windows)
            try:
                if os.name == "posix" and proc.pid:
                    os.killpg(proc.pid, signal.SIGTERM)
                else:
                    proc.terminate()
            except (ProcessLookupError, PermissionError, OSError):
                pass

            # Step 2: Short grace period
            try:
                await asyncio.wait_for(proc.wait(), timeout=grace_seconds)
            except (asyncio.TimeoutError, TimeoutError):
                # Step 3: Hard SIGKILL to entire process group
                try:
                    if os.name == "posix" and proc.pid:
                        os.killpg(proc.pid, signal.SIGKILL)
                    else:
                        proc.kill()
                except (ProcessLookupError, PermissionError, OSError):
                    try:
                        proc.kill()
                    except Exception:
                        pass

        # Step 4: Always await and reap process + drain pipes cleanly
        stdout_str = ""
        stderr_str = ""
        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(proc.communicate(), timeout=2.0)
            stdout_str = (stdout_bytes or b"").decode("utf-8", errors="replace")
            stderr_str = (stderr_bytes or b"").decode("utf-8", errors="replace")
        except Exception:
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except Exception:
                pass

        # Step 5: On POSIX (e.g. when worker is container PID 1), reap any reparented grandchildren
        if os.name == "posix":
            try:
                while True:
                    reaped_pid, _ = os.waitpid(-1, os.WNOHANG)
                    if reaped_pid == 0:
                        break
            except ChildProcessError:
                pass
        return stdout_str, stderr_str

    def _cleanup_temp_paths(self, opts: Dict[str, Any]) -> None:
        """Remove any temporary files or extracted wordlists registered for this execution."""
        paths = list(opts.get("_temp_paths") or [])
        for p in getattr(self, "_temp_paths", []):
            paths.append(p)
        for path in paths:
            if not path:
                continue
            try:
                if os.path.isdir(path):
                    shutil.rmtree(path, ignore_errors=True)
                elif os.path.exists(path):
                    os.unlink(path)
            except OSError:
                pass

    async def simulate_execution(
        self,
        target_url: str,
        argv: List[str],
        options: Dict[str, Any]
    ) -> ToolExecutionResult:
        """Simulate execution when tool binary is not installed on the system."""
        # Standard default mock execution result
        return ToolExecutionResult(
            tool_name=self.tool_name,
            target_url=target_url,
            argv=argv,
            status="SUCCESS",
            exit_code=0,
            duration_ms=50,
            stdout="[SIMULATED] Tool binary not installed on host; simulation completed cleanly.",
            stderr="",
            findings=[]
        )

