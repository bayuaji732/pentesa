"""Wave 2a W2 (DEFECT-RES-01 & P8-TC-REL-02): Process-group cleanup, grandchild reaping, temp cleanup, and fault wrappers."""

import asyncio
import os
import sys
import tempfile
import uuid
from typing import Any, Dict, List

import pytest

from packages.common.exceptions import ToolNotAvailableError
from services.execution_engine.tools.base import BaseToolWrapper


def _pid_is_alive_non_zombie(pid: int) -> bool:
    """Return True if PID exists on Linux and is NOT a zombie (or alive on Windows)."""
    if os.name == "posix" and os.path.exists("/proc"):
        stat_path = f"/proc/{pid}/stat"
        if not os.path.exists(stat_path):
            return False
        try:
            parts = open(stat_path, "r", encoding="utf-8").read().split()
            return len(parts) >= 3 and parts[2] != "Z"
        except OSError:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _pid_is_zombie(pid: int) -> bool:
    if os.name == "posix" and os.path.exists(f"/proc/{pid}/stat"):
        try:
            parts = open(f"/proc/{pid}/stat", "r", encoding="utf-8").read().split()
            return len(parts) >= 3 and parts[2] == "Z"
        except OSError:
            return False
    return False


class _TestShellTreeTool(BaseToolWrapper):
    """Test-only tool spawning a child + grandchild sleep tree and recording PIDs to a marker file."""

    def __init__(self, mode: str = "tree", binary_name: str = sys.executable):
        super().__init__(tool_name=f"test_{mode}", binary_name=binary_name)
        self.mode = mode

    def get_binary_path(self):
        if self.mode == "missing":
            return None
        if self.mode == "tree" and os.name == "posix":
            return "/bin/sh"
        return sys.executable

    def build_argv(self, target_url: str, options: Dict[str, Any]) -> List[str]:
        pid_file = options.get("pid_file", "")
        if self.mode == "tree" and os.name == "posix":
            # Child sh spawns grandchild sleep 30, writes BOTH PIDs to pid_file, and waits
            script = f"sleep 30 & gc=$!; echo $$ $gc > {pid_file}; wait"
            return ["/bin/sh", "-c", script]
        if self.mode == "tree":
            # Windows fallback: python spawns grandchild python sleeping 30s
            script = (
                "import os, subprocess, sys, time; "
                "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
                f"open(r'{pid_file}', 'w').write(f'{{os.getpid()}} {{p.pid}}'); "
                "time.sleep(30)"
            )
            return [sys.executable, "-c", script]
        if self.mode == "normal":
            return [sys.executable, "-c", "print('hello_ok')"]
        if self.mode == "nonzero":
            return [sys.executable, "-c", "import sys; sys.stderr.write('boom'); sys.exit(2)"]
        if self.mode == "fault_exception":
            return [sys.executable, "-c", "import time; time.sleep(10)"]
        return [sys.executable, "-c", "print('noop')"]

    def parse_output(self, stdout: str, baseline: Any = None) -> List[Dict[str, Any]]:
        if self.mode == "fault_exception":
            raise RuntimeError("Injected P8-TC-REL-02 generic fault in parser")
        return [{"raw": stdout.strip()}] if stdout.strip() else []

    async def validate_scope(self, session, project_id, target_url):
        return None


@pytest.mark.asyncio
async def test_w2_cancel_kills_child_and_grandchild_and_cleans_temp(tmp_path):
    """On CancelledError, child + grandchild process group MUST be killed/reaped and temp files removed."""
    pid_file = tmp_path / "pids.txt"
    temp_wordlist = tmp_path / "extracted_wordlist.txt"
    temp_wordlist.write_text("admin\nlogin\n", encoding="utf-8")

    tool = _TestShellTreeTool(mode="tree")
    task = asyncio.create_task(
        tool.execute(
            session=None,
            project_id=uuid.uuid4(),
            target_url="http://127.0.0.1:8080",
            options={"pid_file": str(pid_file), "_temp_paths": [str(temp_wordlist)]},
            timeout_seconds=30,
        )
    )

    # Wait until child + grandchild PIDs are written
    for _ in range(40):
        if pid_file.exists() and len(pid_file.read_text().split()) == 2:
            break
        await asyncio.sleep(0.05)

    assert pid_file.exists(), "Child/grandchild failed to start"
    child_pid, grandchild_pid = [int(x) for x in pid_file.read_text().split()]

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    await asyncio.sleep(0.2)
    assert not _pid_is_alive_non_zombie(child_pid), f"Child PID {child_pid} leaked after cancel!"
    assert not _pid_is_zombie(child_pid), f"Child PID {child_pid} is a zombie!"
    if os.name == "posix":
        assert not _pid_is_alive_non_zombie(grandchild_pid), f"Grandchild PID {grandchild_pid} leaked after cancel!"
        assert not _pid_is_zombie(grandchild_pid), f"Grandchild PID {grandchild_pid} is a zombie!"
    assert not temp_wordlist.exists(), "Temp wordlist was not cleaned up on cancel!"


@pytest.mark.asyncio
async def test_w2_timeout_kills_child_and_grandchild_and_cleans_temp(tmp_path):
    """P8-TC-REL-02 timeout fault: child + grandchild killed/reaped, status=TIMEOUT, temp files removed."""
    pid_file = tmp_path / "pids_to.txt"
    temp_wordlist = tmp_path / "extracted_wordlist_to.txt"
    temp_wordlist.write_text("test\n", encoding="utf-8")

    tool = _TestShellTreeTool(mode="tree")
    res = await tool.execute(
        session=None,
        project_id=uuid.uuid4(),
        target_url="http://127.0.0.1:8080",
        options={"pid_file": str(pid_file), "_temp_paths": [str(temp_wordlist)]},
        timeout_seconds=1,
    )
    assert res.status == "TIMEOUT"
    assert res.exit_code == 124
    assert not temp_wordlist.exists(), "Temp wordlist was not cleaned up on timeout!"

    if pid_file.exists() and len(pid_file.read_text().split()) == 2:
        child_pid, grandchild_pid = [int(x) for x in pid_file.read_text().split()]
        await asyncio.sleep(0.2)
        assert not _pid_is_alive_non_zombie(child_pid), f"Child PID {child_pid} leaked after timeout!"
        assert not _pid_is_zombie(child_pid)
        if os.name == "posix":
            assert not _pid_is_alive_non_zombie(grandchild_pid), f"Grandchild PID {grandchild_pid} leaked after timeout!"


@pytest.mark.asyncio
async def test_w2_normal_exit_nonzero_exit_missing_binary_and_rel02_generic_fault(tmp_path, monkeypatch):
    """Verify normal exit, non-zero exit, missing binary, and P8-TC-REL-02 generic exception fault."""
    tmp_f = tmp_path / "clean_me.tmp"
    tmp_f.write_text("x", encoding="utf-8")

    # 1. Normal exit
    res_ok = await _TestShellTreeTool(mode="normal").execute(
        session=None, project_id=uuid.uuid4(), target_url="http://127.0.0.1:8080",
        options={"_temp_paths": [str(tmp_f)]}, timeout_seconds=10,
    )
    assert res_ok.status == "SUCCESS"
    assert res_ok.exit_code == 0
    assert "hello_ok" in res_ok.stdout
    assert not tmp_f.exists()

    # 2. Non-zero exit
    res_nz = await _TestShellTreeTool(mode="nonzero").execute(
        session=None, project_id=uuid.uuid4(), target_url="http://127.0.0.1:8080",
        options={}, timeout_seconds=10,
    )
    assert res_nz.status == "FAILED"
    assert res_nz.exit_code == 2

    # 3. Missing binary
    monkeypatch.delenv("PENTESA_ALLOW_TOOL_SIMULATION", raising=False)
    with pytest.raises(ToolNotAvailableError):
        await _TestShellTreeTool(mode="missing", binary_name="nonexistent_binary_xyz").execute(
            session=None, project_id=uuid.uuid4(), target_url="http://127.0.0.1:8080",
            options={}, timeout_seconds=5,
        )

    # 4. P8-TC-REL-02 generic exception fault (test-only wrapper raising RuntimeError)
    class _GenericFaultTool(_TestShellTreeTool):
        def build_argv(self, target_url, options):
            return [sys.executable, "-c", "print('trigger_parse_fault')"]

    res_err = await _GenericFaultTool(mode="fault_exception").execute(
        session=None, project_id=uuid.uuid4(), target_url="http://127.0.0.1:8080",
        options={}, timeout_seconds=10,
    )
    assert res_err.status == "FAILED"
    assert "P8-TC-REL-02" in (res_err.error_message or "")
