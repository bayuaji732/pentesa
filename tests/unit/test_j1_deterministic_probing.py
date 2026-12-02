"""Gate 7 J1: Tests for deterministic probe selection, configurable cap, and report coverage (DEFECT-VULN-01)."""

from __future__ import annotations

import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from agents.vulnerability.vuln_agent import VulnerabilityAgent
from packages.common.config import settings
from services.orchestrator.state import PentestWorkflowState


def _make_bench_inventory(order: str = "a") -> list[dict]:
    """Build a 30-endpoint inventory with 20 parameterized GET endpoints in two different DB orders."""
    endpoints = [
        {"url": "http://bench:8080/sqli/search", "url_path": "/sqli/search", "http_method": "GET", "parameters": {"query": [{"name": "q"}]}},
        {"url": "http://bench:8080/sqli/secure", "url_path": "/sqli/secure", "http_method": "GET", "parameters": {"query": [{"name": "q"}]}},
        {"url": "http://bench:8080/xss/reflect", "url_path": "/xss/reflect", "http_method": "GET", "parameters": {"query": [{"name": "name"}]}},
        {"url": "http://bench:8080/xss/secure", "url_path": "/xss/secure", "http_method": "GET", "parameters": {"query": [{"name": "name"}]}},
        {"url": "http://bench:8080/ssrf/fetch", "url_path": "/ssrf/fetch", "http_method": "GET", "parameters": {"query": [{"name": "url"}]}},
        {"url": "http://bench:8080/ssrf/secure", "url_path": "/ssrf/secure", "http_method": "GET", "parameters": {"query": [{"name": "url"}]}},
        {"url": "http://bench:8080/api/user/{user_id}/profile", "url_path": "/api/user/{user_id}/profile", "http_method": "GET", "parameters": {"query": [{"name": "user_id"}]}},
        {"url": "http://bench:8080/api/user/{user_id}/secure-profile", "url_path": "/api/user/{user_id}/secure-profile", "http_method": "GET", "parameters": {"query": [{"name": "user_id"}]}},
        {"url": "http://bench:8080/admin/config", "url_path": "/admin/config", "http_method": "GET", "parameters": {"query": [{"name": "Authorization"}]}},
        {"url": "http://bench:8080/admin/secure-config", "url_path": "/admin/secure-config", "http_method": "GET", "parameters": {"query": [{"name": "Authorization"}]}},
        {"url": "http://bench:8080/jwt/profile", "url_path": "/jwt/profile", "http_method": "GET", "parameters": {"query": [{"name": "Authorization"}]}},
        {"url": "http://bench:8080/jwt/secure", "url_path": "/jwt/secure", "http_method": "GET", "parameters": {"query": [{"name": "Authorization"}]}},
        {"url": "http://bench:8080/files/read", "url_path": "/files/read", "http_method": "GET", "parameters": {"query": [{"name": "filename"}]}},
        {"url": "http://bench:8080/files/secure", "url_path": "/files/secure", "http_method": "GET", "parameters": {"query": [{"name": "filename"}]}},
        {"url": "http://bench:8080/cmd/ping", "url_path": "/cmd/ping", "http_method": "GET", "parameters": {"query": [{"name": "host"}]}},
        {"url": "http://bench:8080/cmd/secure", "url_path": "/cmd/secure", "http_method": "GET", "parameters": {"query": [{"name": "host"}]}},
        {"url": "http://bench:8080/ssti/render", "url_path": "/ssti/render", "http_method": "GET", "parameters": {"query": [{"name": "name"}]}},
        {"url": "http://bench:8080/ssti/secure", "url_path": "/ssti/secure", "http_method": "GET", "parameters": {"query": [{"name": "name"}]}},
        {"url": "http://bench:8080/api/v1/orders/all", "url_path": "/api/v1/orders/all", "http_method": "GET", "parameters": {"query": [{"name": "Authorization"}]}},
        {"url": "http://bench:8080/api/v1/orders/secure", "url_path": "/api/v1/orders/secure", "http_method": "GET", "parameters": {"query": [{"name": "Authorization"}]}},
        # Unparameterized GET endpoints
        {"url": "http://bench:8080/health", "url_path": "/health", "http_method": "GET", "parameters": {}},
        {"url": "http://bench:8080/aaa/static", "url_path": "/aaa/static", "http_method": "GET", "parameters": {}},
        # POST endpoints
        {"url": "http://bench:8080/auth/login", "url_path": "/auth/login", "http_method": "POST", "parameters": {"query": [{"name": "password"}]}},
    ]
    if order == "b":
        return list(reversed(endpoints))
    return endpoints


def test_default_probe_cap_is_configurable_and_high():
    """DEFECT-VULN-01: Default cap must be configurable via settings and high enough (e.g. 200)."""
    assert hasattr(settings, "max_probed_endpoints")
    assert settings.max_probed_endpoints >= 200


def test_select_probe_targets_deterministic_order_and_cap():
    """Endpoints with parameters sort first, then by path, independent of DB row order."""
    from agents.vulnerability.vuln_agent import select_probe_targets

    inv_a = _make_bench_inventory("a")
    inv_b = _make_bench_inventory("b")

    selected_a, skipped_a = select_probe_targets(inv_a, "http://bench:8080", max_targets=200)
    selected_b, skipped_b = select_probe_targets(inv_b, "http://bench:8080", max_targets=200)

    assert selected_a == selected_b, "Probe target selection must not depend on DB row order"
    assert skipped_a == []
    assert skipped_b == []

    # /ssti/render must be included when cap=200 (previously dropped by hardcoded [:12])
    paths = [url.replace("http://bench:8080", "") for url, _ in selected_a]
    assert "/ssti/render" in paths
    assert "/cmd/ping" in paths
    assert "/sqli/search" in paths
    assert "/xss/reflect" in paths

    # Stable sort: paths are sorted alphabetically among parameterized endpoints
    # (excluding fallback targets appended only if not present)
    inv_paths = [p for p in paths if p not in ("/products", "/search", "/rest/products/search")]
    assert inv_paths == sorted(inv_paths)

    # When cap is smaller than target count, skipped list is populated deterministically (never silent)
    sel_cap, skip_cap = select_probe_targets(inv_a, "http://bench:8080", max_targets=5)
    assert len(sel_cap) == 5
    assert len(skip_cap) == len(selected_a) - 5


def test_workflow_state_records_probe_coverage_fields():
    """PentestWorkflowState must record probe_cap, probed_endpoints, and skipped_endpoints."""
    st = PentestWorkflowState(project_id=uuid.uuid4())
    assert hasattr(st, "probe_cap")
    assert hasattr(st, "probed_endpoints")
    assert hasattr(st, "skipped_endpoints")


@pytest.mark.asyncio
async def test_vuln_agent_records_cap_and_skipped_in_state():
    """VulnerabilityAgent must populate state.probe_cap, probed_endpoints, and skipped_endpoints."""
    inv = _make_bench_inventory("b")  # reversed order where /ssti/render would be near the start/end
    st = PentestWorkflowState(
        project_id=uuid.uuid4(),
        scan_profile="FULL",
        target_base_url="http://bench:8080",
        discovered_subdomains=["bench"],
        endpoints_inventory=inv,
    )

    mock_session = AsyncMock()
    mock_llm = AsyncMock()
    mock_llm.generate.return_value = MagicMock(
        content='{"strategy": "test"}',
        prompt_tokens=10,
        completion_tokens=10,
        total_tokens=20,
        cost_usd=0.0,
    )

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="ok", headers={"content-type": "text/plain"})

    transport = httpx.MockTransport(_handler)
    agent = VulnerabilityAgent(session=mock_session, llm_provider=mock_llm)
    agent.get_http_transport = lambda: transport
    agent.check_scope = AsyncMock(return_value=True)
    agent.generate_llm_response = AsyncMock(return_value=MagicMock(
        content='{"strategy": "test"}',
        prompt_tokens=10,
        completion_tokens=10,
        total_tokens=20,
        cost_usd=0.0,
    ))
    agent.log_decision = AsyncMock()
    agent.log_tool_call = AsyncMock()

    mock_tool_svc = MagicMock()
    mock_tool_svc.execute_tool = AsyncMock(return_value=MagicMock(status="COMPLETED", findings_count=0, raw_output=""))

    with patch("agents.vulnerability.vuln_agent.ToolService", return_value=mock_tool_svc), \
         patch.object(settings, "max_probed_endpoints", 6, create=True):
        await agent.execute(st)

    assert st.probe_cap == 6
    assert len(st.probed_endpoints) == 6
    assert len(st.skipped_endpoints) > 0
    assert any("skipped" in log["message"].lower() or "cap" in log["message"].lower() for log in st.execution_logs)


@pytest.mark.asyncio
async def test_report_context_includes_probed_of_discovered_sentence():
    """Report executive narrative must explicitly state 'probed X of Y discovered endpoints'."""
    from services.reporting_engine.context_builder import _build_probe_coverage_sentence

    sentence_full = _build_probe_coverage_sentence(probed=20, discovered=30, probe_cap=200, skipped=0)
    assert "probed 20 of 30 discovered endpoints" in sentence_full.lower()

    sentence_capped = _build_probe_coverage_sentence(probed=12, discovered=30, probe_cap=12, skipped=8)
    assert "probed 12 of 30 discovered endpoints" in sentence_capped.lower()
    assert "8" in sentence_capped
    assert "cap" in sentence_capped.lower()
