"""Wave 2a W4: Verify Subfinder is removed from ReconnaissanceAgent allowlist per ADR-002."""

from unittest.mock import MagicMock

from agents.recon.recon_agent import ReconnaissanceAgent


def test_w4_recon_agent_excludes_subfinder_from_allowlist():
    """ADR-002: Subfinder has no wrapper and is Tier-2 gated on NI-03; must not be in ReconAgent.allowed_tools."""
    agent = ReconnaissanceAgent(session=MagicMock(), llm_provider=MagicMock())
    assert "subfinder" not in agent.allowed_tools, (
        f"'subfinder' must be removed from ReconnaissanceAgent.allowed_tools; got {agent.allowed_tools}"
    )
    assert agent.allowed_tools == ["tls_inspector", "web_crawler", "parameter_extractor"]
