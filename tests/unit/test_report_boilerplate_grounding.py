"""Regression test for DEFECT-REP-02: Ground PTES report template boilerplate in truthful runtime tooling."""

import os
import uuid
import pytest
from packages.schemas.report import ReportContext, FindingReportItem, WSTGCategoryReportItem
from services.reporting_engine.renderer import ReportRenderer


@pytest.fixture
def minimal_report_context() -> ReportContext:
    return ReportContext(
        project_id=str(uuid.uuid4()),
        project_name="Grounded Boilerplate Verification",
        client_name="Lab Verification Client",
        target_scope=["api.target.lab"],
        excluded_scope=[],
        start_date="2026-11-20",
        end_date="2026-11-25",
        lead_tester="Auditor",
        classification="CONFIDENTIAL",
        generated_at="2026-11-25 12:00:00 UTC",
        report_title="Report Pentest",
        report_format="PDF",
        executive_narrative="Testing completed with truthful capability disclosures.",
        risk_summary={"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0},
        total_findings=0,
        critical_findings=0,
        high_findings=0,
        medium_findings=0,
        low_findings=0,
        info_findings=0,
        discovered_domains_count=1,
        discovered_endpoints_count=5,
        discovered_technologies=["Python/3.12", "FastAPI"],
        domains_sample=["api.target.lab"],
        coverage_score=85.0,
        wstg_categories=[],
        findings=[],
        candidate_findings=[],
        include_raw_evidence=False,
        immediate_actions=[],
        near_term_actions=[],
        long_term_actions=[]
    )


def test_pdf_report_does_not_contain_ungrounded_capability_claims(tmp_path, minimal_report_context):
    """Verify rendered corporate PDF report contains ZERO ungrounded boilerplate claims (migrated from HTML in Wave 1c B3)."""
    from pathlib import Path
    from benchmark.p7b.score_p7b_template import extract_all_text

    renderer = ReportRenderer(output_dir=str(tmp_path))
    file_path, _ = renderer.render_pdf(minimal_report_context)

    pdf_text = extract_all_text(Path(file_path).read_bytes())

    prohibited_claims = [
        "Layer 2 kernel/proxy egress enforcement prevented out-of-scope transmissions",
        "Katana (headless crawler)",
        "Httpx (probing)",
        "governed by LangGraph",
        "katana",
        "langgraph",
        "layer 2"
    ]

    pdf_lower = pdf_text.lower()
    offending_claims = [claim for claim in prohibited_claims if claim.lower() in pdf_lower]

    assert len(offending_claims) == 0, f"Found ungrounded capability claims in rendered PDF: {offending_claims}"
