"""Wave 1c B2: ReportLab corporate template renderer tests (failing-before -> passing-after)."""

import pathlib
import uuid
import pytest

from benchmark.p7b.score_p7b_template import extract_all_text, score_pdf_report
from packages.schemas.report import FindingReportItem, ReportContext
from services.reporting_engine.renderer import ReportRenderer


def _make_context(
    *,
    with_findings: bool = True,
    with_candidates: bool = False,
    missing_human_fields: bool = False,
) -> ReportContext:
    findings = []
    if with_findings:
        findings = [
            FindingReportItem(
                id="FIND-0001",
                title="SQL Injection in 'q' Parameter (/sqli/search)",
                severity="Critical",
                cvss_score=9.3,
                cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                cvss_source="ESTIMATED",
                cwe_id="CWE-89",
                wstg_id="WSTG-INPV-05",
                endpoint_url="http://bench-pentesa-app:8080/sqli/search",
                http_method="GET",
                affected_parameter="q",
                occurrence_count=3,
                detection_source="check_runner",
                description="Error-based SQL injection on /sqli/search?q=.",
                remediation_guidance="Use parameterized prepared statements.",
                reproduction_curl="curl -i -s 'http://bench-pentesa-app:8080/sqli/search?q=%27%29%29'",
                status="Confirmed",
                confidence="Confirmed",
            ),
            FindingReportItem(
                id="FIND-0002",
                title="Reflected XSS in 'name' Parameter (/xss/reflect)",
                severity="Medium",
                cvss_score=5.1,
                cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:L/SI:L/SA:N",
                cvss_source="REVIEWED",
                cwe_id="CWE-79",
                wstg_id="WSTG-INPV-01",
                endpoint_url="http://bench-pentesa-app:8080/xss/reflect",
                http_method="GET",
                affected_parameter="name",
                occurrence_count=1,
                detection_source="nuclei",
                description="Unescaped reflection of 'name' parameter.",
                remediation_guidance="Apply context-aware HTML entity encoding.",
                reproduction_curl="curl -i -s 'http://bench-pentesa-app:8080/xss/reflect?name=%3Cscript%3Ealert(1)%3C/script%3E'",
                status="Confirmed",
                confidence="Confirmed",
            ),
        ]

    candidates = []
    if with_candidates:
        candidates = [
            FindingReportItem(
                id="CAND-0001",
                title="Unverified Header Anomaly",
                severity="Low",
                cwe_id="CWE-99999",
                endpoint_url="http://bench-pentesa-app:8080/info",
                http_method="GET",
                description="Candidate awaiting manual review.",
                status="Detected",
                confidence="Low",
            )
        ]

    return ReportContext(
        project_id=str(uuid.uuid4()),
        project_name="Pentesa Benchmark App",
        client_name="" if missing_human_fields else "Acme Corp",
        target_scope=["http://bench-pentesa-app:8080"],
        excluded_scope=["http://bench-canary-sensor:9099"],
        start_date="2026-11-26",
        end_date="2026-12-01",
        lead_tester="" if missing_human_fields else "Alex Rivera",
        pentester=None if missing_human_fields else "Alex Rivera",
        reviewer_1=None if missing_human_fields else "Jordan Lee",
        pic_pm=None if missing_human_fields else "Sam Patel",
        reviewer_2=None if missing_human_fields else "Morgan Chen",
        company=None if missing_human_fields else "Acme Corp",
        application_description=None if missing_human_fields else "Controlled benchmark web application.",
        application_purpose=None if missing_human_fields else "Security verification target.",
        retest_date=None if missing_human_fields else "2026-12-02",
        classification="Confidential",
        generated_at="2026-12-01 05:00:00 UTC",
        report_title="Report Pentest",
        report_format="PDF",
        executive_narrative="",
        risk_summary={"Critical": 1 if with_findings else 0, "High": 0, "Medium": 1 if with_findings else 0, "Low": 0, "Informational": 0},
        total_findings=len(findings),
        critical_findings=1 if with_findings else 0,
        high_findings=0,
        medium_findings=1 if with_findings else 0,
        low_findings=0,
        info_findings=0,
        discovered_domains_count=1,
        discovered_endpoints_count=10,
        discovered_technologies=[],
        domains_sample=["bench-pentesa-app"],
        coverage_score=45.0,
        wstg_categories=[],
        findings=findings,
        candidate_findings=candidates,
        include_raw_evidence=False,
        immediate_actions=[],
        near_term_actions=[],
        long_term_actions=[],
    )


def test_b2_template_report_passes_frozen_p7b_scorer(tmp_path):
    """Rendered PDF with findings passes frozen score_p7b_template.py (15/15) with embedded Carlito fonts."""
    ctx = _make_context(with_findings=True)
    renderer = ReportRenderer(output_dir=str(tmp_path))
    pdf_path, sha = renderer.render_pdf(ctx)
    assert len(sha) == 64

    score = score_pdf_report(pathlib.Path(pdf_path), pathlib.Path("benchmark/ground_truth_p7b_template.yaml"))
    assert score["checks_passed"] == score["checks_total"], f"Failed checks: {[d for d in score['details'] if not d['passed']]}"

    text = " ".join(extract_all_text(pathlib.Path(pdf_path).read_bytes()).split())
    assert "Report Pentest" in text
    assert "Pentester:" in text
    assert "Alex Rivera" in text
    assert "Pentest Completion Date" in text
    assert "Retest Completion Date" in text
    assert "Detail Vulnerability" in text
    assert "[ESTIMATED]" in text
    assert "[REVIEWED]" in text
    assert "The affected URL endpoints are:" in text
    assert "occurrences: 3" in text.lower() or "3 occurrence" in text.lower()
    # Never hardcode template staff or brands
    assert "Devin" not in text
    assert "Siloam" not in text
    assert "Ferdinand" not in text


def test_b2_zero_findings_and_missing_human_fields_draft(tmp_path):
    """Zero-findings report shows neutral text; missing human fields show 'Not provided', '-', and DRAFT."""
    ctx = _make_context(with_findings=False, with_candidates=True, missing_human_fields=True)
    renderer = ReportRenderer(output_dir=str(tmp_path))
    pdf_path, _ = renderer.render_pdf(ctx)
    text = " ".join(extract_all_text(pathlib.Path(pdf_path).read_bytes()).split())

    assert "No confirmed findings in the tested scope" in text
    assert "STRONG SECURITY POSTURE" not in text
    assert "Not provided" in text
    assert "DRAFT" in text
    assert "Unverified candidates" in text
    assert "Unverified Header Anomaly" in text
