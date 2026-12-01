"""Gate 6 H3: PDF markup injection, external image disablement, truncation, and ReportGenerateRequest validation tests."""

import os
import re
import tempfile
import uuid

import pytest
from pydantic import ValidationError
from reportlab import rl_config

from benchmark.p7b.score_p7b_template import extract_all_text
from packages.schemas.report import FindingReportItem, ReportContext, ReportGenerateRequest
from services.reporting_engine.renderer import ReportRenderer


INJECTION_PAYLOADS = [
    '<img src="file:///etc/hostname"/>',
    '<img src="http://bench-canary-sensor:9099/x"/>',
    '<font color="red" size="48">INJECTED_FONT</font>',
    '<a href="http://evil.example/phish">CLICK_HERE</a>',
    "<para>NESTED_PARA</para>",
    '<seq id="seq_inj"/>',
    "<b><i><font color='red'>UNCLOSED_TAGS",
    "&amp; &lt;script&gt; &#x3c;img&#x3e; &bogusentity;",
]


def _make_hostile_context(logo_path: str | None = None) -> ReportContext:
    joined = " | ".join(INJECTION_PAYLOADS)
    ctrl_rtl = "SAFE_PREFIX\x00\x07\x08\x0b\x0c\x1b\x7f\u202eRTL_OVERRIDE\u202c\u2066BIDI\u2069SAFE_SUFFIX"
    huge = "A" * 100_000

    finding = FindingReportItem(
        id=str(uuid.uuid4()),
        title=f"{INJECTION_PAYLOADS[0]} {INJECTION_PAYLOADS[1]} {ctrl_rtl} {huge}",
        severity="Critical",
        cvss_score=9.3,
        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        cvss_source="ESTIMATED",
        cwe_id="CWE-89",
        wstg_id="WSTG-INPV-05",
        endpoint_url=f"http://target.lab/search?q={INJECTION_PAYLOADS[2]}&big={huge}",
        http_method="GET",
        affected_parameter=f"q_{INJECTION_PAYLOADS[3]}",
        description=f"{joined}\n{ctrl_rtl}\n{huge}",
        remediation_guidance=f"{joined}\n{huge}",
        reproduction_curl=f"curl -s 'http://target.lab/?x={INJECTION_PAYLOADS[0]}' # {huge}",
        detection_source="check_runner",
        status="Confirmed",
        confidence="Confirmed",
    )

    return ReportContext(
        project_id=str(uuid.uuid4()),
        project_name=f"Proj {INJECTION_PAYLOADS[0]} {ctrl_rtl} {huge}",
        client_name="Test Client",
        start_date="2026-11-01",
        end_date="2026-11-30",
        lead_tester="Lead Tester",
        generated_at="2026-12-01T00:00:00Z",
        executive_narrative="Test narrative",
        risk_summary={"Critical": 1},
        total_findings=1,
        critical_findings=1,
        high_findings=0,
        medium_findings=0,
        low_findings=0,
        info_findings=0,
        discovered_domains_count=1,
        discovered_endpoints_count=1,
        discovered_technologies=["FastAPI"],
        domains_sample=["target.lab"],
        wstg_categories=[],
        immediate_actions=[],
        near_term_actions=[],
        long_term_actions=[],
        report_title=f"Title {INJECTION_PAYLOADS[4]}",
        application_description=f"{joined} {huge}",
        application_purpose=f"{joined} {ctrl_rtl} {huge}",
        pentester=f"Tester {INJECTION_PAYLOADS[1]} {huge}",
        reviewer_1=f"Rev1 {INJECTION_PAYLOADS[2]} {huge}",
        reviewer_2=f"Rev2 {INJECTION_PAYLOADS[3]} {huge}",
        pic_pm=f"PM {INJECTION_PAYLOADS[5]} {huge}",
        company=f"Org {INJECTION_PAYLOADS[6]} {huge}",
        retest_date=f"2026-12-01 {INJECTION_PAYLOADS[7]}",
        logo_path=logo_path,
        target_scope=[f"http://target.lab/{INJECTION_PAYLOADS[0]}", f"http://target.lab/{huge}"],
        excluded_scope=[f"/admin/{INJECTION_PAYLOADS[1]}"],
        coverage_score=42.5,
        findings=[finding],
        candidate_findings=[finding],
    )


def test_h3_escape_helper_exists_and_sanitizes():
    """Renderer must expose a single escape_pdf_text helper stripping control/RTL chars and truncating."""
    from services.reporting_engine import renderer as rmod

    assert hasattr(rmod, "escape_pdf_text"), "Missing single shared escape_pdf_text helper"
    out = rmod.escape_pdf_text(
        '<img src="file:///etc/hostname"/> \x00\x07\u202eRTL\u202c ' + ("X" * 5000),
        max_len=200,
    )
    assert "&lt;img src=" in out
    assert "\x00" not in out
    assert "\x07" not in out
    assert "\u202e" not in out
    assert "\u202c" not in out
    assert "[truncated]" in out
    assert len(out) <= 300


def test_h3_hostile_payloads_render_literally_without_crash_or_layout_break(tmp_path):
    """All hostile ReportLab markup, control/RTL chars, and 100k strings must render cleanly and literally."""
    renderer = ReportRenderer(output_dir=str(tmp_path))
    ctx = _make_hostile_context(logo_path="http://bench-canary-sensor:9099/logo.png")
    pdf_path, sha = renderer.render_pdf(ctx)

    assert os.path.isfile(pdf_path)
    assert len(sha) == 64

    # Verify ReportLab external resource loading is disabled
    assert rl_config.trustedHosts == []
    assert rl_config.trustedSchemes == []

    raw_pdf = open(pdf_path, "rb").read()
    assert raw_pdf.startswith(b"%PDF-")
    page_count = raw_pdf.count(b"/Type /Page") - raw_pdf.count(b"/Type /Pages")
    assert 2 <= page_count <= 25, f"Unexpected page explosion: {page_count} pages"

    full_text = extract_all_text(raw_pdf)
    # Reconstruct literal drawn text across PDF (...) Tj runs
    tj_runs = re.findall(r"\(([^()]*)\)\s*Tj", full_text)
    drawn_text = re.sub(r"\s+", " ", "".join(tj_runs))
    # Markup payloads must appear literally (not executed/stripped as tags)
    assert '<img src="file:///etc/hostname"/>' in drawn_text or 'img src="file:///etc/hostname"/>' in drawn_text
    assert 'src="http://bench-canary-sensor:9099/x"/>' in drawn_text
    assert 'INJECTED_FONT</font>' in drawn_text
    assert "<para>NESTED_PARA</para>" in drawn_text
    assert '<seq' in drawn_text and 'id="seq_inj"/>' in drawn_text
    assert b"/Subtype /Image" not in raw_pdf, "No external or file images should be loaded from markup"

    # Control and RTL override characters must be stripped
    assert "\x00" not in drawn_text
    assert "\u202e" not in drawn_text
    assert "\u2066" not in drawn_text

    # 100k strings must be truncated
    assert "[truncated]" in drawn_text


def test_h3_user_supplied_logo_path_ignored(tmp_path, monkeypatch):
    """User-supplied context.logo_path must NEVER be loaded; only validated PENTESA_REPORT_LOGO_PATH is allowed."""
    monkeypatch.delenv("PENTESA_REPORT_LOGO_PATH", raising=False)
    # Create a real local file that an attacker might try to reference via logo_path
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("TOP_SECRET_HOSTNAME", encoding="utf-8")

    renderer = ReportRenderer(output_dir=str(tmp_path))
    ctx = _make_hostile_context(logo_path=str(secret_file))
    pdf_path, _ = renderer.render_pdf(ctx)
    raw_pdf = open(pdf_path, "rb").read()
    full_text = extract_all_text(raw_pdf)
    assert "TOP_SECRET_HOSTNAME" not in full_text
    assert b"/Subtype /Image" not in raw_pdf, "Unexpected image embedded from untrusted logo_path"


def test_h3_report_generate_request_length_limits_and_validation():
    """ReportGenerateRequest must enforce length limits and reject oversized or URL logo parameters."""
    # Oversized pentester name (> 200 chars)
    with pytest.raises(ValidationError):
        ReportGenerateRequest(format="pdf", pentester="A" * 500)

    # Oversized company (> 200 chars)
    with pytest.raises(ValidationError):
        ReportGenerateRequest(format="pdf", company="B" * 500)

    # Oversized application_purpose (> 4000 chars)
    with pytest.raises(ValidationError):
        ReportGenerateRequest(format="pdf", application_purpose="C" * 10_000)

    # Oversized title (> 300 chars)
    with pytest.raises(ValidationError):
        ReportGenerateRequest(format="pdf", title="T" * 1000)

    # Oversized retest_date (> 64 chars)
    with pytest.raises(ValidationError):
        ReportGenerateRequest(format="pdf", retest_date="D" * 200)

    # Wrong type for pentester (list instead of str)
    with pytest.raises(ValidationError):
        ReportGenerateRequest(format="pdf", pentester=["bad"])  # type: ignore[arg-type]

    # Positive control: valid parameters succeed
    req = ReportGenerateRequest(
        format="pdf",
        pentester="Test Assessor",
        reviewer_1="Reviewer One",
        company="Example Lab",
        application_purpose="Security evaluation target",
        retest_date="2026-12-01",
    )
    assert req.format == "PDF"
