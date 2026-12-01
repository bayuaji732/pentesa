"""Wave 1c B3: PDF-only report API contract, new ReportGenerateRequest parameters, and HTML 422 rejection."""

from pathlib import Path
import pytest
from httpx import AsyncClient

from services.reporting_engine.renderer import ReportRenderer


@pytest.mark.asyncio
async def test_b3_html_format_returns_clear_422(client: AsyncClient, admin_token: str, test_project):
    """POST /reports/generate with format='html' or 'HTML' returns clear HTTP 422."""
    headers = {"Authorization": f"Bearer {admin_token}"}
    for fmt in ("html", "HTML"):
        resp = await client.post(
            f"/api/v1/projects/{test_project.id}/reports/generate",
            json={"format": fmt, "title": "Legacy HTML Request"},
            headers=headers,
        )
        assert resp.status_code == 422, f"Expected 422 for format={fmt}, got {resp.status_code}"
        body = resp.text.lower()
        assert "pdf" in body or "html" in body


@pytest.mark.asyncio
async def test_b3_pdf_generate_accepts_all_wave1c_parameters(client: AsyncClient, admin_token: str, test_project):
    """POST /reports/generate accepts 'pdf' and all optional Wave 1c human metadata parameters."""
    headers = {"Authorization": f"Bearer {admin_token}"}
    payload = {
        "format": "pdf",
        "title": "Report Pentest",
        "pentester": "Alex Rivera",
        "reviewer_1": "Jordan Lee",
        "reviewer_2": "Morgan Chen",
        "pic_pm": "Sam Patel",
        "company": "Acme Corp",
        "application_purpose": "Internal security verification portal.",
        "application_description_override": "Custom description override for report.",
        "retest_date": "2026-12-05",
    }
    resp = await client.post(
        f"/api/v1/projects/{test_project.id}/reports/generate",
        json=payload,
        headers=headers,
    )
    assert resp.status_code == 201, f"Expected 201, got {resp.status_code}: {resp.text}"
    data = resp.json()
    assert data["format"] == "PDF"
    assert len(data["file_hash_sha256"]) == 64


def test_b3_html_renderer_and_template_removed():
    """HTML renderer method and ptes_standard.html are deleted (archived via pre-html-removal tag)."""
    assert not hasattr(ReportRenderer, "render_html"), "render_html must be removed in Wave 1c B3"
    tpl = Path(__file__).resolve().parents[2] / "services" / "reporting_engine" / "templates" / "ptes_standard.html"
    assert not tpl.exists(), "ptes_standard.html must be deleted in Wave 1c B3"
