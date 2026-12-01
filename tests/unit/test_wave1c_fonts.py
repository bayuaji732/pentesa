"""Wave 1c B1: Bundled TrueType font validation, ReportLab registration, and PDF embedding tests."""

from pathlib import Path
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfgen import canvas


def test_bundled_ttf_files_and_licences_valid():
    """All bundled Carlito & Liberation Sans TTF files and OFL/licence files must exist and be valid TrueType binaries."""
    root = Path(__file__).resolve().parents[2]
    expected_ttfs = [
        root / "fonts" / "carlito" / "Carlito-Regular.ttf",
        root / "fonts" / "carlito" / "Carlito-Bold.ttf",
        root / "fonts" / "liberation" / "LiberationSans-Regular.ttf",
        root / "fonts" / "liberation" / "LiberationSans-Bold.ttf",
    ]
    expected_licences = [
        root / "fonts" / "carlito" / "LICENSE.txt",
        root / "fonts" / "liberation" / "LICENSE.txt",
    ]
    for lic in expected_licences:
        assert lic.exists() and lic.stat().st_size > 100, f"Missing licence file: {lic}"
    for ttf in expected_ttfs:
        assert ttf.exists(), f"Missing font file: {ttf}"
        magic = ttf.read_bytes()[:4]
        assert magic == b"\x00\x01\x00\x00", f"{ttf.name} is not a valid TrueType binary (magic={magic!r})"


def test_register_report_fonts_and_embed_in_pdf(tmp_path):
    """register_report_fonts registers Carlito & LiberationSans and embeds them in generated PDFs."""
    from services.reporting_engine.fonts import (
        FONT_BODY,
        FONT_BODY_BOLD,
        FONT_SANS,
        FONT_SANS_BOLD,
        FONT_SUBSTITUTIONS,
        register_report_fonts,
    )

    registered = register_report_fonts()
    for name in (FONT_BODY, FONT_BODY_BOLD, FONT_SANS, FONT_SANS_BOLD):
        assert name in registered
        assert name in pdfmetrics.getRegisteredFontNames()

    assert FONT_SUBSTITUTIONS["Calibri"] == "Carlito"
    assert FONT_SUBSTITUTIONS["Arial"] == "LiberationSans"

    pdf_path = tmp_path / "font_embed_test.pdf"
    c = canvas.Canvas(str(pdf_path))
    c.setFont(FONT_BODY, 11)
    c.drawString(72, 750, "Carlito body text")
    c.setFont(FONT_BODY_BOLD, 14)
    c.drawString(72, 720, "Carlito bold heading")
    c.setFont(FONT_SANS, 10)
    c.drawString(72, 690, "LiberationSans secondary text")
    c.setFont(FONT_SANS_BOLD, 10)
    c.drawString(72, 660, "LiberationSans bold")
    c.save()

    raw = pdf_path.read_bytes()
    assert b"Carlito" in raw
    assert b"LiberationSans" in raw
    assert b"/FontFile2" in raw
