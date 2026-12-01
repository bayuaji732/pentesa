"""Bundled TrueType font registration for deterministic ReportLab PDF rendering (Wave 1c B1).

Substitutions:
- Calibri -> Carlito (Google Crosextra Carlito, SIL OFL 1.1; metric-compatible with Calibri)
- Arial -> LiberationSans (Liberation Sans, SIL OFL 1.1; metric-compatible with Arial)
- Pentester name uses the body font family (Carlito-Bold); the Word template's isolated
  Times New Roman run on the pentester name appears accidental and is intentionally unified.
"""

from pathlib import Path
from typing import Dict, List

from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.pdfmetrics import registerFontFamily
from reportlab.pdfbase.ttfonts import TTFont

FONT_BODY = "Carlito"
FONT_BODY_BOLD = "Carlito-Bold"
FONT_SANS = "LiberationSans"
FONT_SANS_BOLD = "LiberationSans-Bold"

FONT_SUBSTITUTIONS: Dict[str, str] = {
    "Calibri": FONT_BODY,
    "Calibri-Bold": FONT_BODY_BOLD,
    "Arial": FONT_SANS,
    "Arial-Bold": FONT_SANS_BOLD,
    "Times New Roman (pentester name; accidental in template)": FONT_BODY_BOLD,
}

_REPO_ROOT = Path(__file__).resolve().parents[2]
_FONTS_DIR = _REPO_ROOT / "fonts"

_FONT_FILES: Dict[str, Path] = {
    FONT_BODY: _FONTS_DIR / "carlito" / "Carlito-Regular.ttf",
    FONT_BODY_BOLD: _FONTS_DIR / "carlito" / "Carlito-Bold.ttf",
    FONT_SANS: _FONTS_DIR / "liberation" / "LiberationSans-Regular.ttf",
    FONT_SANS_BOLD: _FONTS_DIR / "liberation" / "LiberationSans-Bold.ttf",
}


def register_report_fonts() -> List[str]:
    """Register bundled Carlito and Liberation Sans TrueType fonts with ReportLab."""
    registered = set(pdfmetrics.getRegisteredFontNames())
    for font_name, font_path in _FONT_FILES.items():
        if font_name not in registered:
            if not font_path.exists():
                raise FileNotFoundError(f"Bundled font file missing: {font_path}")
            pdfmetrics.registerFont(TTFont(font_name, str(font_path)))
            registered.add(font_name)

    registerFontFamily(
        FONT_BODY,
        normal=FONT_BODY,
        bold=FONT_BODY_BOLD,
        italic=FONT_BODY,
        boldItalic=FONT_BODY_BOLD,
    )
    registerFontFamily(
        FONT_SANS,
        normal=FONT_SANS,
        bold=FONT_SANS_BOLD,
        italic=FONT_SANS,
        boldItalic=FONT_SANS_BOLD,
    )
    return list(_FONT_FILES.keys())
