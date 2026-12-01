"""Report rendering engine compiling formal corporate PDF deliverables via ReportLab Platypus."""

import hashlib
import json
import os
import re
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from xml.sax.saxutils import escape as _xml_escape

from reportlab import rl_config

# Gate 6 H3: Disable all ReportLab remote/local URI fetching globally
rl_config.trustedHosts = []
rl_config.trustedSchemes = []
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    Image,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from packages.schemas.report import FindingReportItem, ReportContext
from services.evidence_engine.redactor import redact_raw_stream
from services.reporting_engine.fonts import (
    FONT_BODY,
    FONT_BODY_BOLD,
    FONT_SANS,
    FONT_SANS_BOLD,
    register_report_fonts,
)

# Severity ordering and documented CVSS v4.0 palette (Wave 1c B2 / template_spec.yaml)
SEVERITY_ORDER: Dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Informational": 4,
    "Info": 4,
    "None": 5,
}

SEVERITY_PALETTE: Dict[str, Tuple[str, str]] = {
    # severity: (bg_hex, text_hex)
    "Critical": ("#C00000", "#FFFFFF"),
    "High": ("#FFC000", "#000000"),
    "Medium": ("#FFE699", "#000000"),
    "Low": ("#D9E1F2", "#000000"),
    "Informational": ("#EDEDED", "#000000"),
    "Info": ("#EDEDED", "#000000"),
    "None": ("#EDEDED", "#000000"),
}

_STATIC_REF_PATH = Path(__file__).resolve().parents[2] / "packages" / "common" / "cwe_wstg_references.json"


# Gate 6 H3: Control chars (except \n, \t) and Unicode Bidi/RTL override/isolate chars
_UNSAFE_CTRL_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)

MAX_FINDINGS_IN_REPORT = 200
MAX_CANDIDATES_IN_REPORT = 100
MAX_SCOPE_ITEMS = 50
_ALLOWED_LOGO_SUFFIXES = {".png", ".jpg", ".jpeg"}
_MAX_LOGO_BYTES = 5 * 1024 * 1024


def escape_pdf_text(
    value: Optional[str],
    *,
    max_len: int = 2000,
    default: str = "",
) -> str:
    """Single shared ReportLab Paragraph text sanitizer and XML-markup escaper (Gate 6 H3).

    1. Strips ASCII control characters and Unicode RTL/Bidi override characters.
    2. Normalizes line endings.
    3. Enforces a strict maximum character length with an explicit truncation marker
       so oversized/100k strings never cause ReportLab LayoutError or page explosion.
    4. Escapes XML/ReportLab markup (<, >, &) so all tags render literally.
    """
    text = (value if value is not None else "").replace("\r\n", "\n").replace("\r", "\n")
    text = _UNSAFE_CTRL_BIDI_RE.sub("", text).strip()
    if not text:
        text = default
    if max_len > 0 and len(text) > max_len:
        text = text[:max_len] + " ...[truncated]"
    return _xml_escape(text)


def _resolve_validated_logo_path() -> Optional[str]:
    """Return validated server-configured logo path only (never user/request-supplied paths)."""
    raw = (os.getenv("PENTESA_REPORT_LOGO_PATH") or "").strip()
    if not raw or "://" in raw:
        return None
    p = Path(raw)
    if ".." in p.parts:
        return None
    try:
        resolved = p.resolve(strict=True)
    except OSError:
        return None
    if not resolved.is_file():
        return None
    if resolved.suffix.lower() not in _ALLOWED_LOGO_SUFFIXES:
        return None
    try:
        if resolved.stat().st_size > _MAX_LOGO_BYTES:
            return None
    except OSError:
        return None
    return str(resolved)


def _load_static_cwe_wstg_refs() -> Dict[str, Any]:
    if not _STATIC_REF_PATH.exists():
        return {"cwe": {}, "wstg": {}}
    with open(_STATIC_REF_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


_STATIC_REFS: Dict[str, Any] = _load_static_cwe_wstg_refs()


def _lookup_static_impact_and_refs(cwe_id: Optional[str], wstg_id: Optional[str]) -> Tuple[str, List[str]]:
    """Retrieve reviewed static Impact and Reference links; unmapped returns 'Not provided'."""
    cwe_key = (cwe_id or "").strip().upper()
    wstg_key = (wstg_id or "").strip().upper()
    cwe_entry = _STATIC_REFS.get("cwe", {}).get(cwe_key)
    if cwe_entry:
        return cwe_entry.get("impact", "Not provided"), list(cwe_entry.get("references", []))
    wstg_entry = _STATIC_REFS.get("wstg", {}).get(wstg_key)
    if wstg_entry:
        return wstg_entry.get("impact", "Not provided"), list(wstg_entry.get("references", []))
    return "Not provided", []


def _format_detection_method(detection_source: Optional[str]) -> str:
    src = (detection_source or "").strip().lower()
    if not src:
        return "Automated"
    if "manual" in src:
        return "Manual"
    if "nuclei" in src:
        return "Nuclei"
    if "ffuf" in src:
        return "ffuf"
    if "wstg" in src or "check_runner" in src or "validation" in src:
        return "Dynamic/Auto"
    return detection_source.strip()[:16]


def _sort_findings(findings: List[FindingReportItem]) -> List[FindingReportItem]:
    return sorted(
        findings,
        key=lambda f: (
            SEVERITY_ORDER.get((f.severity or "Informational").capitalize(), 4),
            -(f.cvss_score if f.cvss_score is not None else -1.0),
            f.title or "",
        ),
    )


class ReportRenderer:
    """Renders strongly-typed report contexts into corporate PDF deliverables via ReportLab Platypus."""

    def __init__(self, templates_dir: Optional[str] = None, output_dir: Optional[str] = None):
        current_dir = os.path.dirname(os.path.abspath(__file__))
        self.templates_dir = templates_dir or os.path.join(current_dir, "templates")
        self.output_dir = output_dir or os.path.join(os.getcwd(), "data", "reports")
        os.makedirs(self.output_dir, exist_ok=True)

    def render_pdf(self, context: ReportContext) -> Tuple[str, str]:
        """Compile corporate A4 PDF deliverable per benchmark/p7b/template_spec.yaml."""
        # Emit standard FlateDecode streams (no ASCII85 wrapper) for universal text extractability
        rl_config.useA85 = 0
        # Gate 6 H3: Ensure ReportLab never fetches remote or local URIs from markup
        rl_config.trustedHosts = []
        rl_config.trustedSchemes = []
        register_report_fonts()

        report_id = str(uuid.uuid4())
        file_name = f"report_{context.project_id}_{report_id[:8]}.pdf"
        file_path = os.path.join(self.output_dir, file_name)

        margin = 25.4 * mm  # Exact 1.0 inch margins -> 159.2 mm printable width
        doc = SimpleDocTemplate(
            file_path,
            pagesize=A4,
            leftMargin=margin,
            rightMargin=margin,
            topMargin=margin,
            bottomMargin=margin,
            pageCompression=0,
        )

        # Determine if required human sign-off / metadata fields are missing -> DRAFT marker
        is_draft = not all([
            (context.pentester or "").strip(),
            (context.company or "").strip(),
            (context.application_purpose or "").strip(),
        ])

        def _draw_page_header(canvas_obj, _doc):
            canvas_obj.saveState()
            # Top-left "Confidential" header on EVERY page; NO footer per template_spec.yaml
            canvas_obj.setFont(FONT_BODY, 9.0)
            canvas_obj.setFillColor(colors.HexColor("#000000"))
            canvas_obj.drawString(margin, A4[1] - 15.0 * mm, "Confidential")
            if is_draft:
                canvas_obj.setFont(FONT_SANS_BOLD, 9.0)
                canvas_obj.setFillColor(colors.HexColor("#B91C1C"))
                canvas_obj.drawRightString(A4[0] - margin, A4[1] - 15.0 * mm, "DRAFT — PENDING HUMAN METADATA")
            canvas_obj.restoreState()

        # Styles using bundled Carlito (Calibri-metric) and LiberationSans (Arial-metric)
        style_title = ParagraphStyle(
            "TplTitle", fontName=FONT_BODY_BOLD, fontSize=18.0, leading=22.0,
            alignment=1, textColor=colors.HexColor("#000000"), spaceAfter=4, splitLongWords=1,
        )
        style_app_name = ParagraphStyle(
            "TplAppName", fontName=FONT_BODY_BOLD, fontSize=18.0, leading=22.0,
            alignment=1, textColor=colors.HexColor("#000000"), spaceAfter=14, splitLongWords=1,
        )
        style_pentester_lbl = ParagraphStyle(
            "TplPentesterLbl", fontName=FONT_BODY_BOLD, fontSize=14.0, leading=18.0,
            alignment=1, textColor=colors.HexColor("#000000"), spaceAfter=4, splitLongWords=1,
        )
        style_pentester_name = ParagraphStyle(
            "TplPentesterName", fontName=FONT_BODY_BOLD, fontSize=20.0, leading=24.0,
            alignment=1, textColor=colors.HexColor("#000000"), spaceAfter=18, splitLongWords=1,
        )
        style_h1 = ParagraphStyle(
            "TplH1", fontName=FONT_BODY_BOLD, fontSize=14.0, leading=18.0,
            alignment=0, textColor=colors.HexColor("#000000"), spaceBefore=12, spaceAfter=6,
            keepWithNext=True, splitLongWords=1,
        )
        style_body = ParagraphStyle(
            "TplBody", fontName=FONT_BODY, fontSize=11.0, leading=14.0,
            alignment=0, textColor=colors.HexColor("#000000"), spaceAfter=6, splitLongWords=1,
        )
        style_body_bold = ParagraphStyle(
            "TplBodyBold", fontName=FONT_BODY_BOLD, fontSize=11.0, leading=14.0,
            alignment=0, textColor=colors.HexColor("#000000"), spaceBefore=6, spaceAfter=3,
            keepWithNext=True, splitLongWords=1,
        )
        style_tbl_hdr = ParagraphStyle(
            "TplTblHdr", fontName=FONT_SANS_BOLD, fontSize=10.0, leading=12.5,
            alignment=1, textColor=colors.HexColor("#000000"), splitLongWords=1,
        )
        style_tbl_cell = ParagraphStyle(
            "TplTblCell", fontName=FONT_SANS, fontSize=9.5, leading=12.0,
            alignment=0, textColor=colors.HexColor("#000000"), splitLongWords=1,
        )
        style_tbl_cell_center = ParagraphStyle(
            "TplTblCellCenter", fontName=FONT_SANS, fontSize=9.5, leading=12.0,
            alignment=1, textColor=colors.HexColor("#000000"), splitLongWords=1,
        )
        style_code = ParagraphStyle(
            "TplCode", fontName="Courier", fontSize=8.5, leading=11.0,
            alignment=0, textColor=colors.HexColor("#000000"),
            backColor=colors.HexColor("#F1F5F9"), leftIndent=6, rightIndent=6,
            spaceBefore=2, spaceAfter=4, splitLongWords=1,
        )
        style_banner = ParagraphStyle(
            "TplBanner", fontName=FONT_BODY_BOLD, fontSize=13.0, leading=16.0,
            alignment=1, textColor=colors.HexColor("#000000"), splitLongWords=1,
        )

        story: List[Any] = []

        # =====================================================================
        # PAGE 1: COVER PAGE
        # =====================================================================
        story.append(Spacer(1, 22 * mm))
        story.append(Paragraph("Report Pentest", style_title))
        story.append(Paragraph(escape_pdf_text(context.project_name, max_len=250, default="Not provided"), style_app_name))

        # Gate 6 H3: Only server-configured, validated logo path is permitted (never user-supplied URLs/paths)
        logo_candidate = _resolve_validated_logo_path()
        if logo_candidate:
            try:
                img = Image(logo_candidate, width=70 * mm, height=26 * mm, kind="proportional")
                img.hAlign = "CENTER"
                story.append(Spacer(1, 8 * mm))
                story.append(img)
                story.append(Spacer(1, 8 * mm))
            except Exception:
                story.append(Spacer(1, 14 * mm))
        else:
            story.append(Spacer(1, 14 * mm))

        story.append(Paragraph("Pentester:", style_pentester_lbl))
        story.append(Paragraph(escape_pdf_text(context.pentester, max_len=200, default="Not provided"), style_pentester_name))
        story.append(Spacer(1, 12 * mm))

        # Table 1: Pentest / Retest Completion Date (60.0 mm + 99.2 mm = 159.2 mm)
        dates_table = Table(
            [
                [Paragraph("Pentest Completion Date", style_tbl_hdr), Paragraph("Retest Completion Date", style_tbl_hdr)],
                [
                    Paragraph(escape_pdf_text(context.end_date, max_len=64, default="-"), style_tbl_cell_center),
                    Paragraph(escape_pdf_text(context.retest_date, max_len=64, default="-"), style_tbl_cell_center),
                ],
            ],
            colWidths=[60.0 * mm, 99.2 * mm],
        )
        dates_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#D9D9D9")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#000000")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(dates_table)
        story.append(PageBreak())

        # =====================================================================
        # PAGE 2+: APPLICATION DESCRIPTION, PURPOSE, SCOPE, SUMMARY, SIGN-OFF
        # =====================================================================
        story.append(Paragraph("Application Description:", style_h1))
        story.append(Paragraph(escape_pdf_text(context.application_description, max_len=4000, default="Not provided"), style_body))

        story.append(Paragraph("Application Purpose:", style_h1))
        story.append(Paragraph(escape_pdf_text(context.application_purpose, max_len=4000, default="Not provided"), style_body))

        story.append(Paragraph("Scope of Work", style_h1))
        bounded_targets = [
            (t[:300] + " ...[truncated]") if len(t) > 300 else t
            for t in (context.target_scope or [])[:MAX_SCOPE_ITEMS]
        ]
        scope_targets = ", ".join(bounded_targets) if bounded_targets else "Not provided"
        story.append(Paragraph(f"<b>Authorized Targets:</b> {escape_pdf_text(scope_targets, max_len=3000, default='Not provided')}", style_body))
        if context.excluded_scope:
            bounded_excl = [
                (e[:300] + " ...[truncated]") if len(e) > 300 else e
                for e in context.excluded_scope[:MAX_SCOPE_ITEMS]
            ]
            story.append(Paragraph(f"<b>Excluded Scope:</b> {escape_pdf_text(', '.join(bounded_excl), max_len=2000)}", style_body))
        story.append(Paragraph(
            f"Coverage and limitations: Assessment results are bounded strictly to the authorized targets above "
            f"and the executed OWASP WSTG v4.2 test modules ({context.coverage_score:.1f}% catalog coverage); "
            f"untested components and out-of-scope services were not evaluated.",
            style_body,
        ))
        story.append(Paragraph(
            "Automation disclosure: Vulnerability discovery and empirical reproduction were assisted by Pentesa's "
            "automated scanning and validation pipeline using deterministic HTTP verification harnesses.",
            style_body,
        ))

        # Summary Table (Confirmed findings only; cols 15 + 76 + 26.8 + 20.7 + 20.7 = 159.2 mm)
        story.append(Paragraph("Summary:", style_h1))
        sorted_findings = _sort_findings(list(context.findings or []))[:MAX_FINDINGS_IN_REPORT]

        summary_rows: List[List[Any]] = [[
            Paragraph("No", style_tbl_hdr),
            Paragraph("Temuan", style_tbl_hdr),
            Paragraph("Severity", style_tbl_hdr),
            Paragraph("Method", style_tbl_hdr),
            Paragraph("Status", style_tbl_hdr),
        ]]
        summary_style_cmds: List[Tuple[Any, ...]] = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#D9D9D9")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#000000")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]

        if not sorted_findings:
            summary_rows.append([
                Paragraph("-", style_tbl_cell_center),
                Paragraph(
                    f"No confirmed findings in the tested scope (bounded by executed coverage: {context.coverage_score:.1f}%; "
                    "absence of confirmed findings does not imply absence of all security defects).",
                    style_tbl_cell,
                ),
                Paragraph("-", style_tbl_cell_center),
                Paragraph("-", style_tbl_cell_center),
                Paragraph("-", style_tbl_cell_center),
            ])
        else:
            for idx, item in enumerate(sorted_findings, 1):
                sev_norm = (item.severity or "Informational").capitalize()
                bg_hex, fg_hex = SEVERITY_PALETTE.get(sev_norm, ("#EDEDED", "#000000"))
                sev_style = ParagraphStyle(
                    f"SevCell{idx}", fontName=FONT_SANS_BOLD, fontSize=9.5, leading=12.0,
                    alignment=1, textColor=colors.HexColor(fg_hex), splitLongWords=1,
                )
                summary_rows.append([
                    Paragraph(str(idx), style_tbl_cell_center),
                    Paragraph(escape_pdf_text(item.title, max_len=300, default="Untitled"), style_tbl_cell),
                    Paragraph(escape_pdf_text(sev_norm, max_len=32), sev_style),
                    Paragraph(escape_pdf_text(_format_detection_method(item.detection_source), max_len=32), style_tbl_cell_center),
                    Paragraph(escape_pdf_text(item.status or "Confirmed", max_len=32), style_tbl_cell_center),
                ])
                summary_style_cmds.append(("BACKGROUND", (2, idx), (2, idx), colors.HexColor(bg_hex)))

        summary_table = Table(
            summary_rows,
            colWidths=[15.0 * mm, 76.0 * mm, 26.8 * mm, 20.7 * mm, 20.7 * mm],
            repeatRows=1,
        )
        summary_table.setStyle(TableStyle(summary_style_cmds))
        story.append(summary_table)
        story.append(Spacer(1, 8 * mm))

        # Sign-Off Approval Table (30 + 60 + 42 + 27.2 = 159.2 mm; blank TTD; never template staff defaults)
        company_escaped = escape_pdf_text(context.company, max_len=200, default="-")
        signoff_rows = [
            [
                Paragraph("Role", style_tbl_hdr),
                Paragraph("Nama Perusahaan/Nama Individu", style_tbl_hdr),
                Paragraph("Nama Individu", style_tbl_hdr),
                Paragraph("TTD", style_tbl_hdr),
            ],
            [
                Paragraph("Pentester", style_tbl_cell),
                Paragraph(company_escaped, style_tbl_cell),
                Paragraph(escape_pdf_text(context.pentester, max_len=200, default="-"), style_tbl_cell),
                Paragraph("", style_tbl_cell_center),
            ],
            [
                Paragraph("Reviewer 1", style_tbl_cell),
                Paragraph(company_escaped, style_tbl_cell),
                Paragraph(escape_pdf_text(context.reviewer_1, max_len=200, default="-"), style_tbl_cell),
                Paragraph("", style_tbl_cell_center),
            ],
            [
                Paragraph("PIC/PM", style_tbl_cell),
                Paragraph(company_escaped, style_tbl_cell),
                Paragraph(escape_pdf_text(context.pic_pm, max_len=200, default="-"), style_tbl_cell),
                Paragraph("", style_tbl_cell_center),
            ],
            [
                Paragraph("Reviewer 2", style_tbl_cell),
                Paragraph(company_escaped, style_tbl_cell),
                Paragraph(escape_pdf_text(context.reviewer_2, max_len=200, default="-"), style_tbl_cell),
                Paragraph("", style_tbl_cell_center),
            ],
        ]
        signoff_table = Table(signoff_rows, colWidths=[30.0 * mm, 60.0 * mm, 42.0 * mm, 27.2 * mm])
        signoff_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#D9D9D9")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#000000")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(signoff_table)
        story.append(Spacer(1, 8 * mm))

        # =====================================================================
        # DETAIL VULNERABILITY BANNER & FINDING BLOCKS
        # =====================================================================
        banner_table = Table([[Paragraph("Detail Vulnerability", style_banner)]], colWidths=[159.2 * mm])
        banner_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#D9D9D9")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#000000")),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(banner_table)
        story.append(Spacer(1, 4 * mm))

        if not sorted_findings:
            story.append(Paragraph(
                "No confirmed vulnerabilities to detail within the tested scope.",
                style_body,
            ))
        else:
            for idx, item in enumerate(sorted_findings, 1):
                if item.cvss_vector and item.cvss_score is not None:
                    src_tag = "REVIEWED" if (item.cvss_source or "").upper() == "REVIEWED" else "ESTIMATED"
                    cvss_label = f"({item.cvss_vector}) [{src_tag}]"
                else:
                    cvss_label = "(Not rated)"

                block: List[Any] = [
                    Paragraph(
                        f"{idx}. {escape_pdf_text(item.title, max_len=300, default='Untitled')} {escape_pdf_text(cvss_label, max_len=200)} Description:",
                        style_body_bold,
                    ),
                    Paragraph(escape_pdf_text(redact_raw_stream(item.description or ""), max_len=4000, default="Not provided"), style_body),
                    Paragraph("The affected URL endpoints are:", style_body_bold),
                ]

                param_part = f" ({item.affected_parameter})" if item.affected_parameter else ""
                occ_count = int(getattr(item, "occurrence_count", 1) or 1)
                ep_line = f"{item.http_method} {item.endpoint_url}{param_part} [occurrences: {occ_count}]"
                block.append(Paragraph(escape_pdf_text(redact_raw_stream(ep_line), max_len=500), style_body))

                static_impact, static_refs = _lookup_static_impact_and_refs(item.cwe_id, item.wstg_id)
                block.append(Paragraph("Impact:", style_body_bold))
                block.append(Paragraph(escape_pdf_text(static_impact, max_len=4000, default="Not provided"), style_body))

                block.append(Paragraph("Mitigation:", style_body_bold))
                mitigation_text = redact_raw_stream(item.remediation_guidance) if item.remediation_guidance else "Not provided"
                block.append(Paragraph(escape_pdf_text(mitigation_text, max_len=4000, default="Not provided"), style_body))

                block.append(Paragraph("Reference:", style_body_bold))
                if static_refs:
                    for ref_url in static_refs:
                        block.append(Paragraph(escape_pdf_text(ref_url, max_len=500), style_body))
                else:
                    block.append(Paragraph("Not provided", style_body))

                block.append(Paragraph("POC:", style_body_bold))
                if item.reproduction_curl:
                    redacted_curl = redact_raw_stream(item.reproduction_curl)
                    block.append(Paragraph("1. Execute the following redacted reproduction command against the authorized target:", style_body))
                    block.append(Paragraph(escape_pdf_text(redacted_curl, max_len=4000), style_code))
                    block.append(Paragraph("2. Observe the empirical vulnerability indicator in the HTTP response.", style_body))
                else:
                    block.append(Paragraph("1. Not provided", style_body))

                block.append(Spacer(1, 5 * mm))
                for elem in block:
                    story.append(elem)

        # =====================================================================
        # OPTIONAL UNVERIFIED CANDIDATES PAGE (ONLY WHEN CANDIDATES EXIST)
        # =====================================================================
        if context.candidate_findings:
            story.append(PageBreak())
            story.append(Paragraph("Unverified candidates", style_h1))
            story.append(Paragraph(
                "The items listed below were detected during automated scanning but have NOT been empirically "
                "confirmed. They are excluded from the Confirmed Findings Summary above and require manual review.",
                style_body,
            ))
            for idx, cand in enumerate(context.candidate_findings[:MAX_CANDIDATES_IN_REPORT], 1):
                c_ep = f"{cand.http_method} {cand.endpoint_url}"
                story.append(Paragraph(
                    f"{idx}. {escape_pdf_text(cand.title, max_len=300, default='Untitled')} — Status: {escape_pdf_text(cand.status, max_len=32)} ({escape_pdf_text(c_ep, max_len=500)})",
                    style_body_bold,
                ))
                story.append(Paragraph(escape_pdf_text(redact_raw_stream(cand.description or ""), max_len=2000, default="Not provided"), style_body))

        doc.build(story, onFirstPage=_draw_page_header, onLaterPages=_draw_page_header)

        with open(file_path, "rb") as f:
            file_hash = hashlib.sha256(f.read()).hexdigest()

        return file_path, file_hash
