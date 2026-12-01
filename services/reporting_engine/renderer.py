"""Report rendering engine compiling formal corporate PDF deliverables via ReportLab Platypus."""

import hashlib
import json
import os
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from xml.sax.saxutils import escape as xml_escape

import jinja2
from reportlab import rl_config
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

        if os.path.isdir(self.templates_dir):
            self.jinja_env = jinja2.Environment(
                loader=jinja2.FileSystemLoader(self.templates_dir),
                autoescape=jinja2.select_autoescape(["html", "xml"]),
                trim_blocks=True,
                lstrip_blocks=True,
            )
        else:
            self.jinja_env = None

    def render_html(self, context: ReportContext, template_name: str = "ptes_standard.html") -> Tuple[str, str]:
        """Legacy HTML renderer (scheduled for archival and removal in Wave 1c B3)."""
        if self.jinja_env is None:
            raise RuntimeError("HTML templates directory not available.")
        if not template_name.endswith(".html"):
            template_name += ".html"

        template = self.jinja_env.get_template(template_name)
        html_content = template.render(ctx=context)

        report_id = str(uuid.uuid4())
        file_name = f"report_{context.project_id}_{report_id[:8]}.html"
        file_path = os.path.join(self.output_dir, file_name)

        with open(file_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        file_hash = hashlib.sha256(html_content.encode("utf-8")).hexdigest()
        return file_path, file_hash

    def render_pdf(self, context: ReportContext) -> Tuple[str, str]:
        """Compile corporate A4 PDF deliverable per benchmark/p7b/template_spec.yaml."""
        # Emit standard FlateDecode streams (no ASCII85 wrapper) for universal text extractability
        rl_config.useA85 = 0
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
            alignment=1, textColor=colors.HexColor("#000000"), spaceAfter=4,
        )
        style_app_name = ParagraphStyle(
            "TplAppName", fontName=FONT_BODY_BOLD, fontSize=18.0, leading=22.0,
            alignment=1, textColor=colors.HexColor("#000000"), spaceAfter=14,
        )
        style_pentester_lbl = ParagraphStyle(
            "TplPentesterLbl", fontName=FONT_BODY_BOLD, fontSize=14.0, leading=18.0,
            alignment=1, textColor=colors.HexColor("#000000"), spaceAfter=4,
        )
        style_pentester_name = ParagraphStyle(
            "TplPentesterName", fontName=FONT_BODY_BOLD, fontSize=20.0, leading=24.0,
            alignment=1, textColor=colors.HexColor("#000000"), spaceAfter=18,
        )
        style_h1 = ParagraphStyle(
            "TplH1", fontName=FONT_BODY_BOLD, fontSize=14.0, leading=18.0,
            alignment=0, textColor=colors.HexColor("#000000"), spaceBefore=12, spaceAfter=6,
            keepWithNext=True,
        )
        style_body = ParagraphStyle(
            "TplBody", fontName=FONT_BODY, fontSize=11.0, leading=14.0,
            alignment=0, textColor=colors.HexColor("#000000"), spaceAfter=6,
        )
        style_body_bold = ParagraphStyle(
            "TplBodyBold", fontName=FONT_BODY_BOLD, fontSize=11.0, leading=14.0,
            alignment=0, textColor=colors.HexColor("#000000"), spaceBefore=6, spaceAfter=3,
            keepWithNext=True,
        )
        style_tbl_hdr = ParagraphStyle(
            "TplTblHdr", fontName=FONT_SANS_BOLD, fontSize=10.0, leading=12.5,
            alignment=1, textColor=colors.HexColor("#000000"),
        )
        style_tbl_cell = ParagraphStyle(
            "TplTblCell", fontName=FONT_SANS, fontSize=9.5, leading=12.0,
            alignment=0, textColor=colors.HexColor("#000000"),
        )
        style_tbl_cell_center = ParagraphStyle(
            "TplTblCellCenter", fontName=FONT_SANS, fontSize=9.5, leading=12.0,
            alignment=1, textColor=colors.HexColor("#000000"),
        )
        style_code = ParagraphStyle(
            "TplCode", fontName="Courier", fontSize=8.5, leading=11.0,
            alignment=0, textColor=colors.HexColor("#000000"),
            backColor=colors.HexColor("#F1F5F9"), leftIndent=6, rightIndent=6,
            spaceBefore=2, spaceAfter=4,
        )
        style_banner = ParagraphStyle(
            "TplBanner", fontName=FONT_BODY_BOLD, fontSize=13.0, leading=16.0,
            alignment=1, textColor=colors.HexColor("#000000"),
        )

        story: List[Any] = []

        # =====================================================================
        # PAGE 1: COVER PAGE
        # =====================================================================
        story.append(Spacer(1, 22 * mm))
        story.append(Paragraph("Report Pentest", style_title))
        story.append(Paragraph(xml_escape(context.project_name or "Not provided"), style_app_name))

        # Configurable logo from env path or request (never a hard-coded brand)
        logo_candidate = (context.logo_path or os.getenv("PENTESA_REPORT_LOGO_PATH") or "").strip()
        if logo_candidate and os.path.isfile(logo_candidate):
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
        pentester_display = (context.pentester or "").strip() or "Not provided"
        story.append(Paragraph(xml_escape(pentester_display), style_pentester_name))
        story.append(Spacer(1, 12 * mm))

        # Table 1: Pentest / Retest Completion Date (60.0 mm + 99.2 mm = 159.2 mm)
        pentest_date = (context.end_date or "").strip() or "-"
        retest_date = (context.retest_date or "").strip() or "-"
        dates_table = Table(
            [
                [Paragraph("Pentest Completion Date", style_tbl_hdr), Paragraph("Retest Completion Date", style_tbl_hdr)],
                [Paragraph(xml_escape(pentest_date), style_tbl_cell_center), Paragraph(xml_escape(retest_date), style_tbl_cell_center)],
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
        app_desc = (context.application_description or "").strip() or "Not provided"
        story.append(Paragraph(xml_escape(app_desc), style_body))

        story.append(Paragraph("Application Purpose:", style_h1))
        app_purpose = (context.application_purpose or "").strip() or "Not provided"
        story.append(Paragraph(xml_escape(app_purpose), style_body))

        story.append(Paragraph("Scope of Work", style_h1))
        scope_targets = ", ".join(context.target_scope) if context.target_scope else "Not provided"
        story.append(Paragraph(f"<b>Authorized Targets:</b> {xml_escape(scope_targets)}", style_body))
        if context.excluded_scope:
            story.append(Paragraph(f"<b>Excluded Scope:</b> {xml_escape(', '.join(context.excluded_scope))}", style_body))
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
        sorted_findings = _sort_findings(list(context.findings or []))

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
                    alignment=1, textColor=colors.HexColor(fg_hex),
                )
                summary_rows.append([
                    Paragraph(str(idx), style_tbl_cell_center),
                    Paragraph(xml_escape(item.title), style_tbl_cell),
                    Paragraph(xml_escape(sev_norm), sev_style),
                    Paragraph(xml_escape(_format_detection_method(item.detection_source)), style_tbl_cell_center),
                    Paragraph(xml_escape(item.status or "Confirmed"), style_tbl_cell_center),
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
        company_val = (context.company or "").strip() or "-"
        signoff_rows = [
            [
                Paragraph("Role", style_tbl_hdr),
                Paragraph("Nama Perusahaan/Nama Individu", style_tbl_hdr),
                Paragraph("Nama Individu", style_tbl_hdr),
                Paragraph("TTD", style_tbl_hdr),
            ],
            [
                Paragraph("Pentester", style_tbl_cell),
                Paragraph(xml_escape(company_val), style_tbl_cell),
                Paragraph(xml_escape((context.pentester or "").strip() or "-"), style_tbl_cell),
                Paragraph("", style_tbl_cell_center),
            ],
            [
                Paragraph("Reviewer 1", style_tbl_cell),
                Paragraph(xml_escape(company_val), style_tbl_cell),
                Paragraph(xml_escape((context.reviewer_1 or "").strip() or "-"), style_tbl_cell),
                Paragraph("", style_tbl_cell_center),
            ],
            [
                Paragraph("PIC/PM", style_tbl_cell),
                Paragraph(xml_escape(company_val), style_tbl_cell),
                Paragraph(xml_escape((context.pic_pm or "").strip() or "-"), style_tbl_cell),
                Paragraph("", style_tbl_cell_center),
            ],
            [
                Paragraph("Reviewer 2", style_tbl_cell),
                Paragraph(xml_escape(company_val), style_tbl_cell),
                Paragraph(xml_escape((context.reviewer_2 or "").strip() or "-"), style_tbl_cell),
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
                        f"{idx}. {xml_escape(item.title)} {xml_escape(cvss_label)} Description:",
                        style_body_bold,
                    ),
                    Paragraph(xml_escape(redact_raw_stream(item.description or "Not provided")), style_body),
                    Paragraph("The affected URL endpoints are:", style_body_bold),
                ]

                param_part = f" ({item.affected_parameter})" if item.affected_parameter else ""
                occ_count = int(getattr(item, "occurrence_count", 1) or 1)
                ep_line = f"{item.http_method} {item.endpoint_url}{param_part} [occurrences: {occ_count}]"
                block.append(Paragraph(xml_escape(redact_raw_stream(ep_line)), style_body))

                static_impact, static_refs = _lookup_static_impact_and_refs(item.cwe_id, item.wstg_id)
                block.append(Paragraph("Impact:", style_body_bold))
                block.append(Paragraph(xml_escape(static_impact), style_body))

                block.append(Paragraph("Mitigation:", style_body_bold))
                mitigation_text = redact_raw_stream(item.remediation_guidance) if item.remediation_guidance else "Not provided"
                block.append(Paragraph(xml_escape(mitigation_text), style_body))

                block.append(Paragraph("Reference:", style_body_bold))
                if static_refs:
                    for ref_url in static_refs:
                        block.append(Paragraph(xml_escape(ref_url), style_body))
                else:
                    block.append(Paragraph("Not provided", style_body))

                block.append(Paragraph("POC:", style_body_bold))
                if item.reproduction_curl:
                    redacted_curl = redact_raw_stream(item.reproduction_curl)
                    block.append(Paragraph("1. Execute the following redacted reproduction command against the authorized target:", style_body))
                    block.append(Paragraph(xml_escape(redacted_curl), style_code))
                    block.append(Paragraph("2. Observe the empirical vulnerability indicator in the HTTP response.", style_body))
                else:
                    block.append(Paragraph("1. Not provided", style_body))

                block.append(Spacer(1, 5 * mm))
                story.append(KeepTogether(block[:4]))
                for tail_elem in block[4:]:
                    story.append(tail_elem)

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
            for idx, cand in enumerate(context.candidate_findings, 1):
                c_ep = f"{cand.http_method} {cand.endpoint_url}"
                story.append(Paragraph(
                    f"{idx}. {xml_escape(cand.title)} — Status: {xml_escape(cand.status)} ({xml_escape(c_ep)})",
                    style_body_bold,
                ))
                story.append(Paragraph(xml_escape(redact_raw_stream(cand.description or "Not provided")), style_body))

        doc.build(story, onFirstPage=_draw_page_header, onLaterPages=_draw_page_header)

        with open(file_path, "rb") as f:
            file_hash = hashlib.sha256(f.read()).hexdigest()

        return file_path, file_hash
