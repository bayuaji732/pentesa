"""Pydantic schemas for PTES Report Generation, Templates, and Verification."""

import uuid
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator


class ReportGenerateRequest(BaseModel):
    """Payload to trigger corporate PDF report compilation and export (PDF-only per ADR-008)."""
    format: str = Field(
        default="pdf",
        description="Target export format: 'pdf' only (HTML removed per ADR-008; 'html' returns HTTP 422)"
    )
    template_name: str = Field(
        default="ptes_standard",
        max_length=100,
        description="Template identifier (corporate ReportLab PDF template)"
    )
    title: Optional[str] = Field(
        default=None,
        max_length=300,
        description="Optional custom title for the report"
    )
    include_raw_evidence: bool = Field(
        default=True,
        description="Include raw HTTP request/response forensic bytes and SHA-256 hashes"
    )
    severity_filter: Optional[List[str]] = Field(
        default=None,
        max_length=10,
        description="Filter findings to include only specified severities (e.g. ['Critical', 'High'])"
    )
    section_toggles: Optional[Dict[str, bool]] = Field(
        default=None,
        description="Toggle specific report sections on or off"
    )
    executive_summary_override: Optional[str] = Field(
        default=None,
        max_length=8000,
        description="Custom executive narrative overriding automatic synthesis"
    )
    client_logo_url: Optional[str] = Field(
        default=None,
        max_length=500,
        description="Deprecated; ignored by renderer (only server PENTESA_REPORT_LOGO_PATH is permitted)"
    )
    pentester: Optional[str] = Field(
        default=None,
        max_length=200,
        description="Lead pentester name for cover and sign-off table"
    )
    reviewer_1: Optional[str] = Field(
        default=None,
        max_length=200,
        description="Reviewer 1 individual name for sign-off table"
    )
    reviewer_2: Optional[str] = Field(
        default=None,
        max_length=200,
        description="Reviewer 2 individual name for sign-off table"
    )
    pic_pm: Optional[str] = Field(
        default=None,
        max_length=200,
        description="PIC/PM individual name for sign-off table"
    )
    company: Optional[str] = Field(
        default=None,
        max_length=200,
        description="Organization/company name for sign-off table"
    )
    application_purpose: Optional[str] = Field(
        default=None,
        max_length=4000,
        description="Application purpose text (renders 'Not provided' when omitted)"
    )
    application_description_override: Optional[str] = Field(
        default=None,
        max_length=4000,
        description="Optional override for Application Description (otherwise Project.description or 'Not provided')"
    )
    retest_date: Optional[str] = Field(
        default=None,
        max_length=64,
        description="Retest completion date (renders '-' when omitted)"
    )

    @field_validator("format")
    @classmethod
    def validate_pdf_only(cls, v: str) -> str:
        norm = (v or "").strip().lower()
        if norm == "html":
            raise ValueError("HTML report format has been removed per ADR-008; only 'pdf' is supported.")
        if norm != "pdf":
            raise ValueError(f"Unsupported report format '{v}'; only 'pdf' is supported.")
        return "PDF"


class ReportResponse(BaseModel):
    """Metadata of a compiled and finalized penetration test report."""
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    title: str
    format: str
    file_path: str
    file_hash_sha256: str
    is_finalized: bool
    generated_by: Optional[uuid.UUID] = None
    report_metadata: Optional[Dict[str, Any]] = None
    created_at: datetime
    download_url: Optional[str] = None


class ReportTemplateResponse(BaseModel):
    """Report template metadata."""
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    description: Optional[str] = None
    is_default: bool
    created_at: datetime


class ReportVerificationRequest(BaseModel):
    """Hash or file payload for authenticity verification."""
    file_hash_sha256: str = Field(..., min_length=64, max_length=64, description="SHA-256 checksum of report file")


class ReportVerificationResponse(BaseModel):
    """Outcome of cryptographic report authenticity verification."""
    verified: bool
    report_id: Optional[uuid.UUID] = None
    project_id: Optional[uuid.UUID] = None
    project_name: Optional[str] = None
    title: Optional[str] = None
    file_format: Optional[str] = None
    generated_at: Optional[datetime] = None
    message: str


class WSTGCategoryReportItem(BaseModel):
    """WSTG category metrics in the report context."""
    code: str
    name: str
    total_tests: int
    executed_tests: int
    passed_tests: int
    failed_tests: int
    coverage_percentage: float


class FindingReportItem(BaseModel):
    """Finding detail formatted for PTES report inclusion."""
    id: str
    title: str
    severity: str
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cvss_source: str = "ESTIMATED"
    cwe_id: Optional[str] = None
    wstg_id: Optional[str] = None
    owasp_category: Optional[str] = None
    endpoint_url: str
    http_method: str
    affected_parameter: Optional[str] = None
    occurrence_count: int = 1
    detection_source: Optional[str] = None
    description: str
    business_impact: Optional[str] = None
    remediation_guidance: Optional[str] = None
    reproduction_curl: Optional[str] = None
    raw_request: Optional[str] = None
    raw_response: Optional[str] = None
    request_hash_sha256: Optional[str] = None
    response_hash_sha256: Optional[str] = None
    screenshot_path: Optional[str] = None
    status: str
    confidence: str


class ReportContext(BaseModel):
    """Strongly-typed data context passed to ReportLab PDF rendering pipeline."""
    project_id: str
    project_name: str
    client_name: str
    target_scope: List[str]
    excluded_scope: List[str]
    start_date: str
    end_date: str
    lead_tester: str
    pentester: Optional[str] = None
    reviewer_1: Optional[str] = None
    reviewer_2: Optional[str] = None
    pic_pm: Optional[str] = None
    company: Optional[str] = None
    application_description: Optional[str] = None
    application_purpose: Optional[str] = None
    retest_date: Optional[str] = None
    logo_path: Optional[str] = None
    classification: str = "Confidential"
    generated_at: str
    report_title: str = "Report Pentest"
    report_format: str = "PDF"

    # Executive Summary & Risk Posture
    executive_narrative: str
    risk_summary: Dict[str, int]
    total_findings: int
    critical_findings: int
    high_findings: int
    medium_findings: int
    low_findings: int
    info_findings: int

    # Attack Surface
    discovered_domains_count: int
    discovered_endpoints_count: int
    probed_endpoints_count: Optional[int] = None
    probe_cap: Optional[int] = None
    skipped_endpoints_count: int = 0
    discovered_technologies: List[str]
    domains_sample: List[str]

    # WSTG Coverage
    coverage_score: float
    wstg_categories: List[WSTGCategoryReportItem]

    # Findings & Evidence
    findings: List[FindingReportItem]
    candidate_findings: List[FindingReportItem] = Field(default_factory=list)
    include_raw_evidence: bool = True

    # Roadmap
    immediate_actions: List[str]
    near_term_actions: List[str]
    long_term_actions: List[str]

    # Metadata & Checksums
    report_sha256: Optional[str] = None

