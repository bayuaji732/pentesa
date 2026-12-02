"""Report context builder querying database entities and formatting for Jinja2 templates."""

import datetime
import uuid
from typing import Any, Dict, List, Optional
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from database.models.agent import WorkflowExecution
from database.models.discovery import DiscoveredDomain, Endpoint, Technology
from database.models.finding import Finding, FindingEvidence
from database.models.project import Project, ProjectMember
from database.models.scope import ScopeRule
from database.models.user import User
from database.models.wstg import WSTGTestCatalog, WSTGTestInstance
from packages.common.exceptions import ResourceNotFoundError
from packages.schemas.report import (
    FindingReportItem,
    ReportContext,
    ReportGenerateRequest,
    WSTGCategoryReportItem
)
from services.execution_engine.coverage import WSTGCoverageService


def _build_probe_coverage_sentence(
    probed: int,
    discovered: int,
    probe_cap: Optional[int] = None,
    skipped: int = 0,
) -> str:
    """Format explicit active probe coverage sentence for report narratives (DEFECT-VULN-01)."""
    cap_part = f" (configured cap: {probe_cap})" if probe_cap is not None else ""
    if skipped > 0:
        return (
            f"Active vulnerability checks probed {probed} of {discovered} discovered endpoints"
            f"{cap_part}; {skipped} additional parameterized target(s) were skipped due to the configured probe cap."
        )
    return f"Active vulnerability checks probed {probed} of {discovered} discovered endpoints{cap_part}."


async def build_report_context(
    session: AsyncSession,
    project_id: uuid.UUID,
    options: ReportGenerateRequest,
    user: Optional[User] = None
) -> ReportContext:
    """Compile exhaustive 17-section PTES reporting context for a given project."""

    # 1. Fetch Project & Members
    proj_stmt = (
        select(Project)
        .options(selectinload(Project.members).selectinload(ProjectMember.user))
        .where(Project.id == project_id)
    )
    project = (await session.execute(proj_stmt)).scalar_one_or_none()
    if not project:
        raise ResourceNotFoundError(f"Project {project_id} not found.")

    lead_tester = user.full_name if user and user.full_name else (user.email if user else "Lead Penetration Tester")

    # 2. Fetch Scope Rules
    scope_stmt = select(ScopeRule).where(ScopeRule.project_id == project_id)
    scope_rules = list((await session.execute(scope_stmt)).scalars().all())
    target_scope = [
        r.pattern for r in scope_rules
        if getattr(r, "target_type", "") == "IN_SCOPE" or getattr(r, "rule_type", "") == "INCLUDE"
    ]
    excluded_scope = [
        r.pattern for r in scope_rules
        if getattr(r, "target_type", "") == "OUT_OF_SCOPE" or getattr(r, "rule_type", "") == "EXCLUDE"
    ]
    if not target_scope:
        # Fallback to target_domains on Project if defined
        if project.target_domains:
            target_scope = list(project.target_domains)
        else:
            target_scope = ["Authorized application endpoints & subdomains"]

    # 3. Fetch Attack Surface (Domains, Endpoints, Technologies)
    domains_stmt = select(DiscoveredDomain).where(DiscoveredDomain.project_id == project_id)
    domains = list((await session.execute(domains_stmt)).scalars().all())
    domains_sample = [getattr(d, "fqdn", None) or getattr(d, "domain", "") for d in domains[:10]]

    endpoints_stmt = select(Endpoint).where(Endpoint.project_id == project_id)
    endpoints = list((await session.execute(endpoints_stmt)).scalars().all())

    tech_stmt = select(Technology).where(Technology.project_id == project_id)
    techs = list((await session.execute(tech_stmt)).scalars().all())
    tech_names = sorted(list({f"{t.name} ({t.version})" if t.version else t.name for t in techs}))

    # 4. Fetch WSTG Coverage & Category Breakdown
    coverage_score = 0.0
    wstg_categories: List[WSTGCategoryReportItem] = []
    try:
        coverage_service = WSTGCoverageService(session)
        coverage_report = await coverage_service.calculate_project_coverage(project_id)
        coverage_score = coverage_report.overall_coverage_pct

        cats = coverage_report.categories.values() if isinstance(coverage_report.categories, dict) else coverage_report.categories
        for cat in cats:
            executed = cat.passed_count + cat.failed_count + cat.needs_review_count + cat.not_applicable_count
            wstg_categories.append(
                WSTGCategoryReportItem(
                    code=cat.category_code,
                    name=cat.category_name,
                    total_tests=cat.total_tests,
                    executed_tests=executed,
                    passed_tests=cat.passed_count,
                    failed_tests=cat.failed_count,
                    coverage_percentage=cat.coverage_pct
                )
            )
    except Exception:
        pass

    # 5. Fetch Findings & Filter (Suppress false positives and any test-only simulated findings)
    findings_stmt = (
        select(Finding)
        .options(
            selectinload(Finding.evidence),
            selectinload(Finding.endpoint)
        )
        .where(
            Finding.project_id == project_id,
            Finding.status != "False Positive",
            Finding.is_simulated.is_(False),
            ~Finding.title.startswith("[SIMULATED]")
        )
    )

    if options.severity_filter:
        findings_stmt = findings_stmt.where(Finding.severity.in_(options.severity_filter))

    findings_stmt = findings_stmt.order_by(
        desc(Finding.cvss_score),
        desc(Finding.created_at)
    )
    findings_raw = list((await session.execute(findings_stmt)).scalars().all())

    # Partition confirmed findings vs candidate findings
    # Confirmed/Remediated/Retested findings count towards risk posture
    confirmed_statuses = {"Confirmed", "Remediated", "Retested"}
    confirmed_findings_raw = [f for f in findings_raw if f.status in confirmed_statuses]
    candidate_findings_raw = [f for f in findings_raw if f.status not in confirmed_statuses]

    # Calculate Risk Counts strictly from confirmed findings
    risk_summary = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0
    }
    for f in confirmed_findings_raw:
        sev = f.severity.capitalize() if f.severity else "Informational"
        if sev in risk_summary:
            risk_summary[sev] += 1
        else:
            risk_summary["Informational"] += 1

    # Fetch active AuthProfile secrets for defense-in-depth report scrubbing
    from database.models.auth_profile import AuthProfile
    from services.evidence_engine.redactor import redact_raw_stream
    auth_prof_stmt = select(AuthProfile).where(
        AuthProfile.project_id == project_id,
        AuthProfile.is_active.is_(True)
    )
    auth_profiles = list((await session.execute(auth_prof_stmt)).scalars().all())
    custom_secrets: List[str] = []
    for prof in auth_profiles:
        try:
            creds = prof.get_credentials()
            if isinstance(creds, dict):
                for v in creds.values():
                    if isinstance(v, str) and len(v.strip()) >= 4:
                        custom_secrets.append(v.strip())
        except Exception:
            pass

    def _to_report_item(f: Finding) -> FindingReportItem:
        primary_evidence: Optional[FindingEvidence] = f.evidence[0] if f.evidence else None

        if f.endpoint and hasattr(f.endpoint, "url"):
            ep_url = f.endpoint.url
            ep_method = f.endpoint.http_method or "GET"
        elif f.endpoint:
            ep_url = f"https://{f.endpoint.fqdn}{f.endpoint.url_path}"
            ep_method = f.endpoint.http_method or "GET"
        elif primary_evidence and getattr(primary_evidence, "original_request_url", None):
            ep_url = redact_raw_stream(primary_evidence.original_request_url, custom_secrets=custom_secrets)
            ep_method = "GET"
            if primary_evidence.raw_request:
                first_line = primary_evidence.raw_request.splitlines()[0].strip() if primary_evidence.raw_request.splitlines() else ""
                parts = first_line.split()
                if parts and parts[0].upper() in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
                    ep_method = parts[0].upper()
        elif primary_evidence and primary_evidence.raw_request:
            lines = primary_evidence.raw_request.splitlines()
            parts = lines[0].strip().split() if lines else []
            ep_method = parts[0].upper() if len(parts) >= 1 and parts[0].upper() in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} else "GET"
            ep_url = parts[1] if len(parts) >= 2 else "Target Host"
        else:
            ep_url = "Target Host"
            ep_method = "GET"

        return FindingReportItem(
            id=f"FIND-{str(f.id)[:8].upper()}",
            title=redact_raw_stream(f.title, custom_secrets=custom_secrets),
            severity=f.severity,
            cvss_score=float(f.cvss_score) if f.cvss_score is not None else None,
            cvss_vector=f.cvss_vector,
            cvss_source=getattr(f, "cvss_source", "ESTIMATED") or "ESTIMATED",
            cwe_id=f.cwe_id or None,
            wstg_id=f.wstg_id or None,
            owasp_category=f.owasp_category or "OWASP Top 10",
            endpoint_url=ep_url,
            http_method=ep_method,
            affected_parameter=f.affected_parameter,
            occurrence_count=int(getattr(f, "occurrence_count", 1) or 1),
            detection_source=getattr(f, "detection_source", None),
            description=redact_raw_stream(f.description, custom_secrets=custom_secrets),
            business_impact=redact_raw_stream(f.business_impact, custom_secrets=custom_secrets) if f.business_impact else None,
            remediation_guidance=redact_raw_stream(f.remediation_guidance, custom_secrets=custom_secrets) if f.remediation_guidance else None,
            reproduction_curl=redact_raw_stream(primary_evidence.reproduction_curl, custom_secrets=custom_secrets) if primary_evidence and primary_evidence.reproduction_curl else None,
            raw_request=redact_raw_stream(primary_evidence.raw_request, custom_secrets=custom_secrets) if (primary_evidence and options.include_raw_evidence and primary_evidence.raw_request) else None,
            raw_response=redact_raw_stream(primary_evidence.raw_response, custom_secrets=custom_secrets) if (primary_evidence and options.include_raw_evidence and primary_evidence.raw_response) else None,
            request_hash_sha256=primary_evidence.request_hash_sha256 if primary_evidence else None,
            response_hash_sha256=primary_evidence.response_hash_sha256 if primary_evidence else None,
            screenshot_path=primary_evidence.screenshot_path if primary_evidence else None,
            status=f.status,
            confidence=f.confidence
        )

    finding_items = [_to_report_item(f) for f in confirmed_findings_raw]
    candidate_items = [_to_report_item(f) for f in candidate_findings_raw]

    # 6. Executive Narrative
    # Determine probed endpoint coverage from latest workflow checkpoint (DEFECT-VULN-01)
    wf_stmt = (
        select(WorkflowExecution)
        .where(WorkflowExecution.project_id == project_id)
        .order_by(desc(WorkflowExecution.created_at))
        .limit(1)
    )
    latest_wf = (await session.execute(wf_stmt)).scalar_one_or_none()
    wf_snap = (
        (latest_wf.state_data or {}).get("workflow_snapshot")
        if latest_wf and isinstance(latest_wf.state_data, dict)
        else None
    )
    probed_endpoints_count: Optional[int] = None
    probe_cap_val: Optional[int] = None
    skipped_endpoints_count = 0
    if isinstance(wf_snap, dict):
        probed_list = wf_snap.get("probed_endpoints") or []
        skipped_list = wf_snap.get("skipped_endpoints") or []
        probe_cap_val = wf_snap.get("probe_cap")
        skipped_endpoints_count = len(skipped_list)
        unique_probed_paths = {str(p).split("?")[0] for p in probed_list if p}
        probed_endpoints_count = min(len(unique_probed_paths), len(endpoints)) if endpoints else len(unique_probed_paths)

    if options.executive_summary_override:
        executive_narrative = options.executive_summary_override
    else:
        crit_count = risk_summary["Critical"]
        high_count = risk_summary["High"]
        total = len(finding_items)
        if crit_count > 0:
            posture_assessment = f"The assessment revealed a HIGH RISK posture with {crit_count} Critical and {high_count} High severity vulnerabilities that require immediate remediation to prevent unauthorized system compromise."
        elif high_count > 0:
            posture_assessment = f"The assessment revealed an ELEVATED RISK posture with {high_count} High severity findings that require prioritized engineering attention."
        elif total > 0:
            posture_assessment = f"The assessment revealed a MODERATE RISK posture with {total} total findings, primarily consisting of medium and low severity defense-in-depth opportunities."
        else:
            posture_assessment = (
                f"No confirmed vulnerabilities were identified within the tested scope and authorized boundaries "
                f"during this assessment. This finding is bounded strictly by the executed test modules "
                f"({coverage_score:.1f}% of planned test catalog) and does not constitute a guarantee of "
                f"system security. Untested components and out-of-scope services were not evaluated."
            )

        probe_sentence = (
            " " + _build_probe_coverage_sentence(
                probed=probed_endpoints_count,
                discovered=len(endpoints),
                probe_cap=probe_cap_val,
                skipped=skipped_endpoints_count,
            )
            if probed_endpoints_count is not None
            else ""
        )

        executive_narrative = (
            f"During the penetration testing window, Pentesa conducted an automated and assisted assessment "
            f"of '{project.name}' strictly adhering to the OWASP Web Security Testing Guide (WSTG v4.2) and "
            f"Penetration Testing Execution Standard (PTES). {posture_assessment} A total of {len(endpoints)} "
            f"endpoints were mapped across {len(domains)} hostnames, achieving an overall WSTG testing coverage score of {coverage_score:.1f}%.{probe_sentence}"
        )

    # 7. Remediation Roadmap Suggestions
    immediate_actions = []
    near_term_actions = []
    long_term_actions = []

    for item in finding_items:
        if item.severity in ["Critical", "High"]:
            immediate_actions.append(f"Remediate {item.title} on {item.endpoint_url} ({item.cwe_id})")
        elif item.severity == "Medium":
            near_term_actions.append(f"Resolve {item.title} ({item.cwe_id})")
        else:
            long_term_actions.append(f"Harden {item.title}")

    if not immediate_actions:
        immediate_actions.append("Maintain continuous integration security unit testing and automated dependency scanning.")
    if not near_term_actions:
        near_term_actions.append("Implement centralized security header and Content-Security-Policy enforcement.")
    if not long_term_actions:
        long_term_actions.append("Perform quarterly recurring automated penetration tests.")

    import os
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    start_dt = project.authorization_start or project.created_at
    end_dt = project.updated_at or project.authorization_end or now_utc

    app_desc = getattr(options, "application_description_override", None) or (
        project.description.strip() if project.description and project.description.strip() else None
    )
    logo_path = getattr(options, "client_logo_url", None) or os.getenv("PENTESA_REPORT_LOGO_PATH") or None

    return ReportContext(
        project_id=str(project.id),
        project_name=project.name,
        client_name=getattr(options, "company", None) or getattr(project, "client_name", None) or "",
        target_scope=target_scope,
        excluded_scope=excluded_scope,
        start_date=start_dt.strftime("%Y-%m-%d"),
        end_date=end_dt.strftime("%Y-%m-%d"),
        lead_tester=lead_tester,
        pentester=getattr(options, "pentester", None),
        reviewer_1=getattr(options, "reviewer_1", None),
        reviewer_2=getattr(options, "reviewer_2", None),
        pic_pm=getattr(options, "pic_pm", None),
        company=getattr(options, "company", None),
        application_description=app_desc,
        application_purpose=getattr(options, "application_purpose", None),
        retest_date=getattr(options, "retest_date", None),
        logo_path=logo_path,
        classification="Confidential",
        generated_at=now_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
        report_title=options.title or "Report Pentest",
        report_format="PDF",
        executive_narrative=executive_narrative,
        risk_summary=risk_summary,
        total_findings=len(finding_items),
        critical_findings=risk_summary["Critical"],
        high_findings=risk_summary["High"],
        medium_findings=risk_summary["Medium"],
        low_findings=risk_summary["Low"],
        info_findings=risk_summary["Informational"],
        discovered_domains_count=len(domains),
        discovered_endpoints_count=len(endpoints),
        probed_endpoints_count=probed_endpoints_count,
        probe_cap=probe_cap_val,
        skipped_endpoints_count=skipped_endpoints_count,
        discovered_technologies=tech_names,
        domains_sample=domains_sample,
        coverage_score=coverage_score,
        wstg_categories=wstg_categories,
        findings=finding_items,
        candidate_findings=candidate_items,
        include_raw_evidence=options.include_raw_evidence,
        immediate_actions=immediate_actions[:5],
        near_term_actions=near_term_actions[:5],
        long_term_actions=long_term_actions[:5],
        report_sha256=None
    )
