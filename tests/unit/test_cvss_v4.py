"""Regression tests for DEFECT-FIND-03: CVSS v4.0 scoring engine, vector mappings, and calibration API."""

import pytest
import uuid
from datetime import datetime, timezone
from cvss import CVSS4

from database.models.finding import Finding
from database.models.audit import AuditLog
from packages.common.cvss_service import (
    calculate_cvss4,
    get_cwe_cvss4_mapping,
    CVSS_SEVERITY_BANDS,
)


def test_cvss4_reference_vectors_against_first_spec():
    """Verify CVSS v4.0 scores against FIRST official reference calculations."""
    # Reference 1: Max Critical (10.0)
    v1 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
    score1, band1 = calculate_cvss4(v1)
    assert score1 == 10.0
    assert band1 == "Critical"

    # Reference 2: SQLi standard vector (9.3)
    v2 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    score2, band2 = calculate_cvss4(v2)
    assert score2 == 9.3
    assert band2 == "Critical"

    # Reference 3: XSS standard vector (5.1)
    v3 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:L/SI:L/SA:N"
    score3, band3 = calculate_cvss4(v3)
    assert score3 == 5.1
    assert band3 == "Medium"

    # Reference 4: FIRST CVSS v4.0 Spec Example - Zero impact (0.0 None)
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
    score4, band4 = calculate_cvss4(v4)
    assert score4 == 0.0
    assert band4 == "None"

    # Reference 5: FIRST CVSS v4.0 Spec Example - Local Low (Low band)
    v5 = "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
    score5, band5 = calculate_cvss4(v5)
    assert 0.1 <= score5 <= 3.9
    assert band5 == "Low"

    # Reference 6: FIRST CVSS v4.0 Spec Example - High (8.7 High)
    v6 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
    score6, band6 = calculate_cvss4(v6)
    assert score6 == 8.7
    assert band6 == "High"


@pytest.mark.asyncio
async def test_unknown_cwe_shows_not_rated_never_guessed(client, admin_token, test_project):
    """Unknown CWEs must remain unrated (cvss_score=None, cvss_vector=None -> 'Not rated'), never a guessed vector."""
    from packages.common.cvss_service import format_cvss_display

    headers = {"Authorization": f"Bearer {admin_token}"}
    payload = {
        "title": "Unmapped Custom Anomaly",
        "description": "Custom finding with unmapped CWE",
        "severity": "Low",
        "status": "Detected",
        "confidence": "Medium",
        "cwe_id": "CWE-99999",
        "detection_source": "manual",
    }
    resp = await client.post(
        f"/api/v1/projects/{test_project.id}/findings",
        json=payload,
        headers=headers,
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["cvss_score"] is None
    assert data["cvss_vector"] is None
    assert format_cvss_display(data["cvss_score"], data["severity"], data["cvss_source"], data["cvss_vector"]) == "Not rated"


def test_cwe_mapping_table():
    """Verify CWE mappings: known types return verified vectors; unknown types return None (Not rated)."""
    # SQLi (CWE-89)
    mapping_89 = get_cwe_cvss4_mapping("CWE-89")
    assert mapping_89 is not None
    assert mapping_89["score"] == 9.3
    assert mapping_89["severity"] == "Critical"

    # Reflected XSS (CWE-79)
    mapping_79 = get_cwe_cvss4_mapping("CWE-79")
    assert mapping_79 is not None
    assert mapping_79["score"] == 5.1
    assert mapping_79["severity"] == "Medium"

    # IDOR (CWE-639)
    mapping_639 = get_cwe_cvss4_mapping("CWE-639")
    assert mapping_639 is not None
    assert mapping_639["score"] == 7.1
    assert mapping_639["severity"] == "High"

    # Missing Authorization (CWE-862)
    mapping_862 = get_cwe_cvss4_mapping("CWE-862")
    assert mapping_862 is not None
    assert mapping_862["score"] == 7.1
    assert mapping_862["severity"] == "High"

    # Unknown CWE -> None ("Not rated")
    unknown = get_cwe_cvss4_mapping("CWE-99999")
    assert unknown is None


def test_invalid_vector_rejection():
    """Verify invalid CVSS vectors raise ValueError with helpful message."""
    with pytest.raises(ValueError):
        calculate_cvss4("INVALID:VECTOR:STRING")

    with pytest.raises(ValueError):
        calculate_cvss4("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")  # v3.1 vector rejected for v4


@pytest.mark.asyncio
async def test_calibrate_cvss_endpoint_as_lead(client, admin_token, test_project, db_session):
    """LEAD/ADMIN can calibrate CVSS vector via PATCH; recalculates score/severity and logs audit event."""
    headers = {"Authorization": f"Bearer {admin_token}"}

    finding = Finding(
        project_id=test_project.id,
        title="Test SQL Injection",
        description="SQL injection vulnerability",
        severity="High",
        status="Confirmed",
        confidence="High",
        detection_source="wstg_agent",
        cwe_id="CWE-89",
        cvss_source="ESTIMATED",
        cvss_version="4.0",
        cvss_score=9.3,
        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    )
    db_session.add(finding)
    await db_session.commit()
    await db_session.refresh(finding)

    # Lead adjusts vector to account for subsequent system impact (Critical 10.0)
    new_vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
    resp = await client.patch(
        f"/api/v1/projects/{test_project.id}/findings/{finding.id}/cvss",
        json={"cvss_vector": new_vector, "reason": "Confirmed subsequent backend database server compromise"},
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["cvss_vector"] == new_vector
    assert data["cvss_score"] == 10.0
    assert data["severity"] == "Critical"
    assert data["cvss_source"] == "REVIEWED"
    assert data["cvss_reviewed_at"] is not None


@pytest.mark.asyncio
async def test_calibrate_cvss_endpoint_rbac_denial(client, tester_token, test_project, db_session):
    """TESTER/VIEWER role is rejected with 403 Forbidden when attempting to calibrate CVSS."""
    headers = {"Authorization": f"Bearer {tester_token}"}

    finding = Finding(
        project_id=test_project.id,
        title="Test Finding",
        description="Finding description",
        severity="Medium",
        status="Confirmed",
        confidence="Medium",
        detection_source="wstg_agent",
        cwe_id="CWE-79",
        cvss_source="ESTIMATED",
        cvss_version="4.0",
        cvss_score=5.1,
        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:L/SI:L/SA:N",
    )
    db_session.add(finding)
    await db_session.commit()
    await db_session.refresh(finding)

    resp = await client.patch(
        f"/api/v1/projects/{test_project.id}/findings/{finding.id}/cvss",
        json={"cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "reason": "Attempted tamper"},
        headers=headers,
    )
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_create_finding_auto_cvss4_mapping(client, admin_token, test_project):
    """When finding created without explicit CVSS vector, CWE mapping supplies CVSS v4 vector/score."""
    headers = {"Authorization": f"Bearer {admin_token}"}
    payload = {
        "title": "Uncalibrated SQLi finding",
        "description": "SQL injection discovered via automated scanner",
        "severity": "Medium",  # Intentionally inaccurate initial severity
        "status": "Detected",
        "confidence": "High",
        "cwe_id": "CWE-89",
        "detection_source": "nuclei",
    }
    resp = await client.post(
        f"/api/v1/projects/{test_project.id}/findings",
        json=payload,
        headers=headers,
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["cwe_id"] == "CWE-89"
    assert data["cvss_version"] == "4.0"
    assert data["cvss_source"] == "ESTIMATED"
    assert data["cvss_score"] == 9.3
    assert data["severity"] == "Critical"
    assert data["cvss_vector"] == "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"

