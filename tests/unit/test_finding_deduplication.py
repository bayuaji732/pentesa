"""Regression tests for DEFECT-DEDUP-01: finding deduplication signature and concurrency-safe ingestion."""

import asyncio
import pytest
import uuid
from sqlalchemy import select, func

from database.models.finding import Finding, FindingEvidence
from database.models.audit import AuditLog
from services.evidence_engine.finding_service import generate_dedup_signature


def test_dedup_signature_generation():
    """Verify deterministic deduplication signature computation and null-endpoint URL extraction."""
    pid = uuid.uuid4()
    
    # 1. Deterministic repeatability
    sig1 = generate_dedup_signature(
        project_id=pid,
        method="GET",
        endpoint_or_url="/api/v1/users",
        parameter="id",
        cwe_id="CWE-89",
    )
    sig2 = generate_dedup_signature(
        project_id=pid,
        method="get",
        endpoint_or_url="/api/v1/users/",
        parameter="id",
        cwe_id="cwe-89",
    )
    assert sig1 == sig2
    assert len(sig1) == 64

    # 2. Different parameter produces different signature
    sig3 = generate_dedup_signature(
        project_id=pid,
        method="GET",
        endpoint_or_url="/api/v1/users",
        parameter="name",
        cwe_id="CWE-89",
    )
    assert sig1 != sig3

    # 3. Different CWE produces different signature
    sig4 = generate_dedup_signature(
        project_id=pid,
        method="GET",
        endpoint_or_url="/api/v1/users",
        parameter="id",
        cwe_id="CWE-79",
    )
    assert sig1 != sig4


@pytest.mark.asyncio
async def test_concurrent_identical_findings_ingestion(client, admin_token, test_project, db_session):
    """20 concurrent identical findings ingestion results in exactly 1 finding with occurrence_count=20, zero 5xx."""
    from apps.api.main import app
    from database.session import get_db
    from tests.conftest import TestSessionLocal

    async def isolated_get_db():
        async with TestSessionLocal() as s:
            yield s

    original_override = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = isolated_get_db

    headers = {"Authorization": f"Bearer {admin_token}"}
    
    raw_req = "GET /api/v1/search?q=test%27 HTTP/1.1\r\nHost: target.lab\r\n\r\n"
    raw_resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\n\r\nSQL syntax error near test"

    payload = {
        "title": "SQL Injection in Search Query",
        "description": "SQL injection discovered via search endpoint",
        "severity": "Critical",
        "status": "Detected",
        "confidence": "High",
        "cwe_id": "CWE-89",
        "affected_parameter": "q",
        "detection_source": "nuclei",
        "raw_request": raw_req,
        "raw_response": raw_resp,
    }

    num_concurrent = 20

    async def post_finding():
        return await client.post(
            f"/api/v1/projects/{test_project.id}/findings",
            json=payload,
            headers=headers,
        )

    try:
        # Dispatch 20 concurrent requests simultaneously
        responses = await asyncio.gather(*(post_finding() for _ in range(num_concurrent)))

        # Zero 5xx errors
        status_codes = [r.status_code for r in responses]
        for sc in status_codes:
            assert sc in (200, 201), f"Unexpected status code {sc} during concurrent ingestion"

        # Query database for findings in this project with fresh session
        async with TestSessionLocal() as verify_session:
            stmt = select(Finding).where(Finding.project_id == test_project.id)
            findings = list((await verify_session.execute(stmt)).scalars().all())

            # Exactly 1 finding created with occurrence_count == 20
            assert len(findings) == 1
            finding = findings[0]
            assert finding.occurrence_count == num_concurrent
            assert finding.dedup_signature is not None
            assert len(finding.dedup_signature) == 64
    finally:
        if original_override:
            app.dependency_overrides[get_db] = original_override
        else:
            app.dependency_overrides.pop(get_db, None)


@pytest.mark.asyncio
async def test_different_endpoints_not_deduped(client, admin_token, test_project, db_session):
    """Different endpoints produce distinct findings with occurrence_count=1 each."""
    headers = {"Authorization": f"Bearer {admin_token}"}

    payload1 = {
        "title": "SQLi on Users",
        "description": "SQL injection in users endpoint",
        "severity": "High",
        "cwe_id": "CWE-89",
        "affected_parameter": "id",
        "raw_request": "GET /api/v1/users?id=1 HTTP/1.1\r\nHost: target.lab\r\n\r\n",
        "raw_response": "HTTP/1.1 500 SQL syntax error\r\n\r\n",
    }
    payload2 = {
        "title": "SQLi on Orders",
        "description": "SQL injection in orders endpoint",
        "severity": "High",
        "cwe_id": "CWE-89",
        "affected_parameter": "id",
        "raw_request": "GET /api/v1/orders?id=1 HTTP/1.1\r\nHost: target.lab\r\n\r\n",
        "raw_response": "HTTP/1.1 500 SQL syntax error\r\n\r\n",
    }

    r1 = await client.post(f"/api/v1/projects/{test_project.id}/findings", json=payload1, headers=headers)
    r2 = await client.post(f"/api/v1/projects/{test_project.id}/findings", json=payload2, headers=headers)
    assert r1.status_code == 201
    assert r2.status_code == 201

    stmt = select(Finding).where(Finding.project_id == test_project.id)
    findings = list((await db_session.execute(stmt)).scalars().all())
    assert len(findings) == 2
    assert findings[0].occurrence_count == 1
    assert findings[1].occurrence_count == 1
    assert findings[0].dedup_signature != findings[1].dedup_signature
