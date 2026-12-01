"""Regression tests for DEFECT-REPRO-01: Structured redirect tracking and replay comparison."""

import pytest
import uuid
import httpx
from sqlalchemy import select

from database.models.finding import Finding, FindingEvidence
from packages.schemas.finding import FindingEvidenceResponse, FindingCreate
from packages.common.http_client import safe_request
from services.evidence_engine.finding_service import FindingService


@pytest.mark.asyncio
async def test_evidence_stores_redirect_chain_and_final_url(db_session, test_project):
    """Evidence model and schema store and serialize redirect chain, expected status, and final URL."""
    finding = Finding(
        project_id=test_project.id,
        title="Redirect Test Finding",
        description="Testing redirect evidence tracking",
        severity="Low",
        status="Detected",
        detection_source="manual",
    )
    db_session.add(finding)
    await db_session.flush()

    redirect_chain = [
        {"status_code": 302, "location": "/login.php", "url": "http://bench-dvwa"}
    ]
    evidence = FindingEvidence(
        finding_id=finding.id,
        raw_request="GET / HTTP/1.1\r\nHost: bench-dvwa\r\n\r\n",
        raw_response="HTTP/1.1 302 Found\r\nLocation: /login.php\r\n\r\n",
        reproduction_curl="curl -i -s 'http://bench-dvwa'",
        request_hash_sha256="reqhash123",
        response_hash_sha256="resphash123",
        original_request_url="http://bench-dvwa",
        redirect_chain=redirect_chain,
        expected_status_code=302,
        final_destination_url="http://bench-dvwa/login.php",
    )
    db_session.add(evidence)
    await db_session.commit()
    await db_session.refresh(evidence)

    assert evidence.original_request_url == "http://bench-dvwa"
    assert evidence.redirect_chain == redirect_chain
    assert evidence.expected_status_code == 302
    assert evidence.final_destination_url == "http://bench-dvwa/login.php"

    schema = FindingEvidenceResponse.model_validate(evidence)
    assert schema.original_request_url == "http://bench-dvwa"
    assert schema.redirect_chain == redirect_chain
    assert schema.expected_status_code == 302
    assert schema.final_destination_url == "http://bench-dvwa/login.php"


@pytest.mark.asyncio
async def test_retest_evaluates_stored_redirect_expectations(db_session, test_project):
    """Empirical retest evaluates against stored evidence redirect expectations without rewriting target."""
    finding = Finding(
        project_id=test_project.id,
        title="DVWA Missing Security Headers",
        description="Testing header audit on redirect target",
        severity="Low",
        cwe_id="CWE-693",
        status="Confirmed",
        detection_source="manual",
    )
    db_session.add(finding)
    await db_session.flush()

    evidence = FindingEvidence(
        finding_id=finding.id,
        raw_request="GET / HTTP/1.1\r\nHost: bench-dvwa\r\n\r\n",
        raw_response="HTTP/1.1 302 Found\r\nLocation: /login.php\r\n\r\n",
        reproduction_curl="curl -i -s 'http://bench-dvwa'",
        request_hash_sha256="reqhash456",
        response_hash_sha256="resphash456",
        original_request_url="http://bench-dvwa",
        redirect_chain=[{"status_code": 302, "location": "/login.php"}],
        expected_status_code=302,
        final_destination_url="http://bench-dvwa/login.php",
    )
    db_session.add(evidence)
    await db_session.commit()

    service = FindingService(db_session)
    finding_loaded = await service.get_finding(finding.id, test_project.id)
    # Simulate a response from http://bench-dvwa returning HTTP 302 to /login.php
    resp = httpx.Response(
        status_code=302,
        headers={"location": "/login.php"},
        request=httpx.Request("GET", "http://bench-dvwa")
    )
    is_remediated, notes = service._evaluate_retest_response(
        finding=finding_loaded,
        target_url="http://bench-dvwa",
        resp=resp,
        expected_status_code=None,  # should pull 302 from evidence.expected_status_code
    )
    assert is_remediated is True
    assert "302" in notes


@pytest.mark.asyncio
async def test_safe_request_tracks_redirect_chain():
    """safe_request records structured redirect chain across hops."""
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url == "http://test-server/start":
            return httpx.Response(302, headers={"Location": "http://test-server/mid"})
        elif request.url == "http://test-server/mid":
            return httpx.Response(301, headers={"Location": "http://test-server/final"})
        elif request.url == "http://test-server/final":
            return httpx.Response(200, text="OK Final")
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        resp, note = await safe_request(
            client=client,
            method="GET",
            url="http://test-server/start",
            follow_redirects=True,
            resolve_dns=False,
        )
        assert resp.status_code == 200
        assert hasattr(resp, "redirect_chain")
        assert len(resp.redirect_chain) == 2
        assert resp.redirect_chain[0]["status_code"] == 302
        assert resp.redirect_chain[1]["status_code"] == 301
        assert getattr(resp, "final_url") == "http://test-server/final"


@pytest.mark.asyncio
async def test_safe_request_per_hop_scope_blocks_out_of_scope_redirect(db_session, test_project):
    """G8: Per-hop scope enforcement blocks out-of-scope redirect hops without following them."""
    from database.models.scope import ScopeRule

    rule = ScopeRule(
        project_id=test_project.id,
        rule_type="EXACT_DOMAIN",
        target_type="IN_SCOPE",
        pattern="in-scope.lab",
        protocol="http",
    )
    db_session.add(rule)
    await db_session.commit()

    visited = []

    def handler(request: httpx.Request) -> httpx.Response:
        visited.append(str(request.url))
        if str(request.url) == "http://in-scope.lab/start":
            return httpx.Response(302, headers={"Location": "http://evil-external.example/steal?token=secret123"})
        return httpx.Response(200, text="SHOULD NOT REACH")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        resp, note = await safe_request(
            client=client,
            method="GET",
            url="http://in-scope.lab/start",
            project=test_project,
            rules=[rule],
            session=db_session,
            follow_redirects=True,
            resolve_dns=False,
        )
        assert resp.status_code == 302
        assert note is not None and "out of scope" in note.lower()
        assert visited == ["http://in-scope.lab/start"]
        assert hasattr(resp, "redirect_chain")
        assert getattr(resp, "final_url") == "http://in-scope.lab/start"


@pytest.mark.asyncio
async def test_stored_redirect_chain_and_location_urls_redacted(client, admin_token, test_project, db_session):
    """G8: Stored redirect_chain, original_request_url, final_destination_url, and Location URLs pass through redactor."""
    headers = {"Authorization": f"Bearer {admin_token}"}
    payload = {
        "title": "Open Redirect with Token in Query",
        "description": "Redirect leaks token in query string",
        "severity": "Medium",
        "cwe_id": "CWE-601",
        "raw_request": "GET /redir?token=SECRET_QUERY_TOKEN_111 HTTP/1.1\r\nHost: in-scope.lab\r\n\r\n",
        "raw_response": "HTTP/1.1 302 Found\r\nLocation: http://in-scope.lab/cb?access_token=SECRET_LOC_TOKEN_222&api_key=SECRET_KEY_333\r\n\r\n",
        "original_request_url": "http://in-scope.lab/redir?token=SECRET_QUERY_TOKEN_111",
        "redirect_chain": [
            {
                "hop": 1,
                "status_code": 302,
                "url": "http://in-scope.lab/redir?token=SECRET_QUERY_TOKEN_111",
                "location": "http://in-scope.lab/cb?access_token=SECRET_LOC_TOKEN_222&api_key=SECRET_KEY_333",
                "next_url": "http://in-scope.lab/cb?access_token=SECRET_LOC_TOKEN_222&api_key=SECRET_KEY_333",
            }
        ],
        "expected_status_code": 302,
        "final_destination_url": "http://in-scope.lab/cb?access_token=SECRET_LOC_TOKEN_222&api_key=SECRET_KEY_333",
    }
    resp = await client.post(f"/api/v1/projects/{test_project.id}/findings", json=payload, headers=headers)
    assert resp.status_code == 201
    fid = uuid.UUID(resp.json()["id"])

    ev = (await db_session.execute(select(FindingEvidence).where(FindingEvidence.finding_id == fid))).scalar_one()
    serialized = f"{ev.original_request_url} {ev.final_destination_url} {ev.redirect_chain}"
    assert "SECRET_QUERY_TOKEN_111" not in serialized
    assert "SECRET_LOC_TOKEN_222" not in serialized
    assert "SECRET_KEY_333" not in serialized
    assert "[REDACTED]" in (ev.original_request_url or "")
    assert "[REDACTED]" in (ev.final_destination_url or "")
    assert "[REDACTED]" in str(ev.redirect_chain)


@pytest.mark.asyncio
async def test_retest_replay_never_rewrites_target(db_session, test_project):
    """G8: Empirical retest replay always targets original_request_url, never rewriting to redirect destination."""
    from database.models.scope import ScopeRule
    from packages.schemas.finding import FindingRetestRequest

    rule = ScopeRule(
        project_id=test_project.id,
        rule_type="EXACT_DOMAIN",
        target_type="IN_SCOPE",
        pattern="in-scope.lab",
        protocol="http",
    )
    db_session.add(rule)

    finding = Finding(
        project_id=test_project.id,
        title="Redirect Target Replay Check",
        description="Check replay target",
        severity="Low",
        cwe_id="CWE-693",
        status="Confirmed",
        detection_source="manual",
    )
    db_session.add(finding)
    await db_session.flush()

    ev = FindingEvidence(
        finding_id=finding.id,
        raw_request="GET /start HTTP/1.1\r\nHost: in-scope.lab\r\n\r\n",
        raw_response="HTTP/1.1 302 Found\r\nLocation: http://in-scope.lab/login\r\n\r\n",
        reproduction_curl="curl -i -s 'http://in-scope.lab/start'",
        request_hash_sha256="h1",
        response_hash_sha256="h2",
        original_request_url="http://in-scope.lab/start",
        redirect_chain=[{"status_code": 302, "url": "http://in-scope.lab/start", "location": "http://in-scope.lab/login"}],
        expected_status_code=200,
        final_destination_url="http://in-scope.lab/login",
    )
    db_session.add(ev)
    await db_session.commit()

    requested_urls = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        if str(request.url) == "http://in-scope.lab/start":
            return httpx.Response(302, headers={"Location": "http://in-scope.lab/login"})
        return httpx.Response(200, text="Login page")

    svc = FindingService(db_session, http_transport=httpx.MockTransport(handler))
    await svc.retest_finding(finding.id, test_project.id, FindingRetestRequest())
    assert requested_urls[0] == "http://in-scope.lab/start"
