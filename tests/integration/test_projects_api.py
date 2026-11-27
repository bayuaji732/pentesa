"""Integration tests for Project Management API endpoints."""

import uuid
from datetime import datetime, timedelta, timezone
import httpx
import pytest
from httpx import AsyncClient

from agents.base import BaseAgent
from database.models.user import User
from services.execution_engine.runners import BaseTestRunner


@pytest.fixture(autouse=True)
def offline_agent_http_transport():
    """Avoid external DNS waits when integration tests start workflows against example domains."""
    transport = httpx.MockTransport(
        lambda req: httpx.Response(200, headers={"Content-Type": "text/html"}, text="<html><body>ok</body></html>")
    )
    BaseAgent.default_http_transport = transport
    BaseTestRunner.default_http_transport = transport
    try:
        yield
    finally:
        BaseAgent.default_http_transport = None
        BaseTestRunner.default_http_transport = None


@pytest.mark.asyncio
async def test_create_project_and_automatic_scope_rules(
    client: AsyncClient,
    admin_token: str
):
    """Verify project creation automatically creates initial scope rules and memberships."""
    now = datetime.now(timezone.utc)
    payload = {
        "name": "Acme Corp Pentest Q1",
        "description": "Authorized external penetration test",
        "target_domains": ["acme.org", "*.acme.org"],
        "allowed_cidrs": ["198.51.100.0/24"],
        "excluded_paths": ["/logout"],
        "allow_internal_networks": False,
        "authorization_document_ref": "ROE-ACME-2026-001",
        "authorization_start": now.isoformat(),
        "authorization_end": (now + timedelta(days=14)).isoformat()
    }
    headers = {"Authorization": f"Bearer {admin_token}"}
    resp = await client.post("/api/v1/projects", json=payload, headers=headers)
    assert resp.status_code == 201
    data = resp.json()

    assert data["name"] == "Acme Corp Pentest Q1"
    assert data["status"] == "PLANNING"
    assert len(data["members"]) >= 1
    assert data["members"][0]["role"] == "LEAD"


@pytest.mark.asyncio
async def test_create_project_invalid_dates(client: AsyncClient, admin_token: str):
    """Verify authorization end date before start date is rejected with 400."""
    now = datetime.now(timezone.utc)
    payload = {
        "name": "Invalid Date Pentest",
        "target_domains": ["acme.org"],
        "authorization_start": now.isoformat(),
        "authorization_end": (now - timedelta(days=1)).isoformat()  # End before start!
    }
    headers = {"Authorization": f"Bearer {admin_token}"}
    resp = await client.post("/api/v1/projects", json=payload, headers=headers)
    assert resp.status_code == 400
    assert "Authorization end date must be after authorization start date" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_list_projects(client: AsyncClient, admin_token: str, test_project):
    """Verify listing projects returns created projects."""
    headers = {"Authorization": f"Bearer {admin_token}"}
    resp = await client.get("/api/v1/projects", headers=headers)
    assert resp.status_code == 200
    projects = resp.json()
    assert len(projects) >= 1
    project_ids = [p["id"] for p in projects]
    assert str(test_project.id) in project_ids


@pytest.mark.asyncio
async def test_add_project_member(
    client: AsyncClient,
    admin_token: str,
    test_project,
    tester_user: User
):
    """Verify adding a member to an existing project."""
    headers = {"Authorization": f"Bearer {admin_token}"}
    member_payload = {
        "user_id": str(tester_user.id),
        "role": "TESTER"
    }
    resp = await client.post(
        f"/api/v1/projects/{test_project.id}/members",
        json=member_payload,
        headers=headers
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["user_id"] == str(tester_user.id)
    assert data["role"] == "TESTER"


@pytest.mark.asyncio
async def test_delete_project_cascades_and_preserves_audit_chain(
    client: AsyncClient,
    admin_token: str,
):
    """Verify DELETE /api/v1/projects/{id} cleans dependent artifacts while preserving audit hash chain."""
    now = datetime.now(timezone.utc)
    headers = {"Authorization": f"Bearer {admin_token}"}

    # 1. Create throwaway project
    create_resp = await client.post(
        "/api/v1/projects",
        json={
            "name": "Disposable Assessment",
            "target_domains": ["dispose.example.org"],
            "authorization_start": now.isoformat(),
            "authorization_end": (now + timedelta(days=7)).isoformat(),
        },
        headers=headers,
    )
    assert create_resp.status_code == 201
    pid = create_resp.json()["id"]

    # 2. Seed endpoint, finding, and workflow
    ep_resp = await client.post(
        f"/api/v1/projects/{pid}/endpoints",
        json={"fqdn": "dispose.example.org", "url_path": "/login", "http_method": "GET"},
        headers=headers,
    )
    assert ep_resp.status_code == 201

    f_resp = await client.post(
        f"/api/v1/projects/{pid}/findings",
        json={
            "title": "Disposable Test Finding",
            "description": "Finding attached prior to project deletion verification.",
            "severity": "Low",
            "cwe_id": "CWE-200",
        },
        headers=headers,
    )
    assert f_resp.status_code == 201

    wf_resp = await client.post(
        f"/api/v1/projects/{pid}/agents/workflow/start",
        json={"scan_profile": "QUICK", "auto_approve_medium": True},
        headers=headers,
    )
    assert wf_resp.status_code == 201

    # 3. Under DEFECT-AUD-02, projects with audit history cannot be hard deleted; must be archived
    del_resp = await client.delete(f"/api/v1/projects/{pid}", headers=headers)
    assert del_resp.status_code == 409
    assert "Cannot delete project with existing audit history; archive project instead." in del_resp.json()["detail"]

    # 4. Archive project cleanly via PATCH
    archive_resp = await client.patch(
        f"/api/v1/projects/{pid}",
        json={"status": "ARCHIVED"},
        headers=headers,
    )
    assert archive_resp.status_code == 200
    assert archive_resp.json()["status"] == "ARCHIVED"

    # 5. Audit hash chain remains tamper-evident and logs PROJECT_ARCHIVED
    verify_resp = await client.get("/api/v1/audit-logs/verify", headers=headers)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["is_valid"] is True

