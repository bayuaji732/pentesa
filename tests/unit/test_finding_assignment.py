"""Regression tests for DEFECT-LIFE-01: finding assignment, project membership validation, and audit logging."""

import pytest
import uuid
from sqlalchemy import select

from database.models.finding import Finding
from database.models.project import ProjectMember
from database.models.user import User
from database.models.audit import AuditLog
from packages.common.security import hash_password


@pytest.mark.asyncio
async def test_assign_finding_as_lead_success(client, admin_token, test_project, tester_user, db_session):
    """Project Lead or Admin can assign a finding to a valid project member with audit event."""
    headers = {"Authorization": f"Bearer {admin_token}"}

    # Add tester_user as a member of test_project
    member = ProjectMember(
        project_id=test_project.id,
        user_id=tester_user.id,
        role="TESTER"
    )
    db_session.add(member)

    # Create a finding in test_project
    finding = Finding(
        project_id=test_project.id,
        title="CSRF Token Missing",
        description="CSRF vulnerability on state-changing endpoint",
        severity="Medium",
        status="Detected",
        detection_source="manual",
    )
    db_session.add(finding)
    await db_session.commit()
    await db_session.refresh(finding)

    # Assign finding to tester_user
    resp = await client.patch(
        f"/api/v1/projects/{test_project.id}/findings/{finding.id}/assign",
        json={"assigned_to": str(tester_user.id)},
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["assigned_to"] == str(tester_user.id)

    # Verify database state
    await db_session.refresh(finding)
    assert finding.assigned_to == tester_user.id

    # Verify audit log
    stmt = (
        select(AuditLog)
        .where(
            AuditLog.resource_id == str(finding.id),
            AuditLog.action == "FINDING_ASSIGNED"
        )
    )
    audit = (await db_session.execute(stmt)).scalar_one_or_none()
    assert audit is not None
    assert audit.details.get("assigned_user_id") == str(tester_user.id)
    assert audit.details.get("assigned_user_email") == tester_user.email


@pytest.mark.asyncio
async def test_unassign_finding(client, admin_token, test_project, tester_user, db_session):
    """Assignee can be cleared by passing assigned_to=None, recording FINDING_UNASSIGNED audit event."""
    headers = {"Authorization": f"Bearer {admin_token}"}

    member = ProjectMember(project_id=test_project.id, user_id=tester_user.id, role="TESTER")
    db_session.add(member)

    finding = Finding(
        project_id=test_project.id,
        title="Unassigned Test Finding",
        description="Testing unassignment",
        severity="Low",
        status="Detected",
        detection_source="manual",
        assigned_to=tester_user.id,
    )
    db_session.add(finding)
    await db_session.commit()

    # Unassign
    resp = await client.patch(
        f"/api/v1/projects/{test_project.id}/findings/{finding.id}/assign",
        json={"assigned_to": None},
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["assigned_to"] is None

    await db_session.refresh(finding)
    assert finding.assigned_to is None

    # Verify audit log
    stmt = (
        select(AuditLog)
        .where(
            AuditLog.resource_id == str(finding.id),
            AuditLog.action == "FINDING_UNASSIGNED"
        )
    )
    audit = (await db_session.execute(stmt)).scalar_one_or_none()
    assert audit is not None


@pytest.mark.asyncio
async def test_assign_non_member_rejected(client, admin_token, test_project, db_session):
    """Assigning to a user who is not a member of the project returns 400 Bad Request."""
    headers = {"Authorization": f"Bearer {admin_token}"}

    # User exists but is NOT a member of test_project
    outsider = User(
        id=uuid.uuid4(),
        email="outsider@external.lab",
        password_hash=hash_password("Pass123!"),
        full_name="Outsider User",
        role="TESTER",
        is_active=True
    )
    finding = Finding(
        project_id=test_project.id,
        title="Restricted Finding",
        description="Finding for membership validation",
        severity="High",
        status="Detected",
        detection_source="manual",
    )
    db_session.add_all([outsider, finding])
    await db_session.commit()

    resp = await client.patch(
        f"/api/v1/projects/{test_project.id}/findings/{finding.id}/assign",
        json={"assigned_to": str(outsider.id)},
        headers=headers,
    )
    assert resp.status_code == 400
    assert "not a member" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_assign_rbac_denial(client, tester_token, test_project, db_session):
    """TESTER or VIEWER role is denied with 403 Forbidden when attempting to assign a finding."""
    headers = {"Authorization": f"Bearer {tester_token}"}

    finding = Finding(
        project_id=test_project.id,
        title="RBAC Finding",
        description="Finding for RBAC check",
        severity="Low",
        status="Detected",
        detection_source="manual",
    )
    db_session.add(finding)
    await db_session.commit()

    resp = await client.patch(
        f"/api/v1/projects/{test_project.id}/findings/{finding.id}/assign",
        json={"assigned_to": str(uuid.uuid4())},
        headers=headers,
    )
    assert resp.status_code == 403
