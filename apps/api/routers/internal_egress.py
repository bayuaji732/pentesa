"""Internal egress proxy audit ingestion endpoint (ADR-011 C7)."""

from __future__ import annotations

import hmac
import os
import uuid
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from apps.api.dependencies import record_audit_log
from database.session import get_db
from packages.common.config import settings

router = APIRouter(tags=["Internal Egress Audit"])


class EgressAuditEventRequest(BaseModel):
    action: str = Field(..., pattern=r"^(EGRESS_DENIED|EGRESS_SUMMARY)$")
    resource_type: str = Field(default="EGRESS_PROXY")
    resource_id: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)


@router.post("/api/v1/internal/egress/audit", status_code=status.HTTP_202_ACCEPTED)
async def ingest_egress_audit(
    payload: EgressAuditEventRequest,
    x_egress_control_secret: Optional[str] = Header(None, alias="X-Egress-Control-Secret"),
    session: AsyncSession = Depends(get_db),
):
    """Ingest EGRESS_DENIED / EGRESS_SUMMARY events from pentesa-egress-proxy into the SHA-256 audit chain."""
    expected = (
        os.getenv("PENTESA_EGRESS_CONTROL_SECRET")
        or getattr(settings, "egress_control_secret", "")
        or settings.secret_key
    )
    if not x_egress_control_secret or not hmac.compare_digest(x_egress_control_secret, expected):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid egress control secret")

    res_uuid: Optional[uuid.UUID] = None
    if payload.resource_id:
        try:
            res_uuid = uuid.UUID(str(payload.resource_id))
        except ValueError:
            res_uuid = None

    await record_audit_log(
        session=session,
        user_id=None,
        action=payload.action,
        resource_type=payload.resource_type,
        resource_id=res_uuid,
        details=payload.details,
    )
    return {"status": "recorded"}
