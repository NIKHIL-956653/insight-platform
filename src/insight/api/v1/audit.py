"""Audit endpoints (INS-12).

Tenant-scoped: the app role's RLS policy on audit_events means a workspace
can only ever page or verify its own chain. The system chain (pre-tenant
events) matches no tenant binding and is reachable only by operators.

Sealed fields are never returned here - only whether they exist and
whether their key still does. Reading them is a privileged, audited path
for R2.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select

from insight.api.deps import SessionDep
from insight.audit import verify_chain
from insight.authz import WorkspacePermission
from insight.authz.guard import require_workspace
from insight.db.tenancy import Tenant, TenantContext
from insight.models import AuditEvent, AuditKey

router = APIRouter(prefix="/v1/audit", tags=["audit"])


class AuditEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    seq: int
    action: str
    actor_user_id: uuid.UUID | None
    target_type: str | None
    target_id: str | None
    occurred_at: datetime
    payload: dict[str, Any]
    has_sealed: bool
    sealed_readable: bool
    prev_hash: str
    hash: str


class AuditPage(BaseModel):
    events: list[AuditEventOut]
    next_after_seq: int | None


class ChainReportOut(BaseModel):
    workspace_id: uuid.UUID
    ok: bool
    checked: int
    head: str | None
    first_bad_seq: int | None
    reason: str | None


@router.get("/events", response_model=AuditPage, summary="Page this workspace's audit chain")
async def list_events(
    tenant: Tenant,
    session: SessionDep,
    after_seq: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
) -> AuditPage:
    rows = (
        await session.execute(
            select(AuditEvent, AuditKey.id.isnot(None))
            .outerjoin(AuditKey, AuditKey.id == AuditEvent.key_id)
            .where(AuditEvent.workspace_id == tenant.workspace_id, AuditEvent.seq > after_seq)
            .order_by(AuditEvent.seq)
            .limit(limit + 1)
        )
    ).all()
    page = rows[:limit]
    events = [
        AuditEventOut(
            id=e.id,
            seq=e.seq,
            action=e.action,
            actor_user_id=e.actor_user_id,
            target_type=e.target_type,
            target_id=e.target_id,
            occurred_at=e.occurred_at,
            payload=e.payload,
            has_sealed=e.sealed is not None,
            sealed_readable=bool(key_present),
            prev_hash=e.prev_hash,
            hash=e.hash,
        )
        for e, key_present in page
    ]
    return AuditPage(
        events=events,
        next_after_seq=page[-1][0].seq if len(rows) > limit else None,
    )


@router.get("/verify", response_model=ChainReportOut, summary="Recompute this workspace's chain")
async def verify(
    tenant: Annotated[TenantContext, Depends(require_workspace(WorkspacePermission.MANAGE))],
    session: SessionDep,
) -> ChainReportOut:
    """Owners and admins - decided by SpiceDB (workspace#manage), not a role column."""
    report = await verify_chain(session, tenant.workspace_id)
    return ChainReportOut(
        workspace_id=report.workspace_id,
        ok=report.ok,
        checked=report.checked,
        head=report.head,
        first_bad_seq=report.first_bad_seq,
        reason=report.reason,
    )
