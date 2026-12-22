"""Tenant context for row-level security.

How isolation works
-------------------
Every tenant-scoped table has an RLS policy that compares its workspace_id
to a Postgres session variable, `app.workspace_id`. The variable is set with
SET LOCAL at the start of a request's transaction and vanishes when the
transaction ends, so a pooled connection never carries one request's tenant
into the next.

The policy reads the variable with `current_setting('app.workspace_id', true)`.
The `true` means "missing is NULL, not an error" - and a NULL on either side
of `=` is never true. So a query with NO tenant set matches NO rows. That is
the property gate 1 is built on: forgetting to set the tenant fails closed,
it does not leak.

Why not WHERE workspace_id = :x in every query
----------------------------------------------
Because someone will forget one. RLS is enforced by Postgres on every query
against the table, including raw SQL, including the query a future engineer
writes at 2am. Isolation that depends on remembering is not isolation.

The precondition
----------------
Postgres skips RLS for a table's OWNER. Requests therefore run as a separate
role (`insight_app`) that has DML rights but owns nothing. See
db/session.create_app_engine and infra/postgres/init/00-init.sh.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from insight.api.deps import CurrentUser, SessionDep
from insight.models import Membership, Workspace, WorkspaceRole

WORKSPACE_HEADER = "X-Workspace-Id"

# The GUC name. Dotted so it cannot collide with a built-in setting.
TENANT_SETTING = "app.workspace_id"


@dataclass(frozen=True, slots=True)
class TenantContext:
    """The resolved tenant for one request."""

    workspace_id: uuid.UUID
    user_id: uuid.UUID
    role: WorkspaceRole


async def set_tenant(session: AsyncSession, workspace_id: uuid.UUID) -> None:
    """Bind the session's current transaction to one workspace.

    SET LOCAL, not SET: the binding dies with the transaction, so a pooled
    connection returned to the pool is clean. A plain SET would survive and
    the next request on that connection would inherit a tenant it never
    asked for.

    The value is passed as a bound parameter through set_config, never
    interpolated into the SQL string.
    """
    await session.execute(
        text("SELECT set_config(:name, :value, true)"),
        {"name": TENANT_SETTING, "value": str(workspace_id)},
    )


async def current_tenant(session: AsyncSession) -> uuid.UUID | None:
    """What the database currently believes the tenant is, if anything."""
    value = await session.scalar(
        text("SELECT current_setting(:name, true)"), {"name": TENANT_SETTING}
    )
    return uuid.UUID(value) if value else None


async def get_tenant(
    session: SessionDep,
    user: CurrentUser,
    workspace_header: Annotated[str | None, Header(alias=WORKSPACE_HEADER)] = None,
) -> TenantContext:
    """Resolve X-Workspace-Id to a tenant the user belongs to, and bind it.

    Every failure is the same 403. "No such workspace", "you are not a
    member" and "membership revoked" must be indistinguishable: a different
    answer for a real workspace the caller cannot reach would confirm that
    workspace exists.

    Order matters: the membership check runs BEFORE set_tenant, while no
    tenant is bound. It queries memberships by user_id, which the policy
    allows regardless of tenant (a user may always see their own
    memberships - that is how the switcher works).
    """
    if workspace_header is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{WORKSPACE_HEADER} header is required",
        )
    try:
        workspace_id = uuid.UUID(workspace_header)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{WORKSPACE_HEADER} must be a UUID",
        ) from None

    role = await session.scalar(
        select(Membership.role)
        .join(Workspace, Workspace.id == Membership.workspace_id)
        .where(
            Membership.workspace_id == workspace_id,
            Membership.user_id == user.id,
            Workspace.is_active.is_(True),
        )
    )
    if role is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")

    await set_tenant(session, workspace_id)
    return TenantContext(workspace_id=workspace_id, user_id=user.id, role=role)


Tenant = Annotated[TenantContext, Depends(get_tenant)]
