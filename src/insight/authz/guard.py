"""FastAPI guards (INS-10).

``require_workspace(permission)`` builds a dependency that asks the
authorizer whether the current user holds ``permission`` on the request's
workspace. Three outcomes, deliberately distinct:

* allowed  -> the route runs
* denied   -> 403, with no detail about why
* unknown  -> 503, because the authorizer could not be reached. Never 200.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status

from insight.authz.backend import Authorizer, AuthzUnavailableError
from insight.authz.types import Permission, Resource, WorkspacePermission
from insight.db.tenancy import Tenant, TenantContext
from insight.logging import get_logger

log = get_logger(__name__)


def get_authorizer(request: Request) -> Authorizer:
    authz: Authorizer | None = getattr(request.app.state, "authz", None)
    if authz is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Authorization unavailable"
        )
    return authz


AuthzDep = Annotated[Authorizer, Depends(get_authorizer)]


async def check_or_raise(
    authz: Authorizer, *, subject: Resource, permission: Permission, resource: Resource
) -> None:
    try:
        allowed = await authz.check(subject, permission, resource)
    except AuthzUnavailableError as exc:
        log.error("authz.unavailable", error=str(exc))
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Authorization unavailable"
        ) from None
    if not allowed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")


def require_workspace(
    permission: WorkspacePermission,
) -> Callable[[TenantContext, Authorizer], Awaitable[TenantContext]]:
    async def _dep(tenant: Tenant, authz: AuthzDep) -> TenantContext:
        await check_or_raise(
            authz,
            subject=Resource.user(tenant.user_id),
            permission=permission,
            resource=Resource.workspace(tenant.workspace_id),
        )
        return tenant

    return _dep
