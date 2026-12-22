"""Authentication endpoints."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

from fastapi import APIRouter, status
from sqlalchemy import func, select

from insight.api.deps import (
    CREDENTIALS_EXCEPTION,
    AuditDep,
    AuthSessionDep,
    CurrentUser,
    SessionDep,
    SettingsDep,
)
from insight.auth.password import hash_password, needs_rehash, verify_dummy, verify_password
from insight.auth.refresh import (
    FamilyRevokedError,
    RefreshError,
    issue_refresh_token,
    revoke_by_token,
    rotate_refresh_token,
)
from insight.auth.tokens import create_access_token
from insight.logging import get_logger
from insight.models import Membership, User, Workspace
from insight.schemas.auth import (
    CurrentUserResponse,
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    TokenResponse,
    WorkspaceSummary,
)

log = get_logger(__name__)

router = APIRouter(prefix="/v1/auth", tags=["auth"])


def _seconds_until(moment: datetime, now: datetime) -> int:
    return max(0, int((moment - now).total_seconds()))


async def _login_rejected(audit: AuditDep, *, email: str, user: User | None, reason: str) -> None:
    """Audit a failed sign-in without putting the email on the permanent record.

    The address is sealed under a key for the hashed address, so a later
    erasure request for that person can shred it; the chain keeps the fact
    that *an* attempt happened and why it failed.
    """
    await audit.record(
        action="auth.login_rejected",
        actor_user_id=user.id if user else None,
        target_type="user" if user else None,
        target_id=str(user.id) if user else None,
        payload={"reason": reason},
        sealed={"email": email},
        subject="email:" + hashlib.sha256(email.lower().encode()).hexdigest(),
    )


@router.post(
    "/login",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Exchange email and password for an access and refresh token",
)
async def login(
    payload: LoginRequest,
    # Owner session: no user is bound yet, so the RLS-governed app role
    # could not even find the account. Same for refresh and logout.
    session: AuthSessionDep,
    settings: SettingsDep,
    audit: AuditDep,
) -> TokenResponse:
    """Authenticate and start a session.

    Every failure path returns the same 401. "No such account", "wrong
    password" and "deactivated" are indistinguishable to the caller, and
    the no-such-account path still burns an Argon2 verification so the
    response time does not leak which emails are registered.
    """
    now = datetime.now(UTC)
    user = await session.scalar(select(User).where(func.lower(User.email) == payload.email))

    if user is None:
        verify_dummy()
        log.info("login rejected", reason="no_such_user")
        await _login_rejected(audit, email=payload.email, user=None, reason="no_such_user")
        raise CREDENTIALS_EXCEPTION

    if not verify_password(payload.password, user.password_hash):
        log.info("login rejected", reason="bad_password", user_id=str(user.id))
        await _login_rejected(audit, email=payload.email, user=user, reason="bad_password")
        raise CREDENTIALS_EXCEPTION

    if not user.is_active:
        log.info("login rejected", reason="inactive", user_id=str(user.id))
        await _login_rejected(audit, email=payload.email, user=user, reason="inactive")
        raise CREDENTIALS_EXCEPTION

    # Sign-in is the only moment the plaintext exists, so it is the only
    # moment a weaker hash can be upgraded.
    if user.password_hash is not None and needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)
        log.info("password hash upgraded", user_id=str(user.id))

    user.last_login_at = now

    # A new sign-in is a new token family; other devices keep theirs.
    refresh = await issue_refresh_token(session, user_id=user.id, settings=settings, now=now)

    log.info("login accepted", user_id=str(user.id), family_id=str(refresh.family_id))
    await audit.record(
        action="auth.login",
        actor_user_id=user.id,
        target_type="user",
        target_id=str(user.id),
        payload={"family_id": str(refresh.family_id)},
    )
    return TokenResponse(
        access_token=create_access_token(user.id, settings, now=now),
        expires_in=settings.access_token_ttl_seconds,
        refresh_token=refresh.token,
        refresh_expires_in=_seconds_until(refresh.expires_at, now),
    )


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Exchange a refresh token for a new access and refresh token",
)
async def refresh(
    payload: RefreshRequest,
    session: AuthSessionDep,
    settings: SettingsDep,
    audit: AuditDep,
) -> TokenResponse:
    """Rotate: the presented token is burned and its successor returned.

    Unknown, expired, revoked and reused tokens all get the same 401.
    """
    now = datetime.now(UTC)
    try:
        result = await rotate_refresh_token(session, payload.refresh_token, settings, now=now)
    except FamilyRevokedError as exc:
        # The revocation is the whole point of catching this. get_session
        # rolls back on any exception, so commit explicitly before failing
        # the request - otherwise the rejection that caught a stolen session
        # would also un-revoke it.
        await session.commit()
        log.warning(
            "refresh family revoked",
            reason=exc.reason,
            family_id=str(exc.family_id),
        )
        await audit.record(
            action="auth.refresh_family_revoked",
            target_type="refresh_family",
            target_id=str(exc.family_id),
            payload={"reason": exc.reason},
        )
        raise CREDENTIALS_EXCEPTION from None
    except RefreshError as exc:
        log.info("refresh rejected", reason=str(exc))
        raise CREDENTIALS_EXCEPTION from None

    return TokenResponse(
        access_token=create_access_token(result.user_id, settings, now=now),
        expires_in=settings.access_token_ttl_seconds,
        refresh_token=result.refresh.token,
        refresh_expires_in=_seconds_until(result.refresh.expires_at, now),
    )


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="End the session a refresh token belongs to",
)
async def logout(payload: LogoutRequest, session: AuthSessionDep, audit: AuditDep) -> None:
    """Revoke the session. Always 204.

    An unknown or already-revoked token gets the same answer as a live one,
    so the endpoint cannot be used to test which tokens are valid.

    The access token in hand stays valid until it expires - it is stateless.
    That window is the access TTL, which is why that TTL is short.
    """
    revoked = await revoke_by_token(session, payload.refresh_token)
    log.info("logout", matched=revoked)
    if revoked:
        await audit.record(action="auth.logout", payload={})


@router.get(
    "/me",
    response_model=CurrentUserResponse,
    summary="The signed-in user and the workspaces they can reach",
)
async def me(user: CurrentUser, session: SessionDep) -> CurrentUserResponse:
    """Identity plus workspace list - what the portal needs to render its
    switcher in one call.

    Queried explicitly rather than through the relationship: every
    relationship is lazy='raise', and a projection avoids loading whole
    Workspace rows to show four fields.
    """
    rows = await session.execute(
        select(Workspace.id, Workspace.name, Workspace.slug, Membership.role)
        .join(Membership, Membership.workspace_id == Workspace.id)
        .where(Membership.user_id == user.id, Workspace.is_active.is_(True))
        .order_by(Workspace.name)
    )

    return CurrentUserResponse(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        workspaces=[WorkspaceSummary(id=r.id, name=r.name, slug=r.slug, role=r.role) for r in rows],
    )
