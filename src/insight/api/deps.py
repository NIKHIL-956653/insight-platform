"""Shared FastAPI dependencies."""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from insight.audit import AuditWriter
from insight.auth.tokens import TokenError, decode_access_token
from insight.config import Settings
from insight.db.session import (
    create_audit_engine,
    create_session_factory,
    get_auth_session,
    get_session,
)
from insight.models import User

USER_SETTING = "app.user_id"

# auto_error=False so a missing header produces our own 401 with a
# WWW-Authenticate challenge, rather than FastAPI's bare 403.
_bearer = HTTPBearer(auto_error=False)

CREDENTIALS_EXCEPTION = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Could not validate credentials",
    headers={"WWW-Authenticate": "Bearer"},
)


def get_app_settings(request: Request) -> Settings:
    """Settings as attached to the app, so tests can inject their own."""
    settings: Settings = request.app.state.settings
    return settings


SettingsDep = Annotated[Settings, Depends(get_app_settings)]


def get_audit_writer(request: Request) -> AuditWriter:
    """The process-wide audit writer (INS-11).

    Built lazily on first use rather than only in lifespan, so an app
    constructed without lifespan (tests, scripts) still audits. Tests that
    need control over the transaction override this dependency.
    """
    writer: AuditWriter | None = getattr(request.app.state, "audit", None)
    if writer is None:
        settings = get_app_settings(request)
        engine = create_audit_engine(settings)
        request.app.state.audit_engine = engine
        writer = AuditWriter.for_sessions(
            create_session_factory(engine), settings.audit_master_key_bytes
        )
        request.app.state.audit = writer
    return writer


AuditDep = Annotated[AuditWriter, Depends(get_audit_writer)]
SessionDep = Annotated[AsyncSession, Depends(get_session)]
AuthSessionDep = Annotated[AsyncSession, Depends(get_auth_session)]


async def get_current_user(
    auth_session: AuthSessionDep,
    session: SessionDep,
    settings: SettingsDep,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> User:
    """Resolve the bearer token to a live, active user, and bind them.

    The lookup runs on the OWNER session: under row-level security the app
    role can see no user until one is bound, and nothing is bound yet.
    Once resolved, app.user_id is bound on the REQUEST session with SET
    LOCAL, which is what lets the own_memberships, own_tokens and
    self_or_coworker policies admit this user's rows for the rest of the
    request.

    Every failure returns the same 401 with the same body. Distinguishing
    "no such user" from "deactivated" from "bad signature" would tell an
    attacker which tokens are worth attacking.
    """
    if credentials is None:
        raise CREDENTIALS_EXCEPTION

    try:
        claims = decode_access_token(credentials.credentials, settings)
    except TokenError:
        raise CREDENTIALS_EXCEPTION from None

    user = await auth_session.scalar(select(User).where(User.id == claims.sub))

    # The token may outlive the account: it is stateless and valid until it
    # expires, so deactivation has to be enforced here on every request.
    if user is None or not user.is_active:
        raise CREDENTIALS_EXCEPTION

    # Bound parameter through set_config - never interpolated. SET LOCAL
    # semantics (third arg true): dies with the transaction, so a pooled
    # connection never carries this user into the next request.
    await session.execute(
        text("SELECT set_config(:name, :value, true)"),
        {"name": USER_SETTING, "value": str(user.id)},
    )
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]
