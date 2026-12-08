"""Refresh tokens: opaque, stateful, rotated on every use, with reuse detection.

The flow
--------
Sign-in starts a *family*. Every refresh burns the presented token and issues
its successor in the same family. A burned token is dead.

If a burned token is ever presented again, two parties held it - the owner
and someone who copied it. There is no way to tell which request was the
thief, so the whole family is revoked and both are signed out. The owner
signs in again; the thief cannot.

Why a compare-and-set
---------------------
The burn is a single conditional UPDATE: "mark used WHERE not yet used". If
two requests race with the same token, exactly one wins the row and the other
sees a used token - which is, correctly, a reuse. A read-then-write would let
both win and fork the family into two live chains.

Known consequence: a browser that fires two refreshes at once with the same
token will sign itself out. The portal must single-flight its refresh calls
(one in-flight refresh promise, shared). Tracked in docs/BACKLOG.md.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, cast

from sqlalchemy import CursorResult, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from insight.config import Settings
from insight.models import RefreshToken, User

# 32 bytes = 256 bits of entropy, 43 characters URL-safe.
_TOKEN_BYTES = 32


class RefreshError(Exception):
    """The refresh token was rejected. Nothing was changed."""


class FamilyRevokedError(RefreshError):
    """Rejected - and the token's whole family was revoked as a consequence.

    The revocation is a write that the caller must commit *even though the
    request fails*. A rollback here would un-revoke a stolen session at the
    exact moment it was caught.
    """

    def __init__(self, reason: Literal["reuse", "inactive_user"], family_id: uuid.UUID) -> None:
        super().__init__(reason)
        self.reason = reason
        self.family_id = family_id


@dataclass(frozen=True, slots=True)
class IssuedRefreshToken:
    """A newly minted token. `token` is the only copy of the plaintext."""

    token: str
    record_id: uuid.UUID
    family_id: uuid.UUID
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class RotationResult:
    user_id: uuid.UUID
    refresh: IssuedRefreshToken


def generate_refresh_token() -> str:
    return secrets.token_urlsafe(_TOKEN_BYTES)


def hash_refresh_token(token: str) -> str:
    """Hex SHA-256. What the database stores and looks up by."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _utcnow() -> datetime:
    return datetime.now(UTC)


async def issue_refresh_token(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    settings: Settings,
    family_id: uuid.UUID | None = None,
    session_expires_at: datetime | None = None,
    now: datetime | None = None,
) -> IssuedRefreshToken:
    """Mint a refresh token and store its hash.

    With no family_id this starts a new session (a sign-in). With one, it
    continues an existing session and inherits its absolute expiry.
    """
    issued_at = now or _utcnow()
    cap = session_expires_at or issued_at + timedelta(seconds=settings.session_absolute_ttl_seconds)
    # Never past the session cap, however often the session refreshes.
    expires_at = min(issued_at + timedelta(seconds=settings.refresh_token_ttl_seconds), cap)

    token = generate_refresh_token()
    record = RefreshToken(
        user_id=user_id,
        family_id=family_id or uuid.uuid4(),
        token_hash=hash_refresh_token(token),
        expires_at=expires_at,
        session_expires_at=cap,
    )
    session.add(record)
    await session.flush()

    return IssuedRefreshToken(
        token=token,
        record_id=record.id,
        family_id=record.family_id,
        expires_at=expires_at,
    )


async def rotate_refresh_token(
    session: AsyncSession,
    token: str,
    settings: Settings,
    *,
    now: datetime | None = None,
) -> RotationResult:
    """Burn the presented token and issue its successor.

    Raises RefreshError if the token is unknown, expired or revoked, and
    FamilyRevokedError if it was reused or its owner has been deactivated.
    """
    at = now or _utcnow()
    token_hash = hash_refresh_token(token)

    # The compare-and-set. Only a live, unused, unexpired token matches, and
    # only one concurrent request can win the row.
    consumed = (
        await session.execute(
            update(RefreshToken)
            .where(
                RefreshToken.token_hash == token_hash,
                RefreshToken.used_at.is_(None),
                RefreshToken.revoked_at.is_(None),
                RefreshToken.expires_at > at,
            )
            .values(used_at=at)
            .returning(
                RefreshToken.id,
                RefreshToken.user_id,
                RefreshToken.family_id,
                RefreshToken.session_expires_at,
            )
            .execution_options(synchronize_session=False)
        )
    ).one_or_none()

    if consumed is None:
        raise await _rejection(session, token_hash, at)

    # A deactivated account must not be able to keep a session alive by
    # refreshing. Access tokens are checked per request already; this closes
    # the other half.
    user = await session.get(User, consumed.user_id)
    if user is None or not user.is_active:
        await revoke_family(session, consumed.family_id, now=at)
        raise FamilyRevokedError("inactive_user", consumed.family_id)

    issued = await issue_refresh_token(
        session,
        user_id=consumed.user_id,
        settings=settings,
        family_id=consumed.family_id,
        session_expires_at=consumed.session_expires_at,
        now=at,
    )

    await session.execute(
        update(RefreshToken)
        .where(RefreshToken.id == consumed.id)
        .values(replaced_by_id=issued.record_id)
        .execution_options(synchronize_session=False)
    )

    return RotationResult(user_id=consumed.user_id, refresh=issued)


async def _rejection(session: AsyncSession, token_hash: str, at: datetime) -> RefreshError:
    """Work out why the compare-and-set matched nothing, acting on reuse."""
    record = await session.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
    if record is None:
        return RefreshError("unknown")
    if record.revoked_at is not None:
        return RefreshError("revoked")
    if record.used_at is not None:
        # Burned, yet presented again while its family is still live.
        await revoke_family(session, record.family_id, now=at)
        return FamilyRevokedError("reuse", record.family_id)
    return RefreshError("expired")


async def revoke_family(
    session: AsyncSession, family_id: uuid.UUID, *, now: datetime | None = None
) -> int:
    """Revoke every live token descended from one sign-in. Returns the count."""
    result = await session.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now or _utcnow())
        .execution_options(synchronize_session=False)
    )
    return cast(CursorResult[Any], result).rowcount


async def revoke_by_token(
    session: AsyncSession, token: str, *, now: datetime | None = None
) -> bool:
    """Logout: revoke the family the presented token belongs to.

    Returns whether anything matched. Callers must not reveal the answer -
    logging out with an unknown token looks exactly like logging out with a
    real one.
    """
    family_id = await session.scalar(
        select(RefreshToken.family_id).where(RefreshToken.token_hash == hash_refresh_token(token))
    )
    if family_id is None:
        return False
    await revoke_family(session, family_id, now=now)
    return True


async def revoke_all_for_user(
    session: AsyncSession, user_id: uuid.UUID, *, now: datetime | None = None
) -> int:
    """Sign a user out everywhere - for password change and deactivation."""
    result = await session.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now or _utcnow())
        .execution_options(synchronize_session=False)
    )
    return cast(CursorResult[Any], result).rowcount
