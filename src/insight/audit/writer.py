"""Appending to the chain (INS-11) and sealing fields (INS-13).

`AuditWriter.record` runs on a session from the audit engine - the
INSERT-only role. Inside one transaction it:

1. takes a per-workspace advisory lock, so two concurrent appends to the
   same chain serialise instead of both reading the same head and forking;
2. reads the current head hash (GENESIS for an empty chain);
3. claims the next ``seq``;
4. seals the sensitive fields, if any, under the (workspace, subject) key,
   minting that key if this is the subject's first event;
5. hashes and inserts.

The caller decides what is sensitive by putting it in ``sealed`` rather
than ``payload``. Nothing here inspects content.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from insight.audit.hashing import GENESIS, SYSTEM_WORKSPACE, event_hash
from insight.audit.sealing import generate_key, seal, unseal, unwrap_key, wrap_key
from insight.logging import get_logger
from insight.models import AuditEvent, AuditKey

log = get_logger(__name__)


def chain_lock_key(workspace_id: uuid.UUID) -> int:
    """Stable 64-bit lock id for a workspace's chain."""
    return int.from_bytes(workspace_id.bytes[:8], "big", signed=True)


@dataclass(frozen=True, slots=True)
class Recorded:
    id: uuid.UUID
    seq: int
    hash: str
    key_id: uuid.UUID | None


# A scope yields a session inside a transaction that commits on exit. In
# production that is a fresh session on the audit engine, independent of
# the request transaction - so a failed login is recorded even though the
# request rolls back. Tests substitute their own.
Scope = Callable[[], AbstractAsyncContextManager[AsyncSession]]


def engine_scope(sessions: async_sessionmaker[AsyncSession]) -> Scope:
    @asynccontextmanager
    async def _scope() -> AsyncIterator[AsyncSession]:
        async with sessions() as session, session.begin():
            yield session

    return _scope


class AuditWriter:
    def __init__(self, scope: Scope, master_key: bytes) -> None:
        self._scope = scope
        self._master = master_key

    @classmethod
    def for_sessions(
        cls, sessions: async_sessionmaker[AsyncSession], master_key: bytes
    ) -> AuditWriter:
        return cls(engine_scope(sessions), master_key)

    async def record(
        self,
        *,
        action: str,
        workspace_id: uuid.UUID | None = None,
        actor_user_id: uuid.UUID | None = None,
        target_type: str | None = None,
        target_id: str | None = None,
        payload: dict[str, Any] | None = None,
        sealed: dict[str, Any] | None = None,
        subject: str | None = None,
    ) -> Recorded:
        """Append one event. ``sealed`` requires ``subject``."""
        if (sealed is None) != (subject is None):
            raise ValueError("sealed fields and subject go together")
        ws = workspace_id or SYSTEM_WORKSPACE
        async with self._scope() as session:
            return await self.append(
                session,
                action=action,
                workspace_id=ws,
                actor_user_id=actor_user_id,
                target_type=target_type,
                target_id=target_id,
                payload=payload or {},
                sealed=sealed,
                subject=subject,
            )

    async def append(
        self,
        session: AsyncSession,
        *,
        action: str,
        workspace_id: uuid.UUID,
        actor_user_id: uuid.UUID | None,
        target_type: str | None,
        target_id: str | None,
        payload: dict[str, Any],
        sealed: dict[str, Any] | None,
        subject: str | None,
    ) -> Recorded:
        """The transactional core; the caller owns the transaction."""
        await session.execute(
            text("SELECT pg_advisory_xact_lock(:k)"), {"k": chain_lock_key(workspace_id)}
        )
        head = await session.scalar(
            select(AuditEvent.hash)
            .where(AuditEvent.workspace_id == workspace_id)
            .order_by(AuditEvent.seq.desc())
            .limit(1)
        )
        prev_hash = head or GENESIS
        seq = await session.scalar(text("SELECT nextval('audit_events_seq_seq')"))
        if seq is None:  # pragma: no cover - nextval always returns
            raise RuntimeError("could not claim an audit sequence number")

        blob: bytes | None = None
        key_id: uuid.UUID | None = None
        if sealed is not None and subject is not None:
            key_id, data_key = await self._key_for(session, workspace_id, subject)
            blob = seal(data_key, sealed, key_id=str(key_id))

        occurred_at = datetime.now(UTC)
        digest = event_hash(
            prev_hash=prev_hash,
            seq=int(seq),
            workspace_id=workspace_id,
            actor_user_id=actor_user_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            occurred_at=occurred_at,
            payload=payload,
            sealed=blob,
            key_id=key_id,
        )
        event = AuditEvent(
            seq=int(seq),
            workspace_id=workspace_id,
            actor_user_id=actor_user_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            occurred_at=occurred_at,
            payload=payload,
            sealed=blob,
            key_id=key_id,
            prev_hash=prev_hash,
            hash=digest,
        )
        session.add(event)
        await session.flush()
        log.info(
            "audit.recorded",
            action=action,
            workspace_id=str(workspace_id),
            seq=int(seq),
            sealed=blob is not None,
        )
        return Recorded(id=event.id, seq=int(seq), hash=digest, key_id=key_id)

    async def _key_for(
        self, session: AsyncSession, workspace_id: uuid.UUID, subject: str
    ) -> tuple[uuid.UUID, bytes]:
        """Return (key_id, data_key), minting the key on first use.

        INSERT ... ON CONFLICT DO NOTHING then SELECT: two writers racing on
        a new subject both end up with the one row that won.
        """
        row = await session.execute(
            select(AuditKey.id, AuditKey.wrapped).where(
                AuditKey.workspace_id == workspace_id, AuditKey.subject == subject
            )
        )
        found = row.first()
        if found is None:
            key_id = uuid.uuid4()
            data_key = generate_key()
            await session.execute(
                pg_insert(AuditKey)
                .values(
                    id=key_id,
                    workspace_id=workspace_id,
                    subject=subject,
                    wrapped=wrap_key(self._master, data_key, key_id=str(key_id)),
                )
                .on_conflict_do_nothing(constraint="uq_audit_keys_subject")
            )
            row = await session.execute(
                select(AuditKey.id, AuditKey.wrapped).where(
                    AuditKey.workspace_id == workspace_id, AuditKey.subject == subject
                )
            )
            found = row.one()
        key_id, wrapped = found
        return key_id, unwrap_key(self._master, wrapped, key_id=str(key_id))

    async def unseal(self, session: AsyncSession, event: AuditEvent) -> dict[str, Any] | None:
        """Plaintext of an event's sealed fields, or None if the key is gone."""
        if event.sealed is None or event.key_id is None:
            return None
        wrapped = await session.scalar(select(AuditKey.wrapped).where(AuditKey.id == event.key_id))
        if wrapped is None:
            return None  # shredded
        data_key = unwrap_key(self._master, wrapped, key_id=str(event.key_id))
        return unseal(data_key, event.sealed, key_id=str(event.key_id))

    async def count(self, session: AsyncSession, workspace_id: uuid.UUID) -> int:
        n = await session.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(AuditEvent.workspace_id == workspace_id)
        )
        return int(n or 0)
