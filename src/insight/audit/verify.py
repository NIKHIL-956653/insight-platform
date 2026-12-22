"""Chain verification (INS-12, gate 2).

Walks one workspace's chain in ``seq`` order and recomputes every hash
from the stored fields. Three things fail it:

* an edited row - its hash no longer matches its content;
* a deleted row - the next row's ``prev_hash`` names a hash that is gone;
* a reordered or inserted row - ``prev_hash`` does not match the actual
  predecessor.

What does NOT fail it: a shredded data key. The hash covers the sealed
ciphertext, which shredding leaves in place.

Verification is read-only and runs on whichever session the caller has:
the audit role for an operator sweep, the app role (RLS-scoped) for a
tenant checking its own chain through the API.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from insight.audit.hashing import GENESIS, event_hash
from insight.models import AuditEvent


@dataclass(frozen=True, slots=True)
class ChainReport:
    workspace_id: uuid.UUID
    ok: bool
    checked: int
    head: str | None  # hash of the last good event
    first_bad_seq: int | None = None
    reason: str | None = None


async def verify_chain(session: AsyncSession, workspace_id: uuid.UUID) -> ChainReport:
    stmt = (
        select(AuditEvent)
        .where(AuditEvent.workspace_id == workspace_id)
        .order_by(AuditEvent.seq)
        .execution_options(yield_per=500)
    )
    expected_prev = GENESIS
    checked = 0
    last_good: str | None = None
    result = await session.stream_scalars(stmt)
    async for event in result:
        if event.prev_hash != expected_prev:
            return ChainReport(
                workspace_id,
                ok=False,
                checked=checked,
                head=last_good,
                first_bad_seq=event.seq,
                reason="prev_hash does not match the preceding event",
            )
        recomputed = event_hash(
            prev_hash=event.prev_hash,
            seq=event.seq,
            workspace_id=event.workspace_id,
            actor_user_id=event.actor_user_id,
            action=event.action,
            target_type=event.target_type,
            target_id=event.target_id,
            occurred_at=event.occurred_at,
            payload=event.payload,
            sealed=event.sealed,
            key_id=event.key_id,
        )
        if recomputed != event.hash:
            return ChainReport(
                workspace_id,
                ok=False,
                checked=checked,
                head=last_good,
                first_bad_seq=event.seq,
                reason="stored hash does not match the event's content",
            )
        expected_prev = event.hash
        last_good = event.hash
        checked += 1
    return ChainReport(workspace_id, ok=True, checked=checked, head=last_good)
