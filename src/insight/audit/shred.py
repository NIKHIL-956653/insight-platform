"""Crypto-shredding (INS-13).

Deleting the data key for (workspace, subject) makes every sealed field
written under it unreadable - permanently, with no ciphertext changed and
the chain intact. It is the erasure mechanism for "forget everything about
X" requests against an append-only log.

It runs as the OWNER role: the only one with DELETE on audit_keys. It is
itself audited - the shred event records the key id and the subject hash,
never the subject - so the act of forgetting is on the record, and the
thing forgotten is not.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from insight.audit.writer import AuditWriter
from insight.logging import get_logger
from insight.models import AuditEvent, AuditKey

log = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class ShredResult:
    key_id: uuid.UUID | None
    events_affected: int


async def shred_subject(
    owner_session: AsyncSession,
    writer: AuditWriter,
    *,
    workspace_id: uuid.UUID,
    subject: str,
    actor_user_id: uuid.UUID | None,
    reason: str,
) -> ShredResult:
    """Delete the key; count the events that just became unreadable; record it.

    Idempotent: shredding a subject with no key records nothing and
    returns (None, 0).
    """
    key_id = await owner_session.scalar(
        select(AuditKey.id).where(
            AuditKey.workspace_id == workspace_id, AuditKey.subject == subject
        )
    )
    if key_id is None:
        return ShredResult(None, 0)

    affected = await owner_session.scalar(
        select(func.count()).select_from(AuditEvent).where(AuditEvent.key_id == key_id)
    )
    await owner_session.execute(delete(AuditKey).where(AuditKey.id == key_id))
    await owner_session.flush()

    await writer.record(
        action="audit.key_shredded",
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        target_type="audit_key",
        target_id=str(key_id),
        payload={
            "subject_sha256": hashlib.sha256(subject.encode()).hexdigest(),
            "events_affected": int(affected or 0),
            "reason": reason,
        },
    )
    log.warning(
        "audit.key_shredded",
        workspace_id=str(workspace_id),
        key_id=str(key_id),
        events_affected=int(affected or 0),
    )
    return ShredResult(key_id, int(affected or 0))
