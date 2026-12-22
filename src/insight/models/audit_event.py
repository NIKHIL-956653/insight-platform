"""Hash-chained audit events (INS-11).

Append-only by construction: the role that writes these (insight_audit) has
INSERT and SELECT and nothing else. There is no updated_at because nothing
is ever updated. No foreign keys to workspaces or users: an audit trail must
outlive the things it describes.

`seq` is a global BIGSERIAL - the one place a sequential id is deliberate.
It is internal, never shown to a tenant, and the chain needs a total order.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    Index,
    LargeBinary,
    Sequence,
    String,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from insight.db.base import Base, UUIDPrimaryKeyMixin


class AuditEvent(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "audit_events"

    # Explicit sequence: autoincrement only applies to primary keys, and the
    # writer claims the next value itself (it is part of the hash).
    seq: Mapped[int] = mapped_column(
        BigInteger,
        Sequence("audit_events_seq_seq"),
        nullable=False,
        unique=True,
    )

    # The chain this event belongs to. SYSTEM_WORKSPACE (nil uuid) for
    # pre-tenant events. RLS keys on this column like every tenant table.
    workspace_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)

    action: Mapped[str] = mapped_column(String(64), nullable=False)  # e.g. "auth.login"
    target_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # Set by the writer, not the database: it is part of the hash, so the
    # value that was hashed must be the value that is stored.
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    # Non-sensitive detail, readable forever.
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    # Sensitive detail, AES-GCM under the data key named by key_id. Readable
    # only while that key exists (INS-13). Not a foreign key: shredding
    # deletes the key and must leave this row exactly as it was hashed.
    sealed: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    key_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)

    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)

    __table_args__ = (
        Index("ix_audit_events_workspace_seq", "workspace_id", "seq"),
        CheckConstraint("length(prev_hash) = 64 AND length(hash) = 64", name="hashes_are_sha256"),
        CheckConstraint("(sealed IS NULL) = (key_id IS NULL)", name="sealed_and_key_go_together"),
    )
