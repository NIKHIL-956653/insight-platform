"""Data keys for sealed audit fields (INS-13).

One key per (workspace, subject). Deleting a row is the erasure: every
sealed field written under it becomes unreadable, permanently, while the
audit rows and their hash chain stay intact.

Only the owner role may DELETE here - the audit role can mint keys
(INSERT) and read them (SELECT) but cannot shred. Shredding is a privileged,
audited operation, not something a compromised request path can do.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, LargeBinary, String, UniqueConstraint, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column

from insight.db.base import Base, UUIDPrimaryKeyMixin


class AuditKey(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "audit_keys"

    workspace_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)

    # Opaque to this table. A user id, a document id, a hashed email -
    # whatever an erasure request will name. Never plaintext PII.
    subject: Mapped[str] = mapped_column(String(128), nullable=False)

    # The data key, AES-GCM under the master key, bound to this row's id.
    wrapped: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (UniqueConstraint("workspace_id", "subject", name="uq_audit_keys_subject"),)
