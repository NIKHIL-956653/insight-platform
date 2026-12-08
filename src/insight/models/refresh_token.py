"""Refresh tokens - opaque, stateful, rotated on every use.

Only a SHA-256 hash of each token is stored. A copy of this table is useless
to an attacker: they would need the plaintext, which exists only in the
client that received it.

SHA-256 rather than Argon2: slow hashing exists to protect low-entropy
secrets a person chose. A refresh token is 256 random bits, so there is
nothing to brute-force, and a fast hash keeps the lookup an index probe.
"""

from __future__ import annotations

# Runtime imports, not TYPE_CHECKING: SQLAlchemy resolves these annotations
# when the class is mapped.
import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from insight.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class RefreshToken(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "refresh_tokens"

    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )

    # Every token descended from one sign-in shares a family. Reuse of any
    # burned token revokes the whole family - that is what logs the thief
    # out along with the owner.
    family_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)

    # Hex SHA-256 of the plaintext. Unique, which also makes it the lookup index.
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)

    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    # Copied unchanged down the family from the original sign-in. A rotated
    # token can never outlive it, however often the session refreshes.
    session_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    # Set when this token is exchanged for its successor. A used token whose
    # family is still live, presented again, is the reuse signal.
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Set on logout and on family revocation.
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # The token this one was exchanged for - the full chain of a session,
    # for forensics after a reuse incident.
    replaced_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("refresh_tokens.id", ondelete="SET NULL"),
        nullable=True,
    )

    __table_args__ = (
        Index("ix_refresh_tokens_family_id", "family_id"),
        Index("ix_refresh_tokens_user_id", "user_id"),
        CheckConstraint("expires_at <= session_expires_at", name="within_session"),
        CheckConstraint("length(token_hash) = 64", name="token_hash_is_sha256_hex"),
    )
