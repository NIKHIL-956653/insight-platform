"""User - a person, globally, not per workspace.

One identity spans every workspace that person belongs to. That is what
makes the portal's workspace switcher possible, and it is how enterprise
SSO works: the identity provider asserts one subject, not one per tenant.
Which workspaces they can reach lives on Membership.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, CheckConstraint, DateTime, Index, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from insight.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from insight.models.membership import Membership


class User(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "users"

    # 320 is the maximum length of an RFC 5321 address.
    email: Mapped[str] = mapped_column(String(320), nullable=False)

    # Nullable on purpose: an SSO-provisioned user (R4) has no local
    # password, and a NOT NULL column would force a placeholder hash that
    # someone could eventually authenticate against.
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)

    display_name: Mapped[str] = mapped_column(String(200), nullable=False)

    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")

    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    memberships: Mapped[list[Membership]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="raise",
    )

    __table_args__ = (
        # Case-insensitive uniqueness. A plain unique column would let
        # Alice@acme.com and alice@acme.com both exist, and whichever one
        # signed in second would be a second account for the same person.
        Index("uq_users_email_lower", func.lower(email), unique=True),
        CheckConstraint("email = lower(email)", name="email_is_lowercase"),
        CheckConstraint("position('@' in email) > 1", name="email_has_local_part"),
    )

    @property
    def has_local_password(self) -> bool:
        """False for SSO-only users - they must not reach the password path."""
        return self.password_hash is not None
