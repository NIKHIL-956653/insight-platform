"""Workspace - the tenant boundary.

Every row of client data in the platform hangs off a workspace, and
PostgreSQL RLS (INS-8) enforces that boundary at the database layer rather
than in application code.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from sqlalchemy import Boolean, CheckConstraint, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from insight.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from insight.models.membership import Membership


class Workspace(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "workspaces"

    name: Mapped[str] = mapped_column(String(200), nullable=False)

    # URL-safe identifier. Lowercase is enforced by the database rather than
    # trusted from application code, so a direct SQL insert cannot create a
    # workspace that the slug lookup will never find.
    slug: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)

    # Soft deactivation. Workspaces are never hard-deleted: the audit chain
    # has a seven-year retention obligation and a cascade delete would
    # destroy records the client is required to keep.
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")

    memberships: Mapped[list[Membership]] = relationship(
        back_populates="workspace",
        cascade="all, delete-orphan",
        lazy="raise",
    )

    __table_args__ = (
        CheckConstraint("slug = lower(slug)", name="slug_is_lowercase"),
        CheckConstraint("length(trim(name)) > 0", name="name_not_blank"),
    )
