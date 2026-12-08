"""Membership - which workspaces a user can reach, and as what.

This is the row RLS keys on. A coarse role lives here for the admin console
(R4); fine-grained document and meeting permissions are SpiceDB's job
(INS-10), not this table's.
"""

from __future__ import annotations

import enum

# Not under TYPE_CHECKING: SQLAlchemy resolves Mapped[uuid.UUID] at runtime,
# and a deferred import makes the annotation unresolvable.
import uuid
from typing import TYPE_CHECKING

from sqlalchemy import Enum, ForeignKey, Index, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from insight.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from insight.models.user import User
    from insight.models.workspace import Workspace


class WorkspaceRole(enum.StrEnum):
    """Coarse workspace-level role.

    Adding a value later needs `ALTER TYPE workspace_role ADD VALUE` in a
    hand-written migration - Alembic's autogenerate will not produce it.
    """

    OWNER = "owner"
    ADMIN = "admin"
    MEMBER = "member"
    VIEWER = "viewer"


class Membership(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "memberships"

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )

    role: Mapped[WorkspaceRole] = mapped_column(
        Enum(
            WorkspaceRole,
            name="workspace_role",
            values_callable=lambda e: [m.value for m in e],
        ),
        nullable=False,
        server_default=WorkspaceRole.MEMBER.value,
    )

    workspace: Mapped[Workspace] = relationship(back_populates="memberships", lazy="raise")
    user: Mapped[User] = relationship(back_populates="memberships", lazy="raise")

    __table_args__ = (
        # Unnamed on purpose: the naming convention generates
        # uq_memberships_workspace_id_user_id. An explicit name would bypass
        # the convention, which is exactly what makes autogenerate noisy.
        UniqueConstraint("workspace_id", "user_id"),
        # The switcher asks "which workspaces is this user in?" on every
        # sign-in. Without this it is a sequential scan of every membership
        # on the platform.
        Index("ix_memberships_user_id", "user_id"),
    )
