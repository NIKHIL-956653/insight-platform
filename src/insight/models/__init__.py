"""ORM models.

Importing this package registers every model on Base.metadata. Alembic's
env.py imports it for exactly that reason - a model missing from here is
invisible to autogenerate, which will then propose dropping its table.
"""

from insight.models.audit_event import AuditEvent
from insight.models.audit_key import AuditKey
from insight.models.membership import Membership, WorkspaceRole
from insight.models.refresh_token import RefreshToken
from insight.models.user import User
from insight.models.workspace import Workspace

__all__ = [
    "AuditEvent",
    "AuditKey",
    "Membership",
    "RefreshToken",
    "User",
    "Workspace",
    "WorkspaceRole",
]
