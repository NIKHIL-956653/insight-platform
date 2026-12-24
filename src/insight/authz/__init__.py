"""Authorization (INS-10): SpiceDB schema, client, membership sync, guards."""

from insight.authz.backend import (
    Authorizer,
    AuthzUnavailableError,
    InMemoryAuthorizer,
    SpiceDBAuthorizer,
)
from insight.authz.schema import load_schema
from insight.authz.sync import remove_membership, sync_membership
from insight.authz.types import (
    DocumentPermission,
    MeetingPermission,
    Resource,
    Tuple,
    WorkspacePermission,
)

__all__ = [
    "Authorizer",
    "AuthzUnavailableError",
    "DocumentPermission",
    "InMemoryAuthorizer",
    "MeetingPermission",
    "Resource",
    "SpiceDBAuthorizer",
    "Tuple",
    "WorkspacePermission",
    "load_schema",
    "remove_membership",
    "sync_membership",
]
