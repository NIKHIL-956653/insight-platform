"""Keeping SpiceDB in step with Postgres (INS-10).

Postgres is the source of truth for *who is a member*; SpiceDB answers
*what may they do*. The two are joined here: every membership change writes
or removes the matching workspace relation. Resource-level grants (share a
document, invite to a meeting) are written by the modules that own those
resources, through the same functions.

Semantics: a user holds exactly ONE workspace relation. Changing role
deletes the old one, so a demoted owner does not keep owner rights.
"""

from __future__ import annotations

import uuid

from insight.authz.backend import Authorizer
from insight.authz.types import (
    DocumentRelation,
    MeetingRelation,
    Resource,
    Tuple,
    WorkspaceRelation,
)
from insight.models import WorkspaceRole

ROLE_TO_RELATION: dict[WorkspaceRole, WorkspaceRelation] = {
    WorkspaceRole.OWNER: WorkspaceRelation.OWNER,
    WorkspaceRole.ADMIN: WorkspaceRelation.ADMIN,
    WorkspaceRole.MEMBER: WorkspaceRelation.MEMBER,
    WorkspaceRole.VIEWER: WorkspaceRelation.MEMBER,
}


def membership_tuples(
    workspace_id: uuid.UUID, user_id: uuid.UUID
) -> dict[WorkspaceRelation, Tuple]:
    ws = Resource.workspace(workspace_id)
    return {rel: Tuple.user(ws, rel, user_id) for rel in WorkspaceRelation}


async def sync_membership(
    authz: Authorizer, *, workspace_id: uuid.UUID, user_id: uuid.UUID, role: WorkspaceRole
) -> None:
    """Make SpiceDB say exactly ``role`` for this user in this workspace."""
    all_rels = membership_tuples(workspace_id, user_id)
    keep = ROLE_TO_RELATION[role]
    await authz.delete(t for rel, t in all_rels.items() if rel != keep)
    await authz.write([all_rels[keep]])


async def remove_membership(
    authz: Authorizer, *, workspace_id: uuid.UUID, user_id: uuid.UUID
) -> None:
    await authz.delete(membership_tuples(workspace_id, user_id).values())


# -- resource ownership and grants -------------------------------------------


def document_in_workspace(document_id: uuid.UUID, workspace_id: uuid.UUID) -> Tuple:
    return Tuple(
        Resource.document(document_id),
        DocumentRelation.WORKSPACE,
        Resource.workspace(workspace_id),
    )


def meeting_in_workspace(meeting_id: uuid.UUID, workspace_id: uuid.UUID) -> Tuple:
    return Tuple(
        Resource.meeting(meeting_id), MeetingRelation.WORKSPACE, Resource.workspace(workspace_id)
    )


async def share_document(
    authz: Authorizer, *, document_id: uuid.UUID, user_id: uuid.UUID, can_edit: bool
) -> None:
    rel = DocumentRelation.EDITOR if can_edit else DocumentRelation.VIEWER
    await authz.write([Tuple.user(Resource.document(document_id), rel, user_id)])


async def invite_to_meeting(
    authz: Authorizer, *, meeting_id: uuid.UUID, user_id: uuid.UUID, organizer: bool
) -> None:
    rel = MeetingRelation.ORGANIZER if organizer else MeetingRelation.ATTENDEE
    await authz.write([Tuple.user(Resource.meeting(meeting_id), rel, user_id)])
