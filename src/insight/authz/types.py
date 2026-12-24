"""Vocabulary for authorization checks (INS-10).

Everything the rest of the platform says to the authorizer is spelled with
these - never with raw strings - so a typo is a type error, and so the
in-memory authorizer and SpiceDB are asked exactly the same question.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from enum import StrEnum


class ResourceKind(StrEnum):
    USER = "user"
    WORKSPACE = "workspace"
    DOCUMENT = "document"
    MEETING = "meeting"


class WorkspaceRelation(StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    MEMBER = "member"


class WorkspacePermission(StrEnum):
    VIEW = "view"
    MANAGE = "manage"
    ADMINISTER = "administer"


class DocumentRelation(StrEnum):
    WORKSPACE = "workspace"
    VIEWER = "viewer"
    EDITOR = "editor"


class DocumentPermission(StrEnum):
    VIEW = "view"
    EDIT = "edit"
    SHARE = "share"
    DELETE = "delete"


class MeetingRelation(StrEnum):
    WORKSPACE = "workspace"
    ATTENDEE = "attendee"
    ORGANIZER = "organizer"


class MeetingPermission(StrEnum):
    VIEW = "view"
    MANAGE = "manage"
    SIMULATE = "simulate"


Permission = WorkspacePermission | DocumentPermission | MeetingPermission
Relation = WorkspaceRelation | DocumentRelation | MeetingRelation


@dataclass(frozen=True, slots=True)
class Resource:
    kind: ResourceKind
    id: str

    @classmethod
    def user(cls, user_id: uuid.UUID) -> Resource:
        return cls(ResourceKind.USER, str(user_id))

    @classmethod
    def workspace(cls, workspace_id: uuid.UUID) -> Resource:
        return cls(ResourceKind.WORKSPACE, str(workspace_id))

    @classmethod
    def document(cls, document_id: uuid.UUID) -> Resource:
        return cls(ResourceKind.DOCUMENT, str(document_id))

    @classmethod
    def meeting(cls, meeting_id: uuid.UUID) -> Resource:
        return cls(ResourceKind.MEETING, str(meeting_id))


@dataclass(frozen=True, slots=True)
class Tuple:
    """One relationship: ``resource#relation@subject``.

    Subject is a user id, or another resource (a document's workspace).
    """

    resource: Resource
    relation: Relation
    subject: Resource

    @classmethod
    def user(cls, resource: Resource, relation: Relation, user_id: uuid.UUID) -> Tuple:
        return cls(resource, relation, Resource.user(user_id))
