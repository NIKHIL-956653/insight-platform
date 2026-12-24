"""The one table of authorization cases (INS-10).

Run by tests/unit/test_authz_semantics.py against InMemoryAuthorizer and by
tests/integration/test_authz_spicedb.py against real SpiceDB. Same tuples,
same questions, same expected answers. A case that passes in one and fails
in the other means schema.zed and backend.py have drifted apart.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from insight.authz.types import (
    DocumentPermission,
    DocumentRelation,
    MeetingPermission,
    MeetingRelation,
    Permission,
    Resource,
    Tuple,
    WorkspacePermission,
    WorkspaceRelation,
)

# Fixed ids so the table reads like a story.
WS = Resource.workspace(uuid.UUID(int=1))
OTHER_WS = Resource.workspace(uuid.UUID(int=2))
DOC = Resource.document(uuid.UUID(int=10))
OTHER_DOC = Resource.document(uuid.UUID(int=11))
MEETING = Resource.meeting(uuid.UUID(int=20))

OWNER = uuid.UUID(int=100)
ADMIN = uuid.UUID(int=101)
MEMBER = uuid.UUID(int=102)
VIEWER = uuid.UUID(int=103)  # a member who was shared DOC
EDITOR = uuid.UUID(int=104)  # a member who can edit DOC
ATTENDEE = uuid.UUID(int=105)
ORGANIZER = uuid.UUID(int=106)
STRANGER = uuid.UUID(int=107)  # member of OTHER_WS only
NOBODY = uuid.UUID(int=108)

WORLD: list[Tuple] = [
    Tuple.user(WS, WorkspaceRelation.OWNER, OWNER),
    Tuple.user(WS, WorkspaceRelation.ADMIN, ADMIN),
    Tuple.user(WS, WorkspaceRelation.MEMBER, MEMBER),
    Tuple.user(WS, WorkspaceRelation.MEMBER, VIEWER),
    Tuple.user(WS, WorkspaceRelation.MEMBER, EDITOR),
    Tuple.user(WS, WorkspaceRelation.MEMBER, ATTENDEE),
    Tuple.user(WS, WorkspaceRelation.MEMBER, ORGANIZER),
    Tuple.user(OTHER_WS, WorkspaceRelation.OWNER, STRANGER),
    Tuple(DOC, DocumentRelation.WORKSPACE, WS),
    Tuple(OTHER_DOC, DocumentRelation.WORKSPACE, OTHER_WS),
    Tuple.user(DOC, DocumentRelation.VIEWER, VIEWER),
    Tuple.user(DOC, DocumentRelation.EDITOR, EDITOR),
    Tuple(MEETING, MeetingRelation.WORKSPACE, WS),
    Tuple.user(MEETING, MeetingRelation.ATTENDEE, ATTENDEE),
    Tuple.user(MEETING, MeetingRelation.ORGANIZER, ORGANIZER),
]


@dataclass(frozen=True, slots=True)
class Case:
    who: uuid.UUID
    permission: Permission
    on: Resource
    expect: bool
    why: str

    @property
    def id(self) -> str:
        return f"{self.why}"


CASES: list[Case] = [
    # workspace
    Case(OWNER, WorkspacePermission.VIEW, WS, True, "owner can view workspace"),
    Case(OWNER, WorkspacePermission.MANAGE, WS, True, "owner can manage workspace"),
    Case(OWNER, WorkspacePermission.ADMINISTER, WS, True, "owner can administer"),
    Case(ADMIN, WorkspacePermission.VIEW, WS, True, "admin can view workspace"),
    Case(ADMIN, WorkspacePermission.MANAGE, WS, True, "admin can manage workspace"),
    Case(ADMIN, WorkspacePermission.ADMINISTER, WS, False, "admin cannot administer"),
    Case(MEMBER, WorkspacePermission.VIEW, WS, True, "member can view workspace"),
    Case(MEMBER, WorkspacePermission.MANAGE, WS, False, "member cannot manage workspace"),
    Case(STRANGER, WorkspacePermission.VIEW, WS, False, "other-workspace owner cannot view"),
    Case(NOBODY, WorkspacePermission.VIEW, WS, False, "nobody cannot view"),
    # document - members see nothing by default
    Case(MEMBER, DocumentPermission.VIEW, DOC, False, "plain member cannot view a document"),
    Case(VIEWER, DocumentPermission.VIEW, DOC, True, "shared viewer can view"),
    Case(VIEWER, DocumentPermission.EDIT, DOC, False, "viewer cannot edit"),
    Case(EDITOR, DocumentPermission.VIEW, DOC, True, "editor can view"),
    Case(EDITOR, DocumentPermission.EDIT, DOC, True, "editor can edit"),
    Case(EDITOR, DocumentPermission.SHARE, DOC, False, "editor cannot share"),
    Case(EDITOR, DocumentPermission.DELETE, DOC, False, "editor cannot delete"),
    Case(ADMIN, DocumentPermission.VIEW, DOC, True, "admin sees every document"),
    Case(ADMIN, DocumentPermission.SHARE, DOC, True, "admin can share"),
    Case(OWNER, DocumentPermission.DELETE, DOC, True, "owner can delete"),
    Case(STRANGER, DocumentPermission.VIEW, DOC, False, "cross-tenant owner cannot view"),
    Case(OWNER, DocumentPermission.VIEW, OTHER_DOC, False, "owner cannot see other tenant's doc"),
    Case(VIEWER, DocumentPermission.VIEW, OTHER_DOC, False, "share does not leak across docs"),
    # meeting
    Case(ATTENDEE, MeetingPermission.VIEW, MEETING, True, "attendee can view meeting"),
    Case(ATTENDEE, MeetingPermission.SIMULATE, MEETING, False, "attendee cannot simulate"),
    Case(ORGANIZER, MeetingPermission.SIMULATE, MEETING, True, "organizer can simulate"),
    Case(ORGANIZER, MeetingPermission.MANAGE, MEETING, True, "organizer can manage meeting"),
    Case(MEMBER, MeetingPermission.VIEW, MEETING, False, "plain member cannot view meeting"),
    Case(ADMIN, MeetingPermission.SIMULATE, MEETING, True, "admin can simulate any meeting"),
    Case(STRANGER, MeetingPermission.VIEW, MEETING, False, "cross-tenant cannot view meeting"),
]
