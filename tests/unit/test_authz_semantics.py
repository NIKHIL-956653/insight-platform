"""INS-10 permission semantics on the in-memory authorizer, plus sync rules."""

from __future__ import annotations

import uuid

import pytest

from insight.authz import InMemoryAuthorizer, Resource, WorkspacePermission, load_schema
from insight.authz.sync import (
    invite_to_meeting,
    remove_membership,
    share_document,
    sync_membership,
)
from insight.authz.types import DocumentPermission, MeetingPermission
from insight.models import WorkspaceRole
from tests.authz_cases import CASES, WORLD, Case


@pytest.fixture
async def authz() -> InMemoryAuthorizer:
    a = InMemoryAuthorizer()
    await a.ensure_schema(load_schema())
    await a.write(WORLD)
    return a


@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
async def test_case(authz: InMemoryAuthorizer, case: Case) -> None:
    assert await authz.check(Resource.user(case.who), case.permission, case.on) is case.expect


def test_schema_file_names_every_relation_and_permission() -> None:
    """The .zed must mention every name the Python vocabulary uses."""
    schema = load_schema()
    from insight.authz import types as t

    names = {
        *t.WorkspaceRelation,
        *t.WorkspacePermission,
        *t.DocumentRelation,
        *t.DocumentPermission,
        *t.MeetingRelation,
        *t.MeetingPermission,
    }
    missing = sorted(n for n in names if n.value not in schema)
    assert missing == []
    for kind in ("user", "workspace", "document", "meeting"):
        assert f"definition {kind}" in schema


class TestSync:
    async def test_role_change_replaces_not_accumulates(self) -> None:
        a = InMemoryAuthorizer()
        ws, user = uuid.uuid4(), uuid.uuid4()
        await sync_membership(a, workspace_id=ws, user_id=user, role=WorkspaceRole.OWNER)
        assert await a.check(
            Resource.user(user), WorkspacePermission.ADMINISTER, Resource.workspace(ws)
        )
        await sync_membership(a, workspace_id=ws, user_id=user, role=WorkspaceRole.MEMBER)
        assert await a.check(Resource.user(user), WorkspacePermission.VIEW, Resource.workspace(ws))
        assert not await a.check(
            Resource.user(user), WorkspacePermission.MANAGE, Resource.workspace(ws)
        )
        assert not await a.check(
            Resource.user(user), WorkspacePermission.ADMINISTER, Resource.workspace(ws)
        )

    async def test_viewer_role_is_a_member_in_spicedb_terms(self) -> None:
        a = InMemoryAuthorizer()
        ws, user = uuid.uuid4(), uuid.uuid4()
        await sync_membership(a, workspace_id=ws, user_id=user, role=WorkspaceRole.VIEWER)
        assert await a.check(Resource.user(user), WorkspacePermission.VIEW, Resource.workspace(ws))
        assert not await a.check(
            Resource.user(user), WorkspacePermission.MANAGE, Resource.workspace(ws)
        )

    async def test_remove_membership_removes_everything(self) -> None:
        a = InMemoryAuthorizer()
        ws, user = uuid.uuid4(), uuid.uuid4()
        await sync_membership(a, workspace_id=ws, user_id=user, role=WorkspaceRole.ADMIN)
        await remove_membership(a, workspace_id=ws, user_id=user)
        assert not await a.check(
            Resource.user(user), WorkspacePermission.VIEW, Resource.workspace(ws)
        )

    async def test_share_and_invite(self) -> None:
        a = InMemoryAuthorizer()
        doc, meeting, user = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        await share_document(a, document_id=doc, user_id=user, can_edit=False)
        assert await a.check(Resource.user(user), DocumentPermission.VIEW, Resource.document(doc))
        assert not await a.check(
            Resource.user(user), DocumentPermission.EDIT, Resource.document(doc)
        )
        await share_document(a, document_id=doc, user_id=user, can_edit=True)
        assert await a.check(Resource.user(user), DocumentPermission.EDIT, Resource.document(doc))
        await invite_to_meeting(a, meeting_id=meeting, user_id=user, organizer=False)
        assert await a.check(Resource.user(user), MeetingPermission.VIEW, Resource.meeting(meeting))
        assert not await a.check(
            Resource.user(user), MeetingPermission.SIMULATE, Resource.meeting(meeting)
        )
