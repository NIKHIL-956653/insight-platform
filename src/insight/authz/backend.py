"""Authorizer backends (INS-10): SpiceDB, and an in-memory twin.

``Authorizer`` is the only thing the rest of the platform sees. Two
implementations:

* ``SpiceDBAuthorizer`` - the real one, over gRPC, fully-consistent reads
  so a permission you just granted is visible on the next check. Any
  transport failure fails CLOSED: ``AuthzUnavailableError``, never ``False``
  mistaken for "denied", and never ``True``.

* ``InMemoryAuthorizer`` - evaluates the SAME rules as ``schema.zed`` over a
  set of tuples in memory. It exists so the permission logic can be unit-
  tested without a server, and it is kept honest by
  ``tests/integration/test_authz_spicedb.py``, which runs the identical case
  table against real SpiceDB. If the two ever disagree, CI says so.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any, Protocol

from insight.authz.types import (
    DocumentPermission,
    DocumentRelation,
    MeetingPermission,
    MeetingRelation,
    Permission,
    Resource,
    ResourceKind,
    Tuple,
    WorkspacePermission,
    WorkspaceRelation,
)
from insight.logging import get_logger

log = get_logger(__name__)


class AuthzUnavailableError(Exception):
    """The authorizer could not answer. Callers must deny, not guess."""


class Authorizer(Protocol):
    async def check(
        self, subject: Resource, permission: Permission, resource: Resource
    ) -> bool: ...
    async def write(self, tuples: Iterable[Tuple]) -> None: ...
    async def delete(self, tuples: Iterable[Tuple]) -> None: ...
    async def ensure_schema(self, schema: str) -> None: ...


# --------------------------------------------------------------------------
# in-memory
# --------------------------------------------------------------------------


class InMemoryAuthorizer:
    """schema.zed, hand-evaluated. Keep the two in step - the integration
    suite checks that you did."""

    def __init__(self) -> None:
        self._tuples: set[Tuple] = set()
        self.schema: str | None = None

    async def ensure_schema(self, schema: str) -> None:
        self.schema = schema

    async def write(self, tuples: Iterable[Tuple]) -> None:
        self._tuples.update(tuples)

    async def delete(self, tuples: Iterable[Tuple]) -> None:
        self._tuples.difference_update(tuples)

    async def check(self, subject: Resource, permission: Permission, resource: Resource) -> bool:
        return self._check(subject, permission, resource)

    # -- the rules ---------------------------------------------------------
    def _has(self, resource: Resource, relation: Any, subject: Resource) -> bool:
        return Tuple(resource, relation, subject) in self._tuples

    def _parent(self, resource: Resource, relation: Any) -> Resource | None:
        for t in self._tuples:
            if t.resource == resource and t.relation == relation:
                return t.subject
        return None

    def _check(self, subject: Resource, permission: Permission, resource: Resource) -> bool:
        if resource.kind is ResourceKind.WORKSPACE:
            return self._workspace(subject, WorkspacePermission(permission), resource)
        if resource.kind is ResourceKind.DOCUMENT:
            return self._document(subject, DocumentPermission(permission), resource)
        if resource.kind is ResourceKind.MEETING:
            return self._meeting(subject, MeetingPermission(permission), resource)
        return False

    def _workspace(self, s: Resource, p: WorkspacePermission, ws: Resource) -> bool:
        owner = self._has(ws, WorkspaceRelation.OWNER, s)
        admin = self._has(ws, WorkspaceRelation.ADMIN, s)
        member = self._has(ws, WorkspaceRelation.MEMBER, s)
        match p:
            case WorkspacePermission.VIEW:
                return member or admin or owner
            case WorkspacePermission.MANAGE:
                return admin or owner
            case WorkspacePermission.ADMINISTER:
                return owner

    def _workspace_manage(self, s: Resource, resource: Resource, rel: Any) -> bool:
        ws = self._parent(resource, rel)
        return ws is not None and self._workspace(s, WorkspacePermission.MANAGE, ws)

    def _document(self, s: Resource, p: DocumentPermission, doc: Resource) -> bool:
        viewer = self._has(doc, DocumentRelation.VIEWER, s)
        editor = self._has(doc, DocumentRelation.EDITOR, s)
        manage = self._workspace_manage(s, doc, DocumentRelation.WORKSPACE)
        match p:
            case DocumentPermission.VIEW:
                return viewer or editor or manage
            case DocumentPermission.EDIT:
                return editor or manage
            case DocumentPermission.SHARE | DocumentPermission.DELETE:
                return manage

    def _meeting(self, s: Resource, p: MeetingPermission, m: Resource) -> bool:
        attendee = self._has(m, MeetingRelation.ATTENDEE, s)
        organizer = self._has(m, MeetingRelation.ORGANIZER, s)
        manage = self._workspace_manage(s, m, MeetingRelation.WORKSPACE)
        match p:
            case MeetingPermission.VIEW:
                return attendee or organizer or manage
            case MeetingPermission.MANAGE | MeetingPermission.SIMULATE:
                return organizer or manage


# --------------------------------------------------------------------------
# spicedb
# --------------------------------------------------------------------------


class SpiceDBAuthorizer:
    def __init__(self, endpoint: str, preshared_key: str, *, insecure: bool) -> None:
        from authzed.api.v1 import AsyncClient
        from grpcutil import bearer_token_credentials, insecure_bearer_token_credentials

        creds = (
            insecure_bearer_token_credentials(preshared_key)
            if insecure
            else bearer_token_credentials(preshared_key)
        )
        self._client = AsyncClient(endpoint, creds)
        self._endpoint = endpoint

    @staticmethod
    def _obj(r: Resource) -> Any:
        from authzed.api.v1 import ObjectReference

        return ObjectReference(object_type=r.kind.value, object_id=r.id)

    @classmethod
    def _rel(cls, t: Tuple) -> Any:
        from authzed.api.v1 import Relationship, SubjectReference

        return Relationship(
            resource=cls._obj(t.resource),
            relation=t.relation.value,
            subject=SubjectReference(object=cls._obj(t.subject)),
        )

    async def ensure_schema(self, schema: str) -> None:
        from authzed.api.v1 import WriteSchemaRequest

        try:
            await self._client.WriteSchema(WriteSchemaRequest(schema=schema))
        except Exception as exc:
            raise AuthzUnavailableError(f"spicedb at {self._endpoint}: {exc}") from exc
        log.info("authz.schema_written", endpoint=self._endpoint)

    async def _apply(self, tuples: Iterable[Tuple], op: str) -> None:
        from authzed.api.v1 import RelationshipUpdate, WriteRelationshipsRequest

        updates = [
            RelationshipUpdate(
                operation=RelationshipUpdate.Operation.Value(op), relationship=self._rel(t)
            )
            for t in tuples
        ]
        if not updates:
            return
        try:
            await self._client.WriteRelationships(WriteRelationshipsRequest(updates=updates))
        except Exception as exc:
            raise AuthzUnavailableError(f"spicedb at {self._endpoint}: {exc}") from exc

    async def write(self, tuples: Iterable[Tuple]) -> None:
        await self._apply(tuples, "OPERATION_TOUCH")  # idempotent create

    async def delete(self, tuples: Iterable[Tuple]) -> None:
        await self._apply(tuples, "OPERATION_DELETE")

    async def check(self, subject: Resource, permission: Permission, resource: Resource) -> bool:
        from authzed.api.v1 import (
            CheckPermissionRequest,
            CheckPermissionResponse,
            Consistency,
            SubjectReference,
        )

        req = CheckPermissionRequest(
            consistency=Consistency(fully_consistent=True),
            resource=self._obj(resource),
            permission=permission.value,
            subject=SubjectReference(object=self._obj(subject)),
        )
        try:
            resp = await self._client.CheckPermission(req)
        except Exception as exc:
            raise AuthzUnavailableError(f"spicedb at {self._endpoint}: {exc}") from exc
        has = CheckPermissionResponse.Permissionship.Value("PERMISSIONSHIP_HAS_PERMISSION")
        return bool(resp.permissionship == has)
