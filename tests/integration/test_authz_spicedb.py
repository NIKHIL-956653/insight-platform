"""INS-10 against a real SpiceDB.

Same case table as the unit suite. This is what keeps schema.zed honest:
the in-memory authorizer encodes the rules in Python, SpiceDB evaluates
the .zed, and the two must agree on every row.

Needs SPICEDB_ENDPOINT reachable (docker compose locally; a container in
CI). Skips when it is not - unless SPICEDB_REQUIRED=1, which CI sets so a
missing server is a failure, not a quiet skip.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import AsyncIterator

import pytest

from insight.authz import (
    AuthzUnavailableError,
    Resource,
    SpiceDBAuthorizer,
    WorkspacePermission,
    load_schema,
)
from insight.authz.sync import sync_membership
from insight.config import get_settings
from insight.models import WorkspaceRole
from tests.authz_cases import CASES, WORLD, Case

pytestmark = pytest.mark.integration


@pytest.fixture
async def spicedb() -> AsyncIterator[SpiceDBAuthorizer]:
    """Per test, not per module: the gRPC client is bound to the event loop
    it was created on, and pytest-asyncio gives each test its own loop."""
    get_settings.cache_clear()
    s = get_settings()
    authz = SpiceDBAuthorizer(
        s.spicedb_endpoint, s.spicedb_preshared_key.get_secret_value(), insecure=s.spicedb_insecure
    )
    try:
        await asyncio.wait_for(authz.ensure_schema(load_schema()), timeout=10)
    except (AuthzUnavailableError, TimeoutError) as exc:
        if os.environ.get("SPICEDB_REQUIRED") == "1":
            raise
        pytest.skip(f"SpiceDB not reachable at {s.spicedb_endpoint}: {exc}")
    await authz.write(WORLD)
    yield authz
    await authz.delete(WORLD)


@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
async def test_case(spicedb: SpiceDBAuthorizer, case: Case) -> None:
    assert await spicedb.check(Resource.user(case.who), case.permission, case.on) is case.expect


async def test_schema_write_is_idempotent(spicedb: SpiceDBAuthorizer) -> None:
    await spicedb.ensure_schema(load_schema())
    await spicedb.ensure_schema(load_schema())


async def test_sync_membership_round_trip(spicedb: SpiceDBAuthorizer) -> None:
    ws, user = uuid.uuid4(), uuid.uuid4()
    await sync_membership(spicedb, workspace_id=ws, user_id=user, role=WorkspaceRole.OWNER)
    assert await spicedb.check(
        Resource.user(user), WorkspacePermission.ADMINISTER, Resource.workspace(ws)
    )
    await sync_membership(spicedb, workspace_id=ws, user_id=user, role=WorkspaceRole.MEMBER)
    assert not await spicedb.check(
        Resource.user(user), WorkspacePermission.MANAGE, Resource.workspace(ws)
    )
    assert await spicedb.check(
        Resource.user(user), WorkspacePermission.VIEW, Resource.workspace(ws)
    )


async def test_unreachable_server_fails_closed() -> None:
    dead = SpiceDBAuthorizer("127.0.0.1:1", "x", insecure=True)
    with pytest.raises(AuthzUnavailableError):
        await asyncio.wait_for(
            dead.check(
                Resource.user(uuid.uuid4()),
                WorkspacePermission.VIEW,
                Resource.workspace(uuid.uuid4()),
            ),
            timeout=10,
        )
