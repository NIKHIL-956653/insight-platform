"""Row-level security - the basis of R1 gate 1.

These tests connect as the APP ROLE, never the owner. Postgres skips RLS
for a table's owner, so a test that passed as owner would prove nothing.

Each test seeds two workspaces as the owner (who sees everything), then
asks the app role what it can see with a tenant bound, with the other
tenant bound, and with nothing bound. The last case is the one that
catches the silent failure: a forgotten SET LOCAL must yield zero rows,
not every row.

    pytest -m integration tests/integration/test_rls.py
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from insight.api.deps import USER_SETTING
from insight.config import get_settings
from insight.db.session import create_app_engine, create_engine
from insight.db.tenancy import TENANT_SETTING, current_tenant, set_tenant
from insight.models import Membership, RefreshToken, User, Workspace, WorkspaceRole

pytestmark = pytest.mark.integration


@dataclass(frozen=True, slots=True)
class Seed:
    ws_a: uuid.UUID
    ws_b: uuid.UUID
    alice: uuid.UUID  # member of A only
    bob: uuid.UUID  # member of B only
    carol: uuid.UUID  # member of both
    run: str
    alice_hash: str


@pytest.fixture
async def owner() -> AsyncIterator[AsyncEngine]:
    get_settings.cache_clear()
    engine = create_engine(get_settings())
    yield engine
    await engine.dispose()


@pytest.fixture
async def app_engine() -> AsyncIterator[AsyncEngine]:
    engine = create_app_engine(get_settings())
    yield engine
    await engine.dispose()


@pytest.fixture
async def seed(owner: AsyncEngine) -> AsyncIterator[Seed]:
    """Two tenants, three people, committed as owner; deleted as owner after."""
    run = uuid.uuid4().hex[:8]
    alice_hash = uuid.uuid4().hex + uuid.uuid4().hex
    bob_hash = uuid.uuid4().hex + uuid.uuid4().hex
    factory = async_sessionmaker(owner, expire_on_commit=False)
    async with factory() as s:
        a = Workspace(name=f"A {run}", slug=f"a-{run}")
        b = Workspace(name=f"B {run}", slug=f"b-{run}")
        alice = User(email=f"alice-{run}@example.com", display_name="Alice")
        bob = User(email=f"bob-{run}@example.com", display_name="Bob")
        carol = User(email=f"carol-{run}@example.com", display_name="Carol")
        s.add_all([a, b, alice, bob, carol])
        await s.flush()
        s.add_all(
            [
                Membership(workspace_id=a.id, user_id=alice.id, role=WorkspaceRole.OWNER),
                Membership(workspace_id=b.id, user_id=bob.id, role=WorkspaceRole.OWNER),
                Membership(workspace_id=a.id, user_id=carol.id),
                Membership(workspace_id=b.id, user_id=carol.id),
                RefreshToken(
                    user_id=alice.id,
                    family_id=uuid.uuid4(),
                    token_hash=alice_hash,
                    expires_at=func.now() + text("interval '1 day'"),
                    session_expires_at=func.now() + text("interval '1 day'"),
                ),
                RefreshToken(
                    user_id=bob.id,
                    family_id=uuid.uuid4(),
                    token_hash=bob_hash,
                    expires_at=func.now() + text("interval '1 day'"),
                    session_expires_at=func.now() + text("interval '1 day'"),
                ),
            ]
        )
        await s.commit()
        seed = Seed(a.id, b.id, alice.id, bob.id, carol.id, run, alice_hash)
    yield seed
    async with factory() as s:
        # Fail loudly, never hang: if a test left an app-role transaction
        # open on these rows, that is a bug in the test, not a reason to wait.
        await s.execute(text("SET lock_timeout = '5s'"))
        await s.execute(
            text("DELETE FROM users WHERE email LIKE :p"), {"p": f"%-{run}@example.com"}
        )
        await s.execute(text("DELETE FROM workspaces WHERE slug LIKE :p"), {"p": f"%-{run}"})
        await s.commit()


@pytest.fixture
async def app(app_engine: AsyncEngine, seed: Seed) -> AsyncIterator[AsyncSession]:
    """A session as the app role, inside one transaction. SET LOCAL lives here.

    Rolled back explicitly, and before the seed fixture's teardown runs:
    an aborted-but-open transaction here would hold locks the owner's
    DELETE then waits on, forever.
    """
    async with async_sessionmaker(app_engine, expire_on_commit=False)() as s:
        await s.begin()
        try:
            yield s
        finally:
            await s.rollback()


async def bind_user(s: AsyncSession, user_id: uuid.UUID) -> None:
    await s.execute(text("SELECT set_config(:n, :v, true)"), {"n": USER_SETTING, "v": str(user_id)})


async def workspace_ids(s: AsyncSession) -> set[uuid.UUID]:
    return set(await s.scalars(select(Workspace.id)))


async def membership_count(s: AsyncSession) -> int:
    return int(await s.scalar(select(func.count()).select_from(Membership)) or 0)


# ------------------------------------------------------------- the precondition


class TestPrecondition:
    async def test_app_role_is_not_the_owner(self, app: AsyncSession) -> None:
        """If this fails, every other test here is meaningless."""
        role = await app.scalar(text("SELECT current_user"))
        owner_role = await app.scalar(
            text("SELECT tableowner FROM pg_tables WHERE tablename = 'workspaces'")
        )
        assert role != owner_role

    async def test_rls_is_enabled_on_every_tenant_table(self, app: AsyncSession) -> None:
        rows = await app.execute(
            text(
                "SELECT relname, relrowsecurity FROM pg_class "
                "WHERE relname IN ('workspaces','memberships','users','refresh_tokens')"
            )
        )
        state: dict[str, bool] = dict(rows.all())
        assert state == {
            "workspaces": True,
            "memberships": True,
            "users": True,
            "refresh_tokens": True,
        }


# -------------------------------------------------------- fails closed, not open


class TestNothingBound:
    """No tenant, no user: the app role must see nothing at all."""

    async def test_no_tenant_bound_means_no_workspaces(self, app: AsyncSession, seed: Seed) -> None:
        assert await current_tenant(app) is None
        assert await workspace_ids(app) == set()

    async def test_no_tenant_bound_means_no_memberships(
        self, app: AsyncSession, seed: Seed
    ) -> None:
        assert await membership_count(app) == 0

    async def test_no_user_bound_means_no_users(self, app: AsyncSession, seed: Seed) -> None:
        assert await app.scalar(select(func.count()).select_from(User)) == 0

    async def test_no_user_bound_means_no_tokens(self, app: AsyncSession, seed: Seed) -> None:
        assert await app.scalar(select(func.count()).select_from(RefreshToken)) == 0

    async def test_an_unfiltered_query_still_returns_nothing(
        self, app: AsyncSession, seed: Seed
    ) -> None:
        """The point of RLS over WHERE clauses: raw SQL with no filter at all."""
        rows = await app.execute(text("SELECT id FROM workspaces"))
        assert rows.all() == []


# --------------------------------------------------------------- gate 1 proper


class TestTenantIsolation:
    """A user in Workspace A cannot read, query or retrieve Workspace B's rows."""

    async def test_bound_tenant_sees_only_itself(self, app: AsyncSession, seed: Seed) -> None:
        await set_tenant(app, seed.ws_a)
        assert await workspace_ids(app) == {seed.ws_a}

    async def test_the_other_tenant_is_invisible_even_by_primary_key(
        self, app: AsyncSession, seed: Seed
    ) -> None:
        """Knowing B's id must not help. This is the direct-object-reference
        attack: guess or leak an id, fetch the row. RLS makes the row not
        exist from A's point of view."""
        await set_tenant(app, seed.ws_a)
        assert await app.get(Workspace, seed.ws_b) is None

    async def test_memberships_are_scoped_to_the_bound_tenant(
        self, app: AsyncSession, seed: Seed
    ) -> None:
        await set_tenant(app, seed.ws_a)
        rows = await app.scalars(select(Membership.workspace_id))
        assert set(rows) == {seed.ws_a}

    async def test_switching_tenant_switches_the_view(self, app: AsyncSession, seed: Seed) -> None:
        await set_tenant(app, seed.ws_a)
        assert await workspace_ids(app) == {seed.ws_a}
        await set_tenant(app, seed.ws_b)
        assert await workspace_ids(app) == {seed.ws_b}

    async def test_cannot_insert_into_another_tenant(self, app: AsyncSession, seed: Seed) -> None:
        """WITH CHECK: writes are policed as well as reads."""
        await set_tenant(app, seed.ws_a)
        await bind_user(app, seed.alice)
        # Inside a savepoint: the failed INSERT aborts only the savepoint,
        # and the outer transaction (with the bindings) stays usable.
        async with app.begin_nested():
            app.add(Membership(workspace_id=seed.ws_b, user_id=seed.alice))
            with pytest.raises(ProgrammingError, match="row-level security"):
                await app.flush()

    async def test_cannot_update_another_tenants_row(self, app: AsyncSession, seed: Seed) -> None:
        """An UPDATE against invisible rows matches nothing - 0 rows, no error.
        The check is that B's row is unchanged afterwards."""
        await set_tenant(app, seed.ws_a)
        result = await app.execute(
            text("UPDATE workspaces SET name = 'pwned' WHERE id = :b RETURNING id"),
            {"b": str(seed.ws_b)},
        )
        assert result.all() == []

    async def test_a_cross_tenant_join_leaks_nothing(self, app: AsyncSession, seed: Seed) -> None:
        """The policy applies to every table in the join, not only the outer."""
        await set_tenant(app, seed.ws_a)
        rows = await app.execute(
            text(
                "SELECT w.id FROM workspaces w "
                "JOIN memberships m ON m.workspace_id = w.id "
                "WHERE m.user_id = :carol"
            ),
            {"carol": str(seed.carol)},
        )
        assert {r[0] for r in rows} == {seed.ws_a}  # carol is in both; A sees only A


# ------------------------------------------------------- user-scoped policies


class TestUserScopedPolicies:
    async def test_a_user_sees_their_own_memberships_with_no_tenant(
        self, app: AsyncSession, seed: Seed
    ) -> None:
        """This is what the workspace switcher and get_tenant rely on."""
        await bind_user(app, seed.carol)
        assert await current_tenant(app) is None
        rows = await app.scalars(select(Membership.workspace_id))
        assert set(rows) == {seed.ws_a, seed.ws_b}

    async def test_a_user_sees_only_their_own_memberships(
        self, app: AsyncSession, seed: Seed
    ) -> None:
        await bind_user(app, seed.alice)
        rows = await app.scalars(select(Membership.user_id))
        assert set(rows) == {seed.alice}

    async def test_a_user_sees_only_their_own_tokens(self, app: AsyncSession, seed: Seed) -> None:
        await bind_user(app, seed.alice)
        hashes = set(await app.scalars(select(RefreshToken.token_hash)))
        assert hashes == {seed.alice_hash}

    async def test_a_user_sees_self_and_coworkers_only(self, app: AsyncSession, seed: Seed) -> None:
        await bind_user(app, seed.alice)
        await set_tenant(app, seed.ws_a)
        ids = set(await app.scalars(select(User.id)))
        assert ids == {seed.alice, seed.carol}  # bob is in B only
        assert seed.bob not in ids

    async def test_a_user_with_no_tenant_sees_only_themself(
        self, app: AsyncSession, seed: Seed
    ) -> None:
        await bind_user(app, seed.carol)
        ids = set(await app.scalars(select(User.id)))
        assert ids == {seed.carol}


# ------------------------------------------------------ transaction hygiene


class TestSetLocalScope:
    async def test_binding_does_not_survive_the_transaction(
        self, app_engine: AsyncEngine, seed: Seed
    ) -> None:
        """A pooled connection must come back clean. If this fails, request
        N+1 on the same connection inherits request N's tenant."""
        factory = async_sessionmaker(app_engine, expire_on_commit=False)
        async with factory() as s:
            async with s.begin():
                await set_tenant(s, seed.ws_a)
                assert await current_tenant(s) == seed.ws_a
            # new transaction, same session/connection
            async with s.begin():
                assert await current_tenant(s) is None
                assert await workspace_ids(s) == set()

    async def test_tenant_value_is_bound_not_interpolated(self, app: AsyncSession) -> None:
        """A tenant id is a UUID; anything else is rejected by the type, not
        executed. There is no path for a header value to reach SQL as text."""
        # set_config itself accepts any text; the policy's ::uuid cast is
        # what rejects it, on the first query. Each in its own savepoint so
        # the aborted one is rolled back cleanly.
        async with app.begin_nested():
            await app.execute(
                text("SELECT set_config(:n, :v, true)"),
                {"n": TENANT_SETTING, "v": "'; DROP TABLE workspaces; --"},
            )
        # DBAPIError, not the narrower DataError: which subclass asyncpg's
        # adapter raises for this varies by version. The message is the check.
        with pytest.raises(DBAPIError, match="invalid input syntax for type uuid"):
            async with app.begin_nested():
                await workspace_ids(app)
        # and the table is, of course, still there
        async with app.begin_nested():
            await app.execute(text("SELECT set_config(:n, '', true)"), {"n": TENANT_SETTING})
            assert await app.scalar(text("SELECT to_regclass('workspaces')")) == "workspaces"
