"""Shared integration fixtures.

Each test runs inside one outer transaction that is rolled back at the end,
so nothing persists. Inside it the session works in SAVEPOINTs: a commit
releases a savepoint, a rollback returns to the last one.

That lets request handling behave exactly as it does in production - commit
on success, roll back on any exception - which matters for every endpoint
whose correctness depends on a write surviving a failed request. Refresh
token reuse detection is one: it revokes a stolen session and then returns
401, and a fixture that never rolls back could not tell whether that
revocation actually stuck.

Test data is created with commit(), not flush(), so it behaves like data
that existed before the request - a failed request's rollback cannot take
it with it.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from insight.auth.password import hash_password
from insight.config import get_settings
from insight.db.session import create_engine, get_auth_session, get_session
from insight.main import create_app
from insight.models import User

PASSWORD = "a-real-password-for-testing"


@pytest.fixture
async def db() -> AsyncIterator[AsyncSession]:
    get_settings.cache_clear()
    engine = create_engine(get_settings())
    async with engine.connect() as conn:
        outer = await conn.begin()
        session = AsyncSession(
            bind=conn,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        )
        try:
            yield session
        finally:
            await session.close()
            await outer.rollback()
    await engine.dispose()


@pytest.fixture
async def client(db: AsyncSession) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(get_settings())

    async def _session() -> AsyncIterator[AsyncSession]:
        # The same contract as insight.db.session.get_session: commit on
        # success, roll back on any exception. Deliberately not simplified -
        # the rollback-on-failure path is what some tests exist to exercise.
        try:
            yield db
            await db.commit()
        except Exception:
            await db.rollback()
            raise

    # Both the request session and the pre-tenant auth session are the same
    # owner-connection transaction here. That is fine for everything EXCEPT
    # the RLS tests, which must run as the app role to mean anything - they
    # build their own fixture in test_rls.py.
    app.dependency_overrides[get_session] = _session
    app.dependency_overrides[get_auth_session] = _session

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


@dataclass(frozen=True, slots=True)
class Account:
    """Plain values, not an ORM object.

    A failed request rolls the session back, which expires every loaded ORM
    object; touching one afterwards would attempt implicit I/O and raise.
    Tests hold these instead.
    """

    id: uuid.UUID
    email: str


async def make_user(
    db: AsyncSession,
    *,
    password: str | None = PASSWORD,
    is_active: bool = True,
) -> User:
    user = User(
        email=f"u-{uuid.uuid4().hex[:12]}@example.com",
        display_name="Test User",
        password_hash=hash_password(password) if password else None,
        is_active=is_active,
    )
    db.add(user)
    await db.commit()
    return user


async def make_account(
    db: AsyncSession,
    *,
    password: str | None = PASSWORD,
    is_active: bool = True,
) -> Account:
    user = await make_user(db, password=password, is_active=is_active)
    return Account(id=user.id, email=user.email)
