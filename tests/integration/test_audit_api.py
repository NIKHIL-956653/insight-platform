"""INS-12 endpoints and the auth hooks (INS-11) through the real app.

The writer here is the real one - audit role, own transactions - because
the property under test is that a *failed* request still leaves its audit
row. The rows land on the system chain (login precedes a tenant), so the
fixture notes the chain's head seq at start and trims the tail afterwards:
a tail trim keeps every remaining link valid.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator

import httpx
import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from insight.audit import SYSTEM_WORKSPACE, AuditWriter, verify_chain
from insight.authz import InMemoryAuthorizer
from insight.authz.sync import sync_membership
from insight.config import get_settings
from insight.db.session import create_audit_engine, create_engine
from insight.db.tenancy import WORKSPACE_HEADER
from insight.models import AuditEvent, Membership, Workspace, WorkspaceRole
from tests.integration.conftest import PASSWORD, Account, make_account

pytestmark = pytest.mark.integration


@pytest.fixture
async def audit_engine() -> AsyncIterator[AsyncEngine]:
    get_settings.cache_clear()
    engine = create_audit_engine(get_settings())
    yield engine
    await engine.dispose()


@pytest.fixture
async def trim_system_chain() -> AsyncIterator[None]:
    """Delete only what this test appended to the system chain."""
    engine = create_engine(get_settings())
    async with async_sessionmaker(engine)() as s:
        start = await s.scalar(
            select(func.coalesce(func.max(AuditEvent.seq), 0)).where(
                AuditEvent.workspace_id == SYSTEM_WORKSPACE
            )
        )
    yield
    async with async_sessionmaker(engine)() as s:
        await s.execute(text("SET lock_timeout = '5s'"))
        await s.execute(
            text("DELETE FROM audit_events WHERE workspace_id = :ws AND seq > :start"),
            {"ws": SYSTEM_WORKSPACE, "start": start},
        )
        await s.execute(
            text(
                "DELETE FROM audit_keys WHERE workspace_id = :ws AND id NOT IN "
                "(SELECT key_id FROM audit_events WHERE key_id IS NOT NULL)"
            ),
            {"ws": SYSTEM_WORKSPACE},
        )
        await s.commit()
    await engine.dispose()


@pytest.fixture
async def api(
    client: httpx.AsyncClient, audit_engine: AsyncEngine, trim_system_chain: None
) -> httpx.AsyncClient:
    from insight.api.deps import get_audit_writer

    app = client._transport.app  # type: ignore[attr-defined]
    writer = AuditWriter.for_sessions(
        async_sessionmaker(audit_engine, expire_on_commit=False),
        get_settings().audit_master_key_bytes,
    )
    app.dependency_overrides[get_audit_writer] = lambda: writer
    app.state.authz = InMemoryAuthorizer()
    return client


async def _login(api: httpx.AsyncClient, account: Account) -> str:
    r = await api.post("/v1/auth/login", json={"email": account.email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return str(r.json()["access_token"])


async def _workspace(
    db: AsyncSession, user_id: uuid.UUID, role: WorkspaceRole, api: httpx.AsyncClient
) -> uuid.UUID:
    run = uuid.uuid4().hex[:8]
    ws = Workspace(name=f"W {run}", slug=f"w-{run}")
    db.add(ws)
    await db.flush()
    db.add(Membership(workspace_id=ws.id, user_id=user_id, role=role))
    await db.commit()
    # Postgres says who is a member; the authorizer says what they may do.
    authz = api._transport.app.state.authz  # type: ignore[attr-defined]
    await sync_membership(authz, workspace_id=ws.id, user_id=user_id, role=role)
    return ws.id


async def _system_events(audit_engine: AsyncEngine, action: str) -> list[AuditEvent]:
    async with async_sessionmaker(audit_engine)() as s:
        return list(
            (
                await s.scalars(
                    select(AuditEvent)
                    .where(AuditEvent.workspace_id == SYSTEM_WORKSPACE, AuditEvent.action == action)
                    .order_by(AuditEvent.seq)
                )
            ).all()
        )


class TestAuthHooks:
    async def test_login_is_recorded(
        self, api: httpx.AsyncClient, db: AsyncSession, audit_engine: AsyncEngine
    ) -> None:
        account = await make_account(db)
        await _login(api, account)
        events = await _system_events(audit_engine, "auth.login")
        mine = [e for e in events if e.actor_user_id == account.id]
        assert len(mine) == 1
        assert mine[0].target_id == str(account.id)
        assert "family_id" in mine[0].payload
        assert mine[0].sealed is None

    async def test_failed_login_is_recorded_with_sealed_email(
        self, api: httpx.AsyncClient, db: AsyncSession, audit_engine: AsyncEngine
    ) -> None:
        """The request rolls back; the audit row does not."""
        account = await make_account(db)
        r = await api.post("/v1/auth/login", json={"email": account.email, "password": "wrong"})
        assert r.status_code == 401
        events = [
            e
            for e in await _system_events(audit_engine, "auth.login_rejected")
            if e.actor_user_id == account.id
        ]
        assert len(events) == 1
        e = events[0]
        assert e.payload == {"reason": "bad_password"}
        assert e.sealed is not None and e.key_id is not None
        assert account.email.encode() not in e.sealed
        # and the sealed content really is the email, for whoever holds the key
        writer = AuditWriter.for_sessions(
            async_sessionmaker(audit_engine), get_settings().audit_master_key_bytes
        )
        async with async_sessionmaker(audit_engine)() as s:
            assert await writer.unseal(s, e) == {"email": account.email}

    async def test_unknown_email_is_recorded_without_an_actor(
        self, api: httpx.AsyncClient, audit_engine: AsyncEngine
    ) -> None:
        ghost = f"ghost-{uuid.uuid4().hex[:8]}@example.com"
        before = len(await _system_events(audit_engine, "auth.login_rejected"))
        r = await api.post("/v1/auth/login", json={"email": ghost, "password": "x"})
        assert r.status_code == 401
        events = await _system_events(audit_engine, "auth.login_rejected")
        assert len(events) == before + 1
        assert events[-1].actor_user_id is None
        assert events[-1].payload == {"reason": "no_such_user"}

    async def test_system_chain_verifies_after_all_of_that(
        self, api: httpx.AsyncClient, db: AsyncSession, audit_engine: AsyncEngine
    ) -> None:
        account = await make_account(db)
        await _login(api, account)
        await api.post("/v1/auth/login", json={"email": account.email, "password": "wrong"})
        async with async_sessionmaker(audit_engine)() as s:
            report = await verify_chain(s, SYSTEM_WORKSPACE)
        assert report.ok


class TestEndpoints:
    async def test_requires_workspace_header(
        self, api: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        account = await make_account(db)
        token = await _login(api, account)
        r = await api.get("/v1/audit/events", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 400

    async def test_pages_this_workspace_in_seq_order(
        self, api: httpx.AsyncClient, db: AsyncSession, audit_engine: AsyncEngine
    ) -> None:
        account = await make_account(db)
        ws = await _workspace(db, account.id, WorkspaceRole.MEMBER, api)
        writer = AuditWriter.for_sessions(
            async_sessionmaker(audit_engine), get_settings().audit_master_key_bytes
        )
        for i in range(5):
            await writer.record(
                action="doc.viewed",
                workspace_id=ws,
                actor_user_id=account.id,
                payload={"i": i},
                sealed={"ip": "10.0.0.1"},
                subject=f"user:{account.id}",
            )
        token = await _login(api, account)
        headers = {"Authorization": f"Bearer {token}", WORKSPACE_HEADER: str(ws)}

        r = await api.get("/v1/audit/events", params={"limit": 3}, headers=headers)
        assert r.status_code == 200, r.text
        page = r.json()
        assert [e["payload"]["i"] for e in page["events"]] == [0, 1, 2]
        assert page["next_after_seq"] == page["events"][-1]["seq"]
        first = page["events"][0]
        assert first["has_sealed"] is True and first["sealed_readable"] is True
        assert "sealed" not in first and "ip" not in r.text  # never the plaintext

        r = await api.get(
            "/v1/audit/events", params={"after_seq": page["next_after_seq"]}, headers=headers
        )
        assert [e["payload"]["i"] for e in r.json()["events"]] == [3, 4]
        assert r.json()["next_after_seq"] is None

        # cleanup - this chain is a test's, not the system's
        async with async_sessionmaker(create_engine(get_settings()))() as s:
            await s.execute(text("DELETE FROM audit_events WHERE workspace_id = :ws"), {"ws": ws})
            await s.execute(text("DELETE FROM audit_keys WHERE workspace_id = :ws"), {"ws": ws})
            await s.commit()

    async def test_verify_requires_admin_or_owner(
        self, api: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        member = await make_account(db)
        ws = await _workspace(db, member.id, WorkspaceRole.MEMBER, api)
        token = await _login(api, member)
        r = await api.get(
            "/v1/audit/verify",
            headers={"Authorization": f"Bearer {token}", WORKSPACE_HEADER: str(ws)},
        )
        assert r.status_code == 403

    async def test_verify_allowed_for_admin_by_authorizer(
        self, api: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        admin = await make_account(db)
        ws = await _workspace(db, admin.id, WorkspaceRole.ADMIN, api)
        token = await _login(api, admin)
        r = await api.get(
            "/v1/audit/verify",
            headers={"Authorization": f"Bearer {token}", WORKSPACE_HEADER: str(ws)},
        )
        assert r.status_code == 200, r.text

    async def test_verify_is_503_when_authorizer_is_down(
        self, api: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        """Fail closed: no authorizer, no answer - never a 200."""
        owner = await make_account(db)
        ws = await _workspace(db, owner.id, WorkspaceRole.OWNER, api)
        token = await _login(api, owner)
        app = api._transport.app  # type: ignore[attr-defined]
        saved = app.state.authz
        del app.state.authz
        try:
            r = await api.get(
                "/v1/audit/verify",
                headers={"Authorization": f"Bearer {token}", WORKSPACE_HEADER: str(ws)},
            )
        finally:
            app.state.authz = saved
        assert r.status_code == 503

    async def test_verify_reports_for_owner(
        self, api: httpx.AsyncClient, db: AsyncSession, audit_engine: AsyncEngine
    ) -> None:
        owner = await make_account(db)
        ws = await _workspace(db, owner.id, WorkspaceRole.OWNER, api)
        writer = AuditWriter.for_sessions(
            async_sessionmaker(audit_engine), get_settings().audit_master_key_bytes
        )
        await writer.record(action="t", workspace_id=ws)
        await writer.record(action="t", workspace_id=ws)
        token = await _login(api, owner)
        r = await api.get(
            "/v1/audit/verify",
            headers={"Authorization": f"Bearer {token}", WORKSPACE_HEADER: str(ws)},
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["ok"] is True and body["checked"] == 2 and body["first_bad_seq"] is None
        assert body["workspace_id"] == str(ws)
        async with async_sessionmaker(create_engine(get_settings()))() as s:
            await s.execute(text("DELETE FROM audit_events WHERE workspace_id = :ws"), {"ws": ws})
            await s.commit()
