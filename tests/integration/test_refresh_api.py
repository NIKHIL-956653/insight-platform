"""Refresh-token rotation, reuse detection and logout, against a real database.

The reuse tests are the reason this ticket exists. They check the response
AND the rows: a 401 that leaves the stolen family live would pass a
response-only test and fail in production.

    pytest -m integration
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from insight.auth.refresh import (
    RefreshError,
    hash_refresh_token,
    issue_refresh_token,
    revoke_all_for_user,
    rotate_refresh_token,
)
from insight.config import get_settings
from insight.models import RefreshToken, User
from tests.integration.conftest import PASSWORD, Account, make_account

pytestmark = pytest.mark.integration


# ---------------------------------------------------------------- helpers ---


async def sign_in(client: httpx.AsyncClient, account: Account) -> dict[str, Any]:
    r = await client.post("/v1/auth/login", json={"email": account.email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    body: dict[str, Any] = r.json()
    return body


async def refresh(client: httpx.AsyncClient, token: str) -> httpx.Response:
    return await client.post("/v1/auth/refresh", json={"refresh_token": token})


async def row_for(db: AsyncSession, token: str) -> RefreshToken:
    """The stored row for a plaintext token, read fresh from the database."""
    row = await db.scalar(
        select(RefreshToken)
        .where(RefreshToken.token_hash == hash_refresh_token(token))
        .execution_options(populate_existing=True)
    )
    assert row is not None, "no row for that token"
    return row


async def family_rows(db: AsyncSession, family_id: Any) -> list[RefreshToken]:
    result = await db.scalars(
        select(RefreshToken)
        .where(RefreshToken.family_id == family_id)
        .execution_options(populate_existing=True)
    )
    return list(result)


# ------------------------------------------------------------------ login ---


class TestLoginIssuesARefreshToken:
    async def test_login_returns_both_tokens(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        body = await sign_in(client, await make_account(db))
        assert len(body["refresh_token"]) == 43
        assert body["refresh_expires_in"] > body["expires_in"]

    async def test_only_the_hash_is_stored(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        """A copy of the table must be useless to whoever has it."""
        account = await make_account(db)
        token = (await sign_in(client, account))["refresh_token"]

        row = await row_for(db, token)
        assert row.token_hash == hash_refresh_token(token)
        assert token not in {row.token_hash, str(row.id), str(row.family_id)}

    async def test_each_sign_in_starts_its_own_family(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        """Two devices, two sessions - so one can be revoked alone."""
        account = await make_account(db)
        a = (await sign_in(client, account))["refresh_token"]
        b = (await sign_in(client, account))["refresh_token"]
        assert (await row_for(db, a)).family_id != (await row_for(db, b)).family_id


# --------------------------------------------------------------- rotation ---


class TestRotation:
    async def test_refresh_returns_a_new_pair_that_works(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        first = await sign_in(client, await make_account(db))
        r = await refresh(client, first["refresh_token"])
        assert r.status_code == 200
        second = r.json()

        assert second["refresh_token"] != first["refresh_token"]
        assert second["access_token"] != first["access_token"]

        me = await client.get(
            "/v1/auth/me", headers={"Authorization": f"Bearer {second['access_token']}"}
        )
        assert me.status_code == 200

    async def test_rotation_burns_the_old_token_and_links_the_chain(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        a = (await sign_in(client, await make_account(db)))["refresh_token"]
        b = (await refresh(client, a)).json()["refresh_token"]

        old, new = await row_for(db, a), await row_for(db, b)
        assert old.used_at is not None
        assert old.replaced_by_id == new.id
        assert new.family_id == old.family_id
        assert new.used_at is None

    async def test_a_session_can_rotate_repeatedly(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        token = (await sign_in(client, await make_account(db)))["refresh_token"]
        for _ in range(5):
            r = await refresh(client, token)
            assert r.status_code == 200
            token = r.json()["refresh_token"]


# -------------------------------------------------------- reuse detection ---


class TestReuseDetection:
    async def test_a_burned_token_is_rejected(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        a = (await sign_in(client, await make_account(db)))["refresh_token"]
        assert (await refresh(client, a)).status_code == 200
        assert (await refresh(client, a)).status_code == 401

    async def test_reuse_revokes_the_whole_family(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        """The thief replays A; B - which the real user holds - dies too.
        There is no way to know which party is which, so both are out."""
        a = (await sign_in(client, await make_account(db)))["refresh_token"]
        b = (await refresh(client, a)).json()["refresh_token"]

        assert (await refresh(client, a)).status_code == 401
        assert (await refresh(client, b)).status_code == 401

    async def test_the_revocation_survives_the_rejected_request(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        """The request that catches the reuse fails with 401, and a failed
        request rolls back. Without an explicit commit, catching the thief
        would silently un-revoke them. Checked at the row level."""
        a = (await sign_in(client, await make_account(db)))["refresh_token"]
        b = (await refresh(client, a)).json()["refresh_token"]
        family = (await row_for(db, b)).family_id

        assert (await refresh(client, a)).status_code == 401

        rows = await family_rows(db, family)
        assert len(rows) == 2
        assert all(row.revoked_at is not None for row in rows)

    async def test_reuse_leaves_other_sessions_alone(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        """Someone replaying the laptop's token must not sign out the phone."""
        account = await make_account(db)
        laptop = (await sign_in(client, account))["refresh_token"]
        phone = (await sign_in(client, account))["refresh_token"]

        await refresh(client, laptop)
        assert (await refresh(client, laptop)).status_code == 401
        assert (await refresh(client, phone)).status_code == 200

    async def test_replaying_into_an_already_revoked_family_is_a_clean_401(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        a = (await sign_in(client, await make_account(db)))["refresh_token"]
        b = (await refresh(client, a)).json()["refresh_token"]
        await refresh(client, a)  # revokes the family

        for token in (a, b, a):
            assert (await refresh(client, token)).status_code == 401


# ------------------------------------------------------------- rejections ---


class TestRejections:
    async def test_unknown_token(self, client: httpx.AsyncClient) -> None:
        assert (await refresh(client, "x" * 43)).status_code == 401

    async def test_malformed_token_is_a_validation_error(self, client: httpx.AsyncClient) -> None:
        assert (await refresh(client, "short")).status_code == 422

    async def test_expired_token(self, client: httpx.AsyncClient, db: AsyncSession) -> None:
        account = await make_account(db)
        long_ago = datetime.now(UTC) - timedelta(days=60)
        issued = await issue_refresh_token(
            db, user_id=account.id, settings=get_settings(), now=long_ago
        )
        await db.commit()
        assert (await refresh(client, issued.token)).status_code == 401

    async def test_every_rejection_looks_the_same(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        """Unknown, expired and reused must be indistinguishable."""
        account = await make_account(db)

        unknown = await refresh(client, "y" * 43)

        expired_token = await issue_refresh_token(
            db,
            user_id=account.id,
            settings=get_settings(),
            now=datetime.now(UTC) - timedelta(days=60),
        )
        await db.commit()
        expired = await refresh(client, expired_token.token)

        a = (await sign_in(client, account))["refresh_token"]
        await refresh(client, a)
        reused = await refresh(client, a)

        assert unknown.status_code == expired.status_code == reused.status_code == 401
        assert unknown.json() == expired.json() == reused.json()


# ------------------------------------------------------------ session cap ---


class TestSessionCap:
    async def test_rotation_never_extends_past_the_original_sign_in(self, db: AsyncSession) -> None:
        """Refresh TTL 14 days, session cap 30. Rotating every 13 days must
        still end at day 30 - not chain on forever."""
        settings = get_settings()
        account = await make_account(db)
        t0 = datetime.now(UTC) - timedelta(days=29)
        cap = t0 + timedelta(seconds=settings.session_absolute_ttl_seconds)

        first = await issue_refresh_token(db, user_id=account.id, settings=settings, now=t0)
        second = await rotate_refresh_token(db, first.token, settings, now=t0 + timedelta(days=13))
        third = await rotate_refresh_token(
            db, second.refresh.token, settings, now=t0 + timedelta(days=26)
        )

        assert third.refresh.expires_at == cap

    async def test_a_token_is_dead_at_the_cap(self, db: AsyncSession) -> None:
        settings = get_settings()
        account = await make_account(db)
        t0 = datetime.now(UTC) - timedelta(days=29)
        cap = t0 + timedelta(seconds=settings.session_absolute_ttl_seconds)

        first = await issue_refresh_token(db, user_id=account.id, settings=settings, now=t0)
        second = await rotate_refresh_token(db, first.token, settings, now=t0 + timedelta(days=13))
        third = await rotate_refresh_token(
            db, second.refresh.token, settings, now=t0 + timedelta(days=26)
        )

        with pytest.raises(RefreshError, match="expired"):
            await rotate_refresh_token(
                db, third.refresh.token, settings, now=cap + timedelta(seconds=1)
            )


# ----------------------------------------------------------- deactivation ---


class TestDeactivation:
    async def test_a_deactivated_user_cannot_refresh(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        account = await make_account(db)
        token = (await sign_in(client, account))["refresh_token"]
        family = (await row_for(db, token)).family_id

        user = await db.get(User, account.id)
        assert user is not None
        user.is_active = False
        await db.commit()

        assert (await refresh(client, token)).status_code == 401

        # ...and the session is revoked, durably, not merely refused once.
        rows = await family_rows(db, family)
        assert rows
        assert all(row.revoked_at is not None for row in rows)


# ------------------------------------------------------------------ logout ---


class TestLogout:
    async def test_logout_ends_the_session(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        token = (await sign_in(client, await make_account(db)))["refresh_token"]
        r = await client.post("/v1/auth/logout", json={"refresh_token": token})
        assert r.status_code == 204
        assert r.content == b""
        assert (await refresh(client, token)).status_code == 401

    async def test_logout_with_an_unknown_token_looks_identical(
        self, client: httpx.AsyncClient
    ) -> None:
        """Logout must not double as a token-validity oracle."""
        r = await client.post("/v1/auth/logout", json={"refresh_token": "z" * 43})
        assert r.status_code == 204
        assert r.content == b""

    async def test_logout_is_idempotent(self, client: httpx.AsyncClient, db: AsyncSession) -> None:
        token = (await sign_in(client, await make_account(db)))["refresh_token"]
        for _ in range(3):
            r = await client.post("/v1/auth/logout", json={"refresh_token": token})
            assert r.status_code == 204

    async def test_logout_ends_only_that_session(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        account = await make_account(db)
        laptop = (await sign_in(client, account))["refresh_token"]
        phone = (await sign_in(client, account))["refresh_token"]

        await client.post("/v1/auth/logout", json={"refresh_token": laptop})

        assert (await refresh(client, laptop)).status_code == 401
        assert (await refresh(client, phone)).status_code == 200


class TestSignOutEverywhere:
    async def test_revoke_all_for_user_ends_every_session(
        self, client: httpx.AsyncClient, db: AsyncSession
    ) -> None:
        """Used on password change and deactivation."""
        account = await make_account(db)
        laptop = (await sign_in(client, account))["refresh_token"]
        phone = (await sign_in(client, account))["refresh_token"]

        assert await revoke_all_for_user(db, account.id) == 2
        await db.commit()

        assert (await refresh(client, laptop)).status_code == 401
        assert (await refresh(client, phone)).status_code == 401
