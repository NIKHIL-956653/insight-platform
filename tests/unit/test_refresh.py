"""Refresh-token primitives, model structure and lifetime config.

Rotation and reuse detection need a real database to mean anything - see
tests/integration/test_refresh_api.py.
"""

from __future__ import annotations

import hashlib
import string
from typing import Any, cast

import pytest
from pydantic import ValidationError
from sqlalchemy import CheckConstraint, String, Table

from insight.auth.refresh import (
    FamilyRevokedError,
    RefreshError,
    generate_refresh_token,
    hash_refresh_token,
)
from insight.models import RefreshToken
from tests.conftest import make_settings

URL_SAFE = set(string.ascii_letters + string.digits + "-_")


def table() -> Table:
    return cast(Table, RefreshToken.__table__)


class TestGeneration:
    def test_token_carries_256_bits(self) -> None:
        """token_urlsafe(32) encodes 32 random bytes as 43 characters."""
        assert len(generate_refresh_token()) == 43

    def test_token_is_url_safe(self) -> None:
        assert set(generate_refresh_token()) <= URL_SAFE

    def test_tokens_do_not_repeat(self) -> None:
        assert len({generate_refresh_token() for _ in range(1000)}) == 1000

    def test_token_fits_the_request_schema_bounds(self) -> None:
        """RefreshRequest accepts 32..128 characters."""
        assert 32 <= len(generate_refresh_token()) <= 128


class TestHashing:
    def test_hash_is_sha256_hex(self) -> None:
        token = generate_refresh_token()
        assert hash_refresh_token(token) == hashlib.sha256(token.encode()).hexdigest()

    def test_hash_is_64_hex_characters(self) -> None:
        digest = hash_refresh_token(generate_refresh_token())
        assert len(digest) == 64
        assert set(digest) <= set("0123456789abcdef")

    def test_hash_is_deterministic(self) -> None:
        """The lookup depends on it."""
        token = generate_refresh_token()
        assert hash_refresh_token(token) == hash_refresh_token(token)

    def test_hash_never_equals_the_token(self) -> None:
        token = generate_refresh_token()
        assert hash_refresh_token(token) != token


class TestErrors:
    def test_family_revoked_is_a_refresh_error(self) -> None:
        """Endpoints catch FamilyRevokedError first; anything else that is a
        RefreshError must still be rejected."""
        assert issubclass(FamilyRevokedError, RefreshError)

    def test_family_revoked_carries_reason_and_family(self) -> None:
        import uuid

        family = uuid.uuid4()
        exc = FamilyRevokedError("reuse", family)
        assert exc.reason == "reuse"
        assert exc.family_id == family


class TestModel:
    def test_table_name(self) -> None:
        assert RefreshToken.__tablename__ == "refresh_tokens"

    def test_only_the_hash_is_stored(self) -> None:
        """No column could hold the plaintext."""
        columns = set(table().c.keys())
        assert "token_hash" in columns
        assert "token" not in columns

    def test_hash_column_fits_exactly_a_sha256_hex_digest(self) -> None:
        assert cast(String, table().c.token_hash.type).length == 64

    def test_hash_is_unique_and_therefore_indexed(self) -> None:
        assert table().c.token_hash.unique is True

    def test_family_and_user_are_indexed(self) -> None:
        names = {str(i.name) for i in table().indexes if i.name is not None}
        assert {"ix_refresh_tokens_family_id", "ix_refresh_tokens_user_id"} <= names

    def test_database_enforces_the_session_cap_and_hash_shape(self) -> None:
        names = {
            str(c.name)
            for c in table().constraints
            if isinstance(c, CheckConstraint) and c.name is not None
        }
        assert names == {
            "ck_refresh_tokens_within_session",
            "ck_refresh_tokens_token_hash_is_sha256_hex",
        }

    def test_tokens_die_with_their_user(self) -> None:
        fk = next(iter(table().c.user_id.foreign_keys))
        assert fk.ondelete == "CASCADE"

    def test_replacement_chain_survives_deletion_of_a_link(self) -> None:
        fk = next(iter(table().c.replaced_by_id.foreign_keys))
        assert fk.ondelete == "SET NULL"

    @pytest.mark.parametrize("column", ["used_at", "revoked_at", "replaced_by_id"])
    def test_lifecycle_columns_start_empty(self, column: str) -> None:
        assert table().c[column].nullable is True

    @pytest.mark.parametrize(
        "column", ["user_id", "family_id", "token_hash", "expires_at", "session_expires_at"]
    )
    def test_identity_columns_are_required(self, column: str) -> None:
        assert table().c[column].nullable is False


class TestLifetimeConfig:
    def test_defaults_nest(self) -> None:
        s = make_settings()
        assert (
            s.access_token_ttl_seconds
            < s.refresh_token_ttl_seconds
            <= s.session_absolute_ttl_seconds
        )

    @pytest.mark.parametrize(
        "overrides",
        [
            # access must be shorter than refresh
            {"access_token_ttl_seconds": 3600, "refresh_token_ttl_seconds": 3600},
            # refresh must not outlive the session cap
            {"refresh_token_ttl_seconds": 999_999, "session_absolute_ttl_seconds": 100_000},
        ],
    )
    def test_lifetimes_that_do_not_nest_are_rejected(self, overrides: dict[str, Any]) -> None:
        with pytest.raises(ValidationError, match="must nest"):
            make_settings(**overrides)

    def test_refresh_may_equal_the_session_cap(self) -> None:
        s = make_settings(refresh_token_ttl_seconds=86_400, session_absolute_ttl_seconds=86_400)
        assert s.refresh_token_ttl_seconds == s.session_absolute_ttl_seconds

    @pytest.mark.parametrize(
        "field",
        ["access_token_ttl_seconds", "refresh_token_ttl_seconds", "session_absolute_ttl_seconds"],
    )
    def test_lifetimes_must_be_positive(self, field: str) -> None:
        with pytest.raises(ValidationError):
            make_settings(**{field: 0})
