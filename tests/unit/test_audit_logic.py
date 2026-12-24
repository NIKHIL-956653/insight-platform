"""Writer, verifier and shredder logic against an in-memory fake session.

The real behaviour is proven against Postgres in
tests/integration/test_audit_chain.py. This file covers the same code
paths without a database so the unit job sees them, and it doubles as a
plain-language trace of the algorithm: what is read, what is hashed, what
is written.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, cast

import pytest
from sqlalchemy import Delete, Insert, Select, TextClause
from sqlalchemy.ext.asyncio import AsyncSession

from insight.audit import GENESIS, AuditWriter, shred_subject, verify_chain
from insight.audit.hashing import event_hash
from insight.audit.sealing import generate_key, wrap_key
from insight.models import AuditEvent, AuditKey

MASTER = b"\x07" * 32
WS = uuid.uuid4()


class FakeResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def first(self) -> Any:
        return self._rows[0] if self._rows else None

    def one(self) -> Any:
        assert len(self._rows) == 1
        return self._rows[0]

    def all(self) -> list[Any]:
        return self._rows


class FakeSession:
    """Just enough of AsyncSession for the audit code: an append-only list of
    events, a dict of keys, a counter for the sequence."""

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []
        self.keys: dict[uuid.UUID, AuditKey] = {}
        self.next_seq = 1
        self.locks: list[int] = []
        self.deleted_keys: list[uuid.UUID] = []
        self.flushed = 0

    # -- the surface the code touches ----------------------------------
    async def execute(self, stmt: Any, params: dict[str, Any] | None = None) -> FakeResult:
        if isinstance(stmt, TextClause):
            sql = str(stmt)
            if "pg_advisory_xact_lock" in sql:
                self.locks.append(int((params or {})["k"]))
                return FakeResult([])
            raise AssertionError(f"unexpected SQL: {sql}")
        if isinstance(stmt, Insert):
            vals = stmt.compile().params
            key = AuditKey(
                id=vals["id"],
                workspace_id=vals["workspace_id"],
                subject=vals["subject"],
                wrapped=vals["wrapped"],
            )
            if not any(
                k.workspace_id == key.workspace_id and k.subject == key.subject
                for k in self.keys.values()
            ):
                self.keys[key.id] = key
            return FakeResult([])
        if isinstance(stmt, Delete):
            target = stmt.compile().params["id_1"]
            self.deleted_keys.append(target)
            self.keys.pop(target, None)
            return FakeResult([])
        if isinstance(stmt, Select):
            return FakeResult(self._select(stmt))
        raise AssertionError(f"unexpected statement: {type(stmt)}")

    async def scalar(self, stmt: Any, params: dict[str, Any] | None = None) -> Any:
        if isinstance(stmt, TextClause) and "nextval" in str(stmt):
            seq, self.next_seq = self.next_seq, self.next_seq + 1
            return seq
        rows = (await self.execute(stmt, params)).all()
        if not rows:
            return None
        row = rows[0]
        return row[0] if isinstance(row, tuple) else row

    async def stream_scalars(self, stmt: Select[Any]) -> AsyncIterator[AuditEvent]:
        async def gen() -> AsyncIterator[AuditEvent]:
            for e in self._select(stmt):
                yield e

        return gen()

    def add(self, obj: Any) -> None:
        assert isinstance(obj, AuditEvent)
        obj.id = obj.id or uuid.uuid4()
        self.events.append(obj)

    async def flush(self) -> None:
        self.flushed += 1

    # -- a tiny query interpreter ----------------------------------------
    def _select(self, stmt: Select[Any]) -> list[Any]:
        params = stmt.compile().params
        cols = [c.name for c in stmt.selected_columns]
        froms = {getattr(t, "name", "") for t in stmt.get_final_froms()}
        if "audit_keys" in froms:
            rows = list(self.keys.values())
            if "id_1" in params:
                rows = [k for k in rows if k.id == params["id_1"]]
            if "workspace_id_1" in params:
                rows = [k for k in rows if k.workspace_id == params["workspace_id_1"]]
            if "subject_1" in params:
                rows = [k for k in rows if k.subject == params["subject_1"]]
            if cols == ["id", "wrapped"]:
                return [(k.id, k.wrapped) for k in rows]
            if cols == ["wrapped"]:
                return [(k.wrapped,) for k in rows]
            if cols == ["id"]:
                return [(k.id,) for k in rows]
            return rows
        rows_e = list(self.events)
        if "workspace_id_1" in params:
            rows_e = [e for e in rows_e if e.workspace_id == params["workspace_id_1"]]
        if "key_id_1" in params:
            rows_e = [e for e in rows_e if e.key_id == params["key_id_1"]]
        rows_e.sort(
            key=lambda e: e.seq,
            reverse=bool(stmt._order_by_clauses and "DESC" in str(stmt._order_by_clauses[0])),
        )
        if cols == ["hash"]:
            return [(e.hash,) for e in rows_e][:1]
        if cols == ["count"] or (cols and cols[0].startswith("count")):
            return [(len(rows_e),)]
        return rows_e


@pytest.fixture
def session() -> FakeSession:
    return FakeSession()


@pytest.fixture
def db(session: FakeSession) -> AsyncSession:
    """The same fake, typed as what the code under test accepts."""
    return cast(AsyncSession, session)


@pytest.fixture
def writer(session: FakeSession) -> AuditWriter:
    @asynccontextmanager
    async def scope() -> AsyncIterator[Any]:
        yield session

    return AuditWriter(scope, MASTER)


class TestWriter:
    async def test_first_event_links_to_genesis(
        self, writer: AuditWriter, session: FakeSession, db: AsyncSession
    ) -> None:
        r = await writer.record(action="a.b", workspace_id=WS, payload={"x": 1})
        e = session.events[0]
        assert (r.seq, e.seq) == (1, 1)
        assert e.prev_hash == GENESIS
        assert e.hash == r.hash
        assert e.key_id is None and e.sealed is None
        assert session.locks and session.flushed == 1

    async def test_each_event_links_to_the_previous_hash(
        self, writer: AuditWriter, session: FakeSession, db: AsyncSession
    ) -> None:
        r1 = await writer.record(action="a", workspace_id=WS)
        r2 = await writer.record(action="b", workspace_id=WS)
        assert session.events[1].prev_hash == r1.hash
        assert r2.seq == 2

    async def test_stored_hash_is_recomputable(
        self, writer: AuditWriter, session: FakeSession, db: AsyncSession
    ) -> None:
        await writer.record(action="a", workspace_id=WS, payload={"k": "v"}, target_type="t")
        e = session.events[0]
        assert e.hash == event_hash(
            prev_hash=e.prev_hash,
            seq=e.seq,
            workspace_id=e.workspace_id,
            actor_user_id=None,
            action="a",
            target_type="t",
            target_id=None,
            occurred_at=e.occurred_at,
            payload={"k": "v"},
            sealed=None,
            key_id=None,
        )

    async def test_sealed_mints_a_key_once_per_subject(
        self, writer: AuditWriter, session: FakeSession, db: AsyncSession
    ) -> None:
        r1 = await writer.record(action="a", workspace_id=WS, sealed={"e": "x"}, subject="s1")
        r2 = await writer.record(action="a", workspace_id=WS, sealed={"e": "y"}, subject="s1")
        r3 = await writer.record(action="a", workspace_id=WS, sealed={"e": "z"}, subject="s2")
        assert r1.key_id == r2.key_id != r3.key_id
        assert len(session.keys) == 2
        # The sealed JSON is {"e":"x"}; a single byte could appear in random
        # ciphertext by chance, so check for the whole plaintext string.
        assert b'{"e":"x"}' not in (session.events[0].sealed or b"")

    async def test_unseal_round_trips_and_fails_closed_after_shred(
        self, writer: AuditWriter, session: FakeSession, db: AsyncSession
    ) -> None:
        await writer.record(action="a", workspace_id=WS, sealed={"e": "x"}, subject="s1")
        e = session.events[0]
        assert await writer.unseal(db, e) == {"e": "x"}
        assert e.key_id is not None
        session.keys.pop(e.key_id)
        assert await writer.unseal(db, e) is None
        plain = await writer.record(action="a", workspace_id=WS)
        assert await writer.unseal(db, session.events[plain.seq - 1]) is None

    async def test_sealed_and_subject_go_together(self, writer: AuditWriter) -> None:
        with pytest.raises(ValueError, match="go together"):
            await writer.record(action="a", sealed={"x": 1})
        with pytest.raises(ValueError, match="go together"):
            await writer.record(action="a", subject="s")

    async def test_no_workspace_means_the_system_chain(
        self, writer: AuditWriter, session: FakeSession, db: AsyncSession
    ) -> None:
        from insight.audit import SYSTEM_WORKSPACE

        await writer.record(action="auth.login")
        assert session.events[0].workspace_id == SYSTEM_WORKSPACE


class TestVerify:
    async def test_clean_chain(
        self, writer: AuditWriter, session: FakeSession, db: AsyncSession
    ) -> None:
        for _ in range(3):
            await writer.record(action="a", workspace_id=WS)
        report = await verify_chain(db, WS)
        assert report.ok and report.checked == 3 and report.head == session.events[-1].hash

    async def test_empty_chain(self, db: AsyncSession) -> None:
        report = await verify_chain(db, WS)
        assert report.ok and report.checked == 0 and report.head is None

    async def test_edited_content_fails_at_that_row(
        self, writer: AuditWriter, session: FakeSession, db: AsyncSession
    ) -> None:
        for _ in range(3):
            await writer.record(action="a", workspace_id=WS)
        session.events[1].payload = {"tampered": True}
        report = await verify_chain(db, WS)
        assert not report.ok
        assert report.first_bad_seq == 2 and report.checked == 1
        assert report.reason == "stored hash does not match the event's content"

    async def test_broken_link_fails_at_the_row_after(
        self, writer: AuditWriter, session: FakeSession, db: AsyncSession
    ) -> None:
        for _ in range(3):
            await writer.record(action="a", workspace_id=WS)
        del session.events[1]
        report = await verify_chain(db, WS)
        assert not report.ok and report.first_bad_seq == 3
        assert report.reason == "prev_hash does not match the preceding event"


class TestShred:
    async def test_deletes_key_counts_events_and_records_itself(
        self, writer: AuditWriter, session: FakeSession, db: AsyncSession
    ) -> None:
        await writer.record(action="a", workspace_id=WS, sealed={"e": 1}, subject="s")
        await writer.record(action="a", workspace_id=WS, sealed={"e": 2}, subject="s")
        key_id = session.events[0].key_id
        result = await shred_subject(
            db,
            writer,
            workspace_id=WS,
            subject="s",
            actor_user_id=None,
            reason="erasure",
        )
        assert result.key_id == key_id and result.events_affected == 2
        assert session.deleted_keys == [key_id]
        last = session.events[-1]
        assert last.action == "audit.key_shredded"
        assert last.payload["events_affected"] == 2 and last.payload["reason"] == "erasure"
        assert last.payload["subject_sha256"] != "s" and len(last.payload["subject_sha256"]) == 64
        assert (await verify_chain(db, WS)).ok

    async def test_unknown_subject_is_a_noop(
        self, writer: AuditWriter, session: FakeSession, db: AsyncSession
    ) -> None:
        result = await shred_subject(
            db,
            writer,
            workspace_id=WS,
            subject="nobody",
            actor_user_id=None,
            reason="x",
        )
        assert result.key_id is None and result.events_affected == 0
        assert session.events == []


def test_fake_wrap_matches_real_shape() -> None:
    """Guard the fake: a wrapped key it stores must be what the real writer makes."""
    k = generate_key()
    kid = uuid.uuid4()
    assert len(wrap_key(MASTER, k, key_id=str(kid))) == 12 + 32 + 16
