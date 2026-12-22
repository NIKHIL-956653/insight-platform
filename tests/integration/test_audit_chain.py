"""INS-11, INS-12 (gate 2), INS-13 against a real Postgres.

Gate 2: every mutation creates a hash-chained record; verify_chain() is true
across the full chain; modifying ANY historical entry fails verification -
and the test proves it by tampering, as the owner, in every way we can think
of; crypto-shredding a payload does not break the chain.

Everything the chain promises rests on who can do what, so this file also
proves the privilege shape: the audit role cannot UPDATE or DELETE, the app
role cannot write, and a tenant cannot read another tenant's chain.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from itertools import pairwise

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from insight.audit import GENESIS, AuditWriter, shred_subject, verify_chain
from insight.audit.sealing import UnsealError
from insight.config import get_settings
from insight.db.session import create_app_engine, create_audit_engine, create_engine
from insight.db.tenancy import TENANT_SETTING
from insight.models import AuditEvent, AuditKey

pytestmark = pytest.mark.integration


@dataclass
class Chains:
    """Workspace ids this test wrote to; deleted as owner on teardown."""

    ids: list[uuid.UUID] = field(default_factory=list)

    def new(self) -> uuid.UUID:
        ws = uuid.uuid4()
        self.ids.append(ws)
        return ws


@pytest.fixture
async def owner() -> AsyncIterator[AsyncEngine]:
    get_settings.cache_clear()
    engine = create_engine(get_settings())
    yield engine
    await engine.dispose()


@pytest.fixture
async def audit_engine() -> AsyncIterator[AsyncEngine]:
    engine = create_audit_engine(get_settings())
    yield engine
    await engine.dispose()


@pytest.fixture
async def app_engine() -> AsyncIterator[AsyncEngine]:
    engine = create_app_engine(get_settings())
    yield engine
    await engine.dispose()


@pytest.fixture
async def chains(owner: AsyncEngine) -> AsyncIterator[Chains]:
    c = Chains()
    yield c
    if c.ids:
        async with async_sessionmaker(owner)() as s:
            await s.execute(text("SET lock_timeout = '5s'"))
            await s.execute(
                text("DELETE FROM audit_events WHERE workspace_id = ANY(:ids)"), {"ids": c.ids}
            )
            await s.execute(
                text("DELETE FROM audit_keys WHERE workspace_id = ANY(:ids)"), {"ids": c.ids}
            )
            await s.commit()


@pytest.fixture
def writer(audit_engine: AsyncEngine) -> AuditWriter:
    """The real thing: audit role, own transactions."""
    return AuditWriter.for_sessions(
        async_sessionmaker(audit_engine, expire_on_commit=False),
        get_settings().audit_master_key_bytes,
    )


@pytest.fixture
def audit_sessions(audit_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(audit_engine, expire_on_commit=False)


async def _append_n(writer: AuditWriter, ws: uuid.UUID, n: int) -> list[int]:
    seqs = []
    for i in range(n):
        r = await writer.record(
            action="test.event",
            workspace_id=ws,
            payload={"i": i},
            target_type="t",
            target_id=str(i),
        )
        seqs.append(r.seq)
    return seqs


# --------------------------------------------------------------------------
# INS-11: it chains
# --------------------------------------------------------------------------


class TestChaining:
    async def test_first_event_links_to_genesis_and_each_to_the_last(
        self, writer: AuditWriter, audit_sessions: async_sessionmaker[AsyncSession], chains: Chains
    ) -> None:
        ws = chains.new()
        await _append_n(writer, ws, 4)
        async with audit_sessions() as s:
            rows = (
                await s.scalars(
                    select(AuditEvent).where(AuditEvent.workspace_id == ws).order_by(AuditEvent.seq)
                )
            ).all()
        assert rows[0].prev_hash == GENESIS
        for prev, cur in pairwise(rows):
            assert cur.prev_hash == prev.hash
            assert cur.seq > prev.seq
        assert len({r.hash for r in rows}) == 4

    async def test_chains_are_per_workspace(
        self, writer: AuditWriter, audit_sessions: async_sessionmaker[AsyncSession], chains: Chains
    ) -> None:
        a, b = chains.new(), chains.new()
        await _append_n(writer, a, 2)
        await _append_n(writer, b, 1)
        await _append_n(writer, a, 1)
        async with audit_sessions() as s:
            ra = await verify_chain(s, a)
            rb = await verify_chain(s, b)
        assert (ra.ok, ra.checked) == (True, 3)
        assert (rb.ok, rb.checked) == (True, 1)

    async def test_concurrent_appends_do_not_fork(
        self, writer: AuditWriter, audit_sessions: async_sessionmaker[AsyncSession], chains: Chains
    ) -> None:
        """Twenty writers at once; the advisory lock serialises them into one chain."""
        ws = chains.new()
        await asyncio.gather(
            *(
                writer.record(action="test.race", workspace_id=ws, payload={"n": n})
                for n in range(20)
            )
        )
        async with audit_sessions() as s:
            report = await verify_chain(s, ws)
            prevs = (
                await s.scalars(select(AuditEvent.prev_hash).where(AuditEvent.workspace_id == ws))
            ).all()
        assert report.ok and report.checked == 20
        assert len(set(prevs)) == 20  # no two events claim the same predecessor


# --------------------------------------------------------------------------
# INS-12: gate 2 - tampering is detected
# --------------------------------------------------------------------------


class TestGate2Tampering:
    async def test_clean_chain_verifies(
        self, writer: AuditWriter, audit_sessions: async_sessionmaker[AsyncSession], chains: Chains
    ) -> None:
        ws = chains.new()
        await _append_n(writer, ws, 10)
        async with audit_sessions() as s:
            report = await verify_chain(s, ws)
        assert report.ok
        assert report.checked == 10
        assert report.first_bad_seq is None
        assert report.head is not None

    async def test_empty_chain_verifies_trivially(
        self, audit_sessions: async_sessionmaker[AsyncSession]
    ) -> None:
        async with audit_sessions() as s:
            report = await verify_chain(s, uuid.uuid4())
        assert report.ok and report.checked == 0 and report.head is None

    async def test_editing_a_historical_payload_is_detected_at_that_row(
        self,
        writer: AuditWriter,
        owner: AsyncEngine,
        audit_sessions: async_sessionmaker[AsyncSession],
        chains: Chains,
    ) -> None:
        ws = chains.new()
        seqs = await _append_n(writer, ws, 6)
        victim = seqs[2]
        # As the OWNER - the only role that can. This is the insider threat.
        async with async_sessionmaker(owner)() as s:
            await s.execute(
                update(AuditEvent).where(AuditEvent.seq == victim).values(payload={"i": 999})
            )
            await s.commit()
        async with audit_sessions() as s:
            report = await verify_chain(s, ws)
        assert not report.ok
        assert report.first_bad_seq == victim
        assert report.checked == 2  # the two before it were fine
        assert report.reason == "stored hash does not match the event's content"

    async def test_editing_and_rehashing_one_row_still_fails_at_the_next(
        self,
        writer: AuditWriter,
        owner: AsyncEngine,
        audit_sessions: async_sessionmaker[AsyncSession],
        chains: Chains,
    ) -> None:
        """A smarter insider recomputes the edited row's hash. The row after
        it still points at the old hash, so the chain breaks one row later."""
        from insight.audit.hashing import event_hash

        ws = chains.new()
        seqs = await _append_n(writer, ws, 4)
        victim = seqs[1]
        async with async_sessionmaker(owner)() as s:
            e = await s.scalar(select(AuditEvent).where(AuditEvent.seq == victim))
            assert e is not None
            e.payload = {"i": 999}
            e.hash = event_hash(
                prev_hash=e.prev_hash,
                seq=e.seq,
                workspace_id=e.workspace_id,
                actor_user_id=e.actor_user_id,
                action=e.action,
                target_type=e.target_type,
                target_id=e.target_id,
                occurred_at=e.occurred_at,
                payload=e.payload,
                sealed=e.sealed,
                key_id=e.key_id,
            )
            await s.commit()
        async with audit_sessions() as s:
            report = await verify_chain(s, ws)
        assert not report.ok
        assert report.first_bad_seq == seqs[2]
        assert report.reason == "prev_hash does not match the preceding event"

    async def test_deleting_a_historical_row_is_detected(
        self,
        writer: AuditWriter,
        owner: AsyncEngine,
        audit_sessions: async_sessionmaker[AsyncSession],
        chains: Chains,
    ) -> None:
        ws = chains.new()
        seqs = await _append_n(writer, ws, 5)
        async with async_sessionmaker(owner)() as s:
            await s.execute(text("DELETE FROM audit_events WHERE seq = :s"), {"s": seqs[1]})
            await s.commit()
        async with audit_sessions() as s:
            report = await verify_chain(s, ws)
        assert not report.ok
        assert report.first_bad_seq == seqs[2]  # the one whose predecessor vanished

    async def test_truncating_the_tail_is_visible_as_a_shorter_chain(
        self,
        writer: AuditWriter,
        owner: AsyncEngine,
        audit_sessions: async_sessionmaker[AsyncSession],
        chains: Chains,
    ) -> None:
        """Deleting the LAST rows cannot break prev_hash links - that is the one
        edit a chain alone cannot catch. The head hash is the defence: a
        verifier that recorded the head earlier sees it move backwards."""
        ws = chains.new()
        seqs = await _append_n(writer, ws, 5)
        async with audit_sessions() as s:
            before = await verify_chain(s, ws)
        async with async_sessionmaker(owner)() as s:
            await s.execute(text("DELETE FROM audit_events WHERE seq = :s"), {"s": seqs[-1]})
            await s.commit()
        async with audit_sessions() as s:
            after = await verify_chain(s, ws)
        assert after.ok  # internally consistent...
        assert after.checked == before.checked - 1  # ...but shorter
        assert after.head != before.head  # ...and the head moved

    async def test_swapping_sealed_blob_between_rows_is_detected(
        self,
        writer: AuditWriter,
        owner: AsyncEngine,
        audit_sessions: async_sessionmaker[AsyncSession],
        chains: Chains,
    ) -> None:
        ws = chains.new()
        r1 = await writer.record(
            action="t", workspace_id=ws, sealed={"email": "one@example.com"}, subject="u1"
        )
        r2 = await writer.record(
            action="t", workspace_id=ws, sealed={"email": "two@example.com"}, subject="u2"
        )
        async with async_sessionmaker(owner)() as s:
            b1 = await s.scalar(select(AuditEvent.sealed).where(AuditEvent.seq == r1.seq))
            await s.execute(update(AuditEvent).where(AuditEvent.seq == r2.seq).values(sealed=b1))
            await s.commit()
        async with audit_sessions() as s:
            report = await verify_chain(s, ws)
        assert not report.ok and report.first_bad_seq == r2.seq


# --------------------------------------------------------------------------
# INS-13: crypto-shredding
# --------------------------------------------------------------------------


class TestShredding:
    async def test_shred_makes_sealed_fields_unreadable_and_keeps_the_chain(
        self,
        writer: AuditWriter,
        owner: AsyncEngine,
        audit_sessions: async_sessionmaker[AsyncSession],
        chains: Chains,
    ) -> None:
        ws = chains.new()
        subject = "user:" + uuid.uuid4().hex
        r1 = await writer.record(
            action="doc.viewed",
            workspace_id=ws,
            payload={"doc": "board-pack"},
            sealed={"email": "cfo@example.com", "ip": "10.0.0.7"},
            subject=subject,
        )
        r2 = await writer.record(
            action="doc.viewed",
            workspace_id=ws,
            payload={"doc": "minutes"},
            sealed={"email": "cfo@example.com"},
            subject=subject,
        )
        other = await writer.record(
            action="doc.viewed", workspace_id=ws, sealed={"email": "x@example.com"}, subject="other"
        )
        assert r1.key_id == r2.key_id and other.key_id != r1.key_id

        # readable before
        async with audit_sessions() as s:
            e1 = await s.scalar(select(AuditEvent).where(AuditEvent.seq == r1.seq))
            assert e1 is not None
            assert await writer.unseal(s, e1) == {"email": "cfo@example.com", "ip": "10.0.0.7"}
            head_before = (await verify_chain(s, ws)).head

        # shred, as owner
        async with async_sessionmaker(owner, expire_on_commit=False)() as s:
            result = await shred_subject(
                s, writer, workspace_id=ws, subject=subject, actor_user_id=None, reason="erasure"
            )
            await s.commit()
        assert result.key_id == r1.key_id
        assert result.events_affected == 2

        async with audit_sessions() as s:
            # rows untouched: same bytes, same hashes
            e1 = await s.scalar(select(AuditEvent).where(AuditEvent.seq == r1.seq))
            assert e1 is not None and e1.sealed is not None and e1.hash == r1.hash
            # ...but nothing can read them
            assert await writer.unseal(s, e1) is None
            assert await s.scalar(select(AuditKey).where(AuditKey.id == r1.key_id)) is None
            # the other subject is unaffected
            eo = await s.scalar(select(AuditEvent).where(AuditEvent.seq == other.seq))
            assert eo is not None
            assert await writer.unseal(s, eo) == {"email": "x@example.com"}
            # chain intact, and one longer: the shred itself is on the record
            report = await verify_chain(s, ws)
            last = await s.scalar(
                select(AuditEvent)
                .where(AuditEvent.workspace_id == ws)
                .order_by(AuditEvent.seq.desc())
            )
        assert report.ok and report.checked == 4
        assert report.head != head_before
        assert last is not None and last.action == "audit.key_shredded"
        assert last.payload["events_affected"] == 2
        assert subject not in str(last.payload)  # the subject itself is never written

    async def test_shred_is_idempotent(
        self, writer: AuditWriter, owner: AsyncEngine, chains: Chains
    ) -> None:
        ws = chains.new()
        async with async_sessionmaker(owner)() as s:
            result = await shred_subject(
                s, writer, workspace_id=ws, subject="nobody", actor_user_id=None, reason="x"
            )
        assert result.key_id is None and result.events_affected == 0

    async def test_wrong_master_key_cannot_unseal(
        self, writer: AuditWriter, audit_engine: AsyncEngine, chains: Chains
    ) -> None:
        ws = chains.new()
        r = await writer.record(action="t", workspace_id=ws, sealed={"s": 1}, subject="u")
        imposter = AuditWriter.for_sessions(async_sessionmaker(audit_engine), b"\x01" * 32)
        async with async_sessionmaker(audit_engine)() as s:
            e = await s.scalar(select(AuditEvent).where(AuditEvent.seq == r.seq))
            assert e is not None
            with pytest.raises(UnsealError):
                await imposter.unseal(s, e)


# --------------------------------------------------------------------------
# privilege shape - what makes all of the above mean something
# --------------------------------------------------------------------------


class TestPrivileges:
    async def test_audit_role_cannot_update_or_delete(
        self, writer: AuditWriter, audit_sessions: async_sessionmaker[AsyncSession], chains: Chains
    ) -> None:
        ws = chains.new()
        r = await writer.record(action="t", workspace_id=ws)
        for stmt in (
            text("UPDATE audit_events SET payload = '{}' WHERE seq = :s"),
            text("DELETE FROM audit_events WHERE seq = :s"),
        ):
            async with audit_sessions() as s:
                with pytest.raises(ProgrammingError, match="permission denied"):
                    await s.execute(stmt, {"s": r.seq})
                await s.rollback()

    async def test_audit_role_cannot_shred(
        self, writer: AuditWriter, audit_sessions: async_sessionmaker[AsyncSession], chains: Chains
    ) -> None:
        ws = chains.new()
        r = await writer.record(action="t", workspace_id=ws, sealed={"x": 1}, subject="u")
        async with audit_sessions() as s:
            with pytest.raises(ProgrammingError, match="permission denied"):
                await s.execute(text("DELETE FROM audit_keys WHERE id = :k"), {"k": r.key_id})
            await s.rollback()

    async def test_app_role_cannot_write_at_all(
        self, app_engine: AsyncEngine, chains: Chains
    ) -> None:
        ws = chains.new()
        async with async_sessionmaker(app_engine)() as s:
            await s.execute(
                text("SELECT set_config(:n, :v, true)"), {"n": TENANT_SETTING, "v": str(ws)}
            )
            with pytest.raises((ProgrammingError, DBAPIError), match="permission denied"):
                await s.execute(
                    text(
                        "INSERT INTO audit_events (seq, workspace_id, action, occurred_at, "
                        "payload, prev_hash, hash) VALUES (nextval('audit_events_seq_seq'), :ws, "
                        "'forged', now(), '{}', :g, :g)"
                    ),
                    {"ws": ws, "g": GENESIS},
                )
            await s.rollback()

    async def test_tenant_sees_only_its_own_chain(
        self, writer: AuditWriter, app_engine: AsyncEngine, chains: Chains
    ) -> None:
        a, b = chains.new(), chains.new()
        await _append_n(writer, a, 3)
        await _append_n(writer, b, 2)
        async with async_sessionmaker(app_engine)() as s:
            await s.execute(
                text("SELECT set_config(:n, :v, true)"), {"n": TENANT_SETTING, "v": str(a)}
            )
            mine = (await s.scalars(select(AuditEvent.workspace_id))).all()
            theirs = (await verify_chain(s, b)).checked
            await s.rollback()
        assert set(mine) == {a} and len(mine) == 3
        assert theirs == 0  # B's chain is simply invisible, not forbidden

    async def test_unbound_app_session_sees_nothing(
        self, writer: AuditWriter, app_engine: AsyncEngine, chains: Chains
    ) -> None:
        ws = chains.new()
        await _append_n(writer, ws, 2)
        async with async_sessionmaker(app_engine)() as s:
            n = len((await s.scalars(select(AuditEvent.id))).all())
        assert n == 0
