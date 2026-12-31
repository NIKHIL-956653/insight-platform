"""Streams, registry and fan-out against real Redis - R1 gate 4.

Gate 4: dropping and reconnecting a WebSocket replays missed events from
Redis Streams with zero dropped segments. The fan-out is driven here with
in-memory send/close callables standing in for the socket, so the test
exercises the real replay and tail logic without a network.

    pytest -m integration tests/integration/test_streaming.py
"""

from __future__ import annotations

import asyncio
import contextlib
import uuid
from collections.abc import AsyncIterator, Callable

import pytest
from redis.asyncio import Redis

from insight.config import get_settings
from insight.streaming.events import EventKind, MeetingEvent, StoredEvent, stream_key
from insight.streaming.fanout import (
    CLOSE_FELL_BEHIND,
    CLOSE_REPLAY_GAP,
    ClientStream,
)
from insight.streaming.registry import SessionRegistry
from insight.streaming.streams import (
    FROM_START,
    EventPublisher,
    EventReader,
    ReplayGapError,
)

pytestmark = pytest.mark.integration


@pytest.fixture
async def redis() -> AsyncIterator[Redis]:
    get_settings.cache_clear()
    r = Redis.from_url(get_settings().redis_url)
    yield r
    await r.aclose()


@pytest.fixture
def meeting_id() -> uuid.UUID:
    return uuid.uuid4()


@pytest.fixture
async def _clean(redis: Redis, meeting_id: uuid.UUID) -> AsyncIterator[None]:
    yield
    keys = [k async for k in redis.scan_iter(f"meeting:{meeting_id}:*")]
    if keys:
        await redis.delete(*keys)


def ev(meeting_id: uuid.UUID, n: int) -> MeetingEvent:
    return MeetingEvent(
        kind=EventKind.TRANSCRIPT_SEGMENT,
        meeting_id=meeting_id,
        workspace_id=uuid.UUID(int=1),
        payload={"n": n},
    )


async def publish_n(redis: Redis, meeting_id: uuid.UUID, n: int, start: int = 0) -> list[str]:
    pub = EventPublisher(redis)
    return [await pub.publish(ev(meeting_id, i)) for i in range(start, start + n)]


def payload_ns(events: list[StoredEvent]) -> list[int]:
    return [int(e.event.payload["n"]) for e in events]


# ---------------------------------------------------------------- streams ---


@pytest.mark.usefixtures("_clean")
class TestPublishAndReplay:
    async def test_ids_are_monotonic(self, redis: Redis, meeting_id: uuid.UUID) -> None:
        ids = await publish_n(redis, meeting_id, 20)
        from insight.streaming.events import parse_stream_id

        parsed = [parse_stream_id(i) for i in ids]
        assert parsed == sorted(parsed)
        assert len(set(ids)) == 20

    async def test_replay_from_start_returns_everything_in_order(
        self, redis: Redis, meeting_id: uuid.UUID
    ) -> None:
        await publish_n(redis, meeting_id, 10)
        got = await EventReader(redis).replay_after(meeting_id, FROM_START)
        assert payload_ns(got) == list(range(10))

    async def test_replay_after_a_cursor_is_strictly_after(
        self, redis: Redis, meeting_id: uuid.UUID
    ) -> None:
        """The cursor itself is NOT redelivered - the client already has it."""
        ids = await publish_n(redis, meeting_id, 10)
        got = await EventReader(redis).replay_after(meeting_id, ids[3])
        assert payload_ns(got) == [4, 5, 6, 7, 8, 9]

    async def test_replay_after_the_newest_is_empty(
        self, redis: Redis, meeting_id: uuid.UUID
    ) -> None:
        ids = await publish_n(redis, meeting_id, 5)
        assert await EventReader(redis).replay_after(meeting_id, ids[-1]) == []

    async def test_replay_pages_through_large_backlogs(
        self, redis: Redis, meeting_id: uuid.UUID
    ) -> None:
        """More than one batch; must come back whole and ordered."""
        await publish_n(redis, meeting_id, 1_200)
        got = await EventReader(redis).replay_after(meeting_id, FROM_START, batch=500)
        assert payload_ns(got) == list(range(1_200))

    async def test_a_trimmed_cursor_is_reported_not_papered_over(
        self, redis: Redis, meeting_id: uuid.UUID
    ) -> None:
        """Retain only ~5; a client asking for everything after the 1st
        cannot be served gap-free, and must be told so."""
        pub = EventPublisher(redis, maxlen=5)
        ids = [await pub.publish(ev(meeting_id, i)) for i in range(200)]
        # force an exact trim so the oldest retained is well past ids[0]
        await redis.xtrim(stream_key(meeting_id), maxlen=5, approximate=False)
        with pytest.raises(ReplayGapError) as info:
            await EventReader(redis).replay_after(meeting_id, ids[0])
        assert info.value.requested == ids[0]
        assert info.value.oldest_retained is not None

    async def test_streams_are_isolated_per_meeting(self, redis: Redis) -> None:
        a, b = uuid.uuid4(), uuid.uuid4()
        try:
            await publish_n(redis, a, 3)
            await publish_n(redis, b, 7)
            assert len(await EventReader(redis).replay_after(a, FROM_START)) == 3
            assert len(await EventReader(redis).replay_after(b, FROM_START)) == 7
        finally:
            await redis.delete(stream_key(a), stream_key(b))


# --------------------------------------------------------------- registry ---


@pytest.mark.usefixtures("_clean")
class TestRegistry:
    async def test_register_and_lookup(self, redis: Redis, meeting_id: uuid.UUID) -> None:
        reg = SessionRegistry(redis, server_id="srv-1")
        user = uuid.uuid4()
        sid = await reg.register(meeting_id=meeting_id, user_id=user, last_event_id="0-0")
        info = await reg.get(sid)
        assert info is not None
        assert (info.meeting_id, info.user_id, info.server_id) == (meeting_id, user, "srv-1")
        assert await reg.active_count(meeting_id) == 1

    async def test_heartbeat_records_the_cursor(self, redis: Redis, meeting_id: uuid.UUID) -> None:
        reg = SessionRegistry(redis, server_id="srv-1")
        sid = await reg.register(meeting_id=meeting_id, user_id=uuid.uuid4(), last_event_id="0-0")
        assert await reg.heartbeat(sid, last_event_id="99-0") is True
        info = await reg.get(sid)
        assert info is not None
        assert info.last_event_id == "99-0"

    async def test_heartbeat_on_an_expired_session_says_so(
        self, redis: Redis, meeting_id: uuid.UUID
    ) -> None:
        """A dead server's sessions expire; a client that then heartbeats
        must learn it needs to reconnect, and must not resurrect a ghost."""
        reg = SessionRegistry(redis, server_id="srv-1")
        sid = await reg.register(meeting_id=meeting_id, user_id=uuid.uuid4(), last_event_id="0-0")
        await redis.delete(f"session:{sid}")  # simulate TTL expiry
        assert await reg.heartbeat(sid, last_event_id="5-0") is False
        assert await reg.get(sid) is None

    async def test_unregister_removes_from_the_meeting(
        self, redis: Redis, meeting_id: uuid.UUID
    ) -> None:
        reg = SessionRegistry(redis, server_id="srv-1")
        sid = await reg.register(meeting_id=meeting_id, user_id=uuid.uuid4(), last_event_id="0-0")
        await reg.unregister(sid)
        assert await reg.active_count(meeting_id) == 0

    async def test_expired_sessions_are_pruned_from_the_count(
        self, redis: Redis, meeting_id: uuid.UUID
    ) -> None:
        reg = SessionRegistry(redis, server_id="srv-1")
        live = await reg.register(meeting_id=meeting_id, user_id=uuid.uuid4(), last_event_id="0-0")
        dead = await reg.register(meeting_id=meeting_id, user_id=uuid.uuid4(), last_event_id="0-0")
        await redis.delete(f"session:{dead}")
        assert [s.session_id for s in await reg.active_sessions(meeting_id)] == [live]


# ----------------------------------------------------------------- gate 4 ---


class FakeSocket:
    """Stands in for a WebSocket: records sends and the close code."""

    def __init__(self, *, stall_after: int | None = None) -> None:
        self.sent: list[StoredEvent] = []
        self.closed: tuple[int, str] | None = None
        self._stall_after = stall_after
        self._stalled = asyncio.Event()

    async def send(self, ev: StoredEvent) -> None:
        if self._stall_after is not None and len(self.sent) >= self._stall_after:
            self._stalled.set()
            await asyncio.Event().wait()  # never returns: a client that stopped reading
        self.sent.append(ev)

    async def close(self, code: int, reason: str) -> None:
        self.closed = (code, reason)

    @property
    def ns(self) -> list[int]:
        return payload_ns(self.sent)


def client(
    redis: Redis, meeting_id: uuid.UUID, sock: FakeSocket, last_event_id: str | None, **kw: int
) -> ClientStream:
    return ClientStream(
        reader=EventReader(redis),
        registry=SessionRegistry(redis, server_id="srv-test"),
        meeting_id=meeting_id,
        user_id=uuid.uuid4(),
        send=sock.send,
        close=sock.close,
        last_event_id=last_event_id,
        **kw,
    )


async def run_until(
    task: asyncio.Task[None], pred: Callable[[], bool], *, within: float = 5.0
) -> None:
    """Let the client run until pred() is true, then cancel it."""
    try:
        async with asyncio.timeout(within):
            while not pred():  # noqa: ASYNC110 - polling a predicate is the point here
                await asyncio.sleep(0.02)
    except TimeoutError:
        task.cancel()
        raise AssertionError("condition not met in time") from None
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task


@pytest.mark.usefixtures("_clean")
class TestZeroLossReconnection:
    async def test_live_tail_delivers_in_order(self, redis: Redis, meeting_id: uuid.UUID) -> None:
        sock = FakeSocket()
        task = asyncio.create_task(client(redis, meeting_id, sock, None).run())
        await asyncio.sleep(0.1)  # let it reach the live tail
        await publish_n(redis, meeting_id, 10)
        await run_until(task, lambda: len(sock.sent) == 10)
        assert sock.ns == list(range(10))

    async def test_drop_reconnect_replays_exactly_what_was_missed(
        self, redis: Redis, meeting_id: uuid.UUID
    ) -> None:
        """GATE 4. Connect, receive some, drop, miss some, reconnect with the
        cursor, receive the missed ones and then live ones. No gap, no dup."""
        # phase 1: connected, receives 0..4
        s1 = FakeSocket()
        t1 = asyncio.create_task(client(redis, meeting_id, s1, None).run())
        await asyncio.sleep(0.1)
        await publish_n(redis, meeting_id, 5)
        await run_until(t1, lambda: len(s1.sent) == 5)
        cursor = s1.sent[-1].id
        assert s1.ns == [0, 1, 2, 3, 4]

        # phase 2: client is GONE; 5..11 are published while it is away
        await publish_n(redis, meeting_id, 7, start=5)

        # phase 3: reconnect with the cursor; then 12..14 arrive live
        s2 = FakeSocket()
        t2 = asyncio.create_task(client(redis, meeting_id, s2, cursor).run())
        await run_until(t2, lambda: len(s2.sent) >= 7, within=5)
        # (re-create the task for the live phase; run_until cancelled it)
        s3 = FakeSocket()
        t3 = asyncio.create_task(client(redis, meeting_id, s3, s2.sent[-1].id).run())
        await asyncio.sleep(0.1)
        await publish_n(redis, meeting_id, 3, start=12)
        await run_until(t3, lambda: len(s3.sent) == 3)

        everything = s1.ns + s2.ns + s3.ns
        assert everything == list(range(15)), everything
        assert len(everything) == len(set(everything))  # no duplicates

    async def test_reconnect_with_the_newest_cursor_replays_nothing(
        self, redis: Redis, meeting_id: uuid.UUID
    ) -> None:
        ids = await publish_n(redis, meeting_id, 5)
        sock = FakeSocket()
        task = asyncio.create_task(client(redis, meeting_id, sock, ids[-1]).run())
        await asyncio.sleep(0.3)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert sock.sent == []

    async def test_replay_and_live_have_no_seam(self, redis: Redis, meeting_id: uuid.UUID) -> None:
        """Events published in the instant between 'replay done' and 'tail
        started' must not be skipped. Publish a burst right as it connects."""
        ids = await publish_n(redis, meeting_id, 50)
        sock = FakeSocket()
        task = asyncio.create_task(client(redis, meeting_id, sock, ids[9]).run())
        await publish_n(redis, meeting_id, 50, start=50)  # race the replay
        await run_until(task, lambda: len(sock.sent) == 90)
        assert sock.ns == list(range(10, 100))

    async def test_a_stuck_client_is_closed_with_its_cursor_intact(
        self, redis: Redis, meeting_id: uuid.UUID
    ) -> None:
        """Backpressure: a client that stops reading fills its outbox and is
        disconnected with FELL_BEHIND - not left to grow the server's memory,
        and not silently skipped past. It reconnects and catches up."""
        sock = FakeSocket(stall_after=3)
        cs = client(redis, meeting_id, sock, None, outbox_limit=8)
        task = asyncio.create_task(cs.run())
        await asyncio.sleep(0.1)
        await publish_n(redis, meeting_id, 40)
        await run_until(task, lambda: sock.closed is not None, within=5)
        assert sock.closed is not None
        assert sock.closed[0] == CLOSE_FELL_BEHIND
        # the cursor is the last thing it actually got, so a reconnect
        # from here loses nothing
        assert cs.cursor == sock.sent[-1].id
        resumed = await EventReader(redis).replay_after(meeting_id, cs.cursor)
        assert payload_ns(resumed) == list(range(len(sock.sent), 40))

    async def test_a_cursor_older_than_the_window_gets_replay_gap(
        self, redis: Redis, meeting_id: uuid.UUID
    ) -> None:
        pub = EventPublisher(redis, maxlen=5)
        ids = [await pub.publish(ev(meeting_id, i)) for i in range(100)]
        await redis.xtrim(stream_key(meeting_id), maxlen=5, approximate=False)
        sock = FakeSocket()
        await client(redis, meeting_id, sock, ids[0]).run()
        assert sock.closed is not None
        assert sock.closed[0] == CLOSE_REPLAY_GAP
        assert sock.sent == []

    async def test_session_is_registered_while_connected_and_gone_after(
        self, redis: Redis, meeting_id: uuid.UUID
    ) -> None:
        reg = SessionRegistry(redis, server_id="srv-test")
        sock = FakeSocket()
        cs = client(redis, meeting_id, sock, None)
        task = asyncio.create_task(cs.run())
        await asyncio.sleep(0.1)
        assert await reg.active_count(meeting_id) == 1
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert await reg.active_count(meeting_id) == 0
