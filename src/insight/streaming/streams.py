"""Redis Streams publisher and reader.

Why Streams, not Pub/Sub
------------------------
Pub/Sub is fire-and-forget: a subscriber that is disconnected for 200ms
misses whatever was published in those 200ms, permanently. A Stream is a
log. Every entry has an id, entries persist (bounded by MAXLEN), and a
reader asks for "everything after id X". A reconnecting client therefore
replays exactly what it missed. That is gate 4.

Trimming
--------
MAXLEN ~ keeps roughly the last N entries per meeting. The ~ lets Redis trim
in whole nodes, which is far cheaper than exact trimming. A client that has
been away long enough to fall off the retained window gets a
ReplayGapError rather than a silent partial replay - the client then does
a full resync, and knows it did.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from typing import Any, cast

from redis.asyncio import Redis

from insight.streaming.events import MeetingEvent, StoredEvent, parse_stream_id, stream_key

# redis-py's async stubs return broad unions for stream commands. These two
# helpers are the single place bytes-vs-str and the union are dealt with.
RawEntry = tuple[Any, dict[Any, Any]]


def _s(value: Any) -> str:
    return value.decode() if isinstance(value, bytes) else str(value)


def _entry(raw: RawEntry) -> StoredEvent:
    raw_id, raw_fields = raw
    return StoredEvent.from_entry(_s(raw_id), {_s(k): _s(v) for k, v in raw_fields.items()})


# Entries retained per meeting stream. A long meeting at one segment per
# second is ~3,600/hour; 50k covers many hours of transcript plus insights.
DEFAULT_MAXLEN = 50_000

# "$" means "only entries added after this read starts" - a live tail.
# "0-0" means "from the very beginning".
LIVE_TAIL = "$"
FROM_START = "0-0"


class ReplayGapError(Exception):
    """The requested cursor is older than the retained window.

    The client cannot be given a gap-free replay from that point. It must do
    a full resync (re-fetch state, then tail from the current end). Raised
    rather than silently replaying what remains - a partial replay that
    looks complete is worse than an honest failure.
    """

    def __init__(self, requested: str, oldest_retained: str | None) -> None:
        super().__init__(f"cursor {requested} is before oldest retained {oldest_retained}")
        self.requested = requested
        self.oldest_retained = oldest_retained


class EventPublisher:
    def __init__(self, redis: Redis, *, maxlen: int = DEFAULT_MAXLEN) -> None:
        self._redis = redis
        self._maxlen = maxlen

    async def publish(self, event: MeetingEvent) -> str:
        """Append one event. Returns the id Redis assigned - the cursor."""
        entry_id = await self._redis.xadd(
            stream_key(event.meeting_id),
            event.to_fields(),  # type: ignore[arg-type]
            maxlen=self._maxlen,
            approximate=True,
        )
        return _s(entry_id)


class EventReader:
    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    async def oldest_id(self, meeting_id: uuid.UUID) -> str | None:
        rows = cast(list[RawEntry], await self._redis.xrange(stream_key(meeting_id), count=1))
        if not rows:
            return None
        return _s(rows[0][0])

    async def replay_after(
        self, meeting_id: uuid.UUID, last_event_id: str, *, batch: int = 500
    ) -> list[StoredEvent]:
        """Every event strictly after last_event_id, in order, gap-free.

        Raises ReplayGapError if last_event_id has been trimmed away.
        """
        oldest = await self.oldest_id(meeting_id)
        if (
            oldest is not None
            and last_event_id != FROM_START
            and parse_stream_id(last_event_id) < parse_stream_id(oldest)
        ):
            raise ReplayGapError(last_event_id, oldest)

        out: list[StoredEvent] = []
        cursor = last_event_id
        key = stream_key(meeting_id)
        while True:
            # Exclusive lower bound: "(" + id means strictly greater.
            rows = cast(
                list[RawEntry], await self._redis.xrange(key, min=f"({cursor}", count=batch)
            )
            if not rows:
                return out
            out.extend(_entry(r) for r in rows)
            cursor = out[-1].id
            if len(rows) < batch:
                return out

    async def tail(
        self, meeting_id: uuid.UUID, after: str = LIVE_TAIL, *, block_ms: int = 5_000
    ) -> AsyncIterator[StoredEvent]:
        """Yield events as they arrive, starting strictly after `after`.

        Blocks up to block_ms waiting for new entries, then loops. The caller
        cancels the iterator to stop. Each yielded event's id is the cursor
        the client should persist.
        """
        key = stream_key(meeting_id)
        cursor = after
        while True:
            result = cast(
                list[tuple[Any, list[RawEntry]]],
                await self._redis.xread({key: cursor}, count=100, block=block_ms),
            )
            if not result:
                continue
            for _stream, rows in result:
                for raw in rows:
                    stored = _entry(raw)
                    cursor = stored.id
                    yield stored
