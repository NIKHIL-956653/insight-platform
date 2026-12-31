"""WebSocket fan-out with replay and backpressure.

The contract with a client
--------------------------
1. Connect with ?last_event_id=<id> (or omit it for "from now").
2. Receive, in order: every event after that id (the replay), then live
   events as they arrive. There is no seam between the two - the replay
   ends at the stream's current tail and the live tail starts there.
3. Every message carries its id. The client persists the latest one.
4. On any disconnect, reconnect with that id. Nothing is lost.

Backpressure
------------
A client that stops reading (a laptop lid closed, a congested link) would
otherwise make the server buffer without bound. Instead each client has a
bounded outbox. If it fills, the client is disconnected with a close code
that means "you fell behind - reconnect with your cursor". Its cursor is
intact in the registry, so the reconnect replays what it missed. Slow
clients degrade to catch-up mode; they never force the server to drop
events for everyone.

Replay gap
----------
If the cursor is older than the retained window, the client is told so
(close code 4409) and must resync from scratch. This is the one case where
"everything after X" cannot be honoured, and it is reported, not papered
over.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from typing import Final

from insight.logging import get_logger
from insight.streaming.events import StoredEvent
from insight.streaming.registry import HEARTBEAT_SECONDS, SessionRegistry
from insight.streaming.streams import LIVE_TAIL, EventReader, ReplayGapError

log = get_logger(__name__)

# WebSocket close codes in the private range 4000-4999.
CLOSE_FELL_BEHIND: Final = 4408  # outbox full; reconnect with cursor
CLOSE_REPLAY_GAP: Final = 4409  # cursor too old; full resync required
CLOSE_SESSION_LOST: Final = 4410  # registry expired this session; reconnect

# Messages a client may have unread before it is considered stuck.
OUTBOX_LIMIT: Final = 256

Send = Callable[[StoredEvent], Awaitable[None]]
Close = Callable[[int, str], Awaitable[None]]


class ClientStream:
    """One connected client. Drives replay then live tail into `send`."""

    def __init__(
        self,
        *,
        reader: EventReader,
        registry: SessionRegistry,
        meeting_id: uuid.UUID,
        user_id: uuid.UUID,
        send: Send,
        close: Close,
        last_event_id: str | None,
        outbox_limit: int = OUTBOX_LIMIT,
    ) -> None:
        self._reader = reader
        self._registry = registry
        self._meeting_id = meeting_id
        self._user_id = user_id
        self._send = send
        self._close = close
        self._cursor = last_event_id or LIVE_TAIL
        self._outbox: asyncio.Queue[StoredEvent] = asyncio.Queue(maxsize=outbox_limit)
        self.session_id: uuid.UUID | None = None
        self.delivered = 0

    @property
    def cursor(self) -> str:
        return self._cursor

    async def run(self) -> None:
        """Replay, then tail, until cancelled or the client falls behind."""
        self.session_id = await self._registry.register(
            meeting_id=self._meeting_id, user_id=self._user_id, last_event_id=self._cursor
        )
        try:
            # 1. Replay everything missed. A gap is reported, not hidden.
            if self._cursor != LIVE_TAIL:
                try:
                    missed = await self._reader.replay_after(self._meeting_id, self._cursor)
                except ReplayGapError as exc:
                    log.warning(
                        "replay gap",
                        meeting_id=str(self._meeting_id),
                        requested=exc.requested,
                        oldest=exc.oldest_retained,
                    )
                    await self._close(CLOSE_REPLAY_GAP, "cursor older than retained window")
                    return
                for ev in missed:
                    await self._deliver(ev)

            # 2. Live tail from wherever replay ended. XREAD with "$" would
            #    skip anything added between replay and now; using the last
            #    delivered id closes that window.
            tail_from = self._cursor
            producer = asyncio.create_task(self._pump(tail_from))
            heartbeat = asyncio.create_task(self._heartbeat())
            try:
                while True:
                    ev = await self._outbox.get()
                    await self._deliver(ev)
            finally:
                producer.cancel()
                heartbeat.cancel()
        finally:
            if self.session_id is not None:
                await self._registry.unregister(self.session_id)

    async def _pump(self, after: str) -> None:
        """Read from Redis into the bounded outbox. Full outbox = stuck client."""
        async for ev in self._reader.tail(self._meeting_id, after):
            try:
                self._outbox.put_nowait(ev)
            except asyncio.QueueFull:
                log.warning(
                    "client fell behind",
                    meeting_id=str(self._meeting_id),
                    cursor=self._cursor,
                    outbox=self._outbox.maxsize,
                )
                await self._close(CLOSE_FELL_BEHIND, "outbox full; reconnect with last_event_id")
                return

    async def _deliver(self, ev: StoredEvent) -> None:
        await self._send(ev)
        self._cursor = ev.id
        self.delivered += 1

    async def _heartbeat(self) -> None:
        if self.session_id is None:  # pragma: no cover - run() sets it first
            return
        while True:
            await asyncio.sleep(HEARTBEAT_SECONDS)
            alive = await self._registry.heartbeat(self.session_id, last_event_id=self._cursor)
            if not alive:
                await self._close(CLOSE_SESSION_LOST, "session expired; reconnect")
                return
