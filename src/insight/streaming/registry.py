"""Active session registry.

Which clients are connected to which meeting, on which server. Lives in
Redis, not in process memory, because the WebSocket fan-out will run on
more than one replica behind a load balancer and each needs to know about
the others' clients (to count them, to drain them, to enforce a per-meeting
cap).

Every registration carries a TTL and the client heartbeats it. A server
that dies takes no registry with it - its sessions simply expire.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from redis.asyncio import Redis

# A client missing three heartbeats is gone.
HEARTBEAT_SECONDS = 15
SESSION_TTL_SECONDS = HEARTBEAT_SECONDS * 3


@dataclass(frozen=True, slots=True)
class SessionInfo:
    session_id: uuid.UUID
    meeting_id: uuid.UUID
    user_id: uuid.UUID
    server_id: str
    connected_at: datetime
    last_event_id: str


def _meeting_set(meeting_id: uuid.UUID) -> str:
    return f"meeting:{meeting_id}:sessions"


def _session_hash(session_id: uuid.UUID) -> str:
    return f"session:{session_id}"


class SessionRegistry:
    def __init__(self, redis: Redis, *, server_id: str) -> None:
        self._redis = redis
        self._server_id = server_id

    async def register(
        self, *, meeting_id: uuid.UUID, user_id: uuid.UUID, last_event_id: str
    ) -> uuid.UUID:
        session_id = uuid.uuid4()
        now = datetime.now(UTC).isoformat()
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.hset(
                _session_hash(session_id),
                mapping={
                    "meeting_id": str(meeting_id),
                    "user_id": str(user_id),
                    "server_id": self._server_id,
                    "connected_at": now,
                    "last_event_id": last_event_id,
                },
            )
            pipe.expire(_session_hash(session_id), SESSION_TTL_SECONDS)
            pipe.sadd(_meeting_set(meeting_id), str(session_id))
            await pipe.execute()
        return session_id

    async def heartbeat(self, session_id: uuid.UUID, *, last_event_id: str) -> bool:
        """Refresh the TTL and record how far the client has read.

        Returns False if the session had already expired - the caller must
        then treat the connection as stale and reconnect, because another
        replica may have drained it.
        """
        key = _session_hash(session_id)
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.exists(key)
            pipe.hset(key, "last_event_id", last_event_id)
            pipe.expire(key, SESSION_TTL_SECONDS)
            existed, _, _ = await pipe.execute()
        if not existed:
            # hset just recreated a ghost; remove it.
            await self._redis.delete(key)
            return False
        return True

    async def unregister(self, session_id: uuid.UUID) -> None:
        info = await self.get(session_id)
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.delete(_session_hash(session_id))
            if info is not None:
                pipe.srem(_meeting_set(info.meeting_id), str(session_id))
            await pipe.execute()

    async def get(self, session_id: uuid.UUID) -> SessionInfo | None:
        raw = await self._redis.hgetall(_session_hash(session_id))
        if not raw:
            return None
        d = {
            (k.decode() if isinstance(k, bytes) else k): (v.decode() if isinstance(v, bytes) else v)
            for k, v in raw.items()
        }
        return SessionInfo(
            session_id=session_id,
            meeting_id=uuid.UUID(d["meeting_id"]),
            user_id=uuid.UUID(d["user_id"]),
            server_id=d["server_id"],
            connected_at=datetime.fromisoformat(d["connected_at"]),
            last_event_id=d["last_event_id"],
        )

    async def active_sessions(self, meeting_id: uuid.UUID) -> list[SessionInfo]:
        """Live sessions for a meeting. Prunes ids whose hash has expired."""
        members = await self._redis.smembers(_meeting_set(meeting_id))
        out: list[SessionInfo] = []
        stale: list[str] = []
        for m in members:
            sid = m.decode() if isinstance(m, bytes) else m
            info = await self.get(uuid.UUID(sid))
            if info is None:
                stale.append(sid)
            else:
                out.append(info)
        if stale:
            await self._redis.srem(_meeting_set(meeting_id), *stale)
        return sorted(out, key=lambda s: s.connected_at)

    async def active_count(self, meeting_id: uuid.UUID) -> int:
        return len(await self.active_sessions(meeting_id))
