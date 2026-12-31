"""Meeting events: the unit the stream carries.

Every event is typed and versioned. R1 defines the envelope and a small set
of kinds; R2 adds live-insight and simulator kinds without changing the
shape, and a client that does not recognise a kind ignores it rather than
breaking.

The id is assigned by Redis at XADD and is the client's resume cursor. It
is monotonic per stream, so "everything after id X" is a well-defined,
gap-free query - which is the whole basis of zero-loss reconnection.
"""

from __future__ import annotations

import enum
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = 1


class EventKind(enum.StrEnum):
    # lifecycle
    MEETING_STARTED = "meeting.started"
    MEETING_ENDED = "meeting.ended"
    # transcript (R3 fills these; the envelope exists now)
    TRANSCRIPT_SEGMENT = "transcript.segment"
    # pre-meeting (R1)
    BRIEF_READY = "brief.ready"
    # diagnostics
    HEARTBEAT = "system.heartbeat"


class MeetingEvent(BaseModel):
    """What a producer publishes. The id is filled in by the stream."""

    model_config = ConfigDict(frozen=True)

    v: int = SCHEMA_VERSION
    kind: EventKind
    meeting_id: uuid.UUID
    workspace_id: uuid.UUID
    at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    payload: dict[str, Any] = Field(default_factory=dict)

    def to_fields(self) -> dict[str, str]:
        """Flatten for XADD. Redis stream fields are strings."""
        return {
            "v": str(self.v),
            "kind": self.kind.value,
            "meeting_id": str(self.meeting_id),
            "workspace_id": str(self.workspace_id),
            "at": self.at.isoformat(),
            "payload": json.dumps(self.payload, separators=(",", ":"), default=str),
        }


class StoredEvent(BaseModel):
    """An event as read back from the stream: the envelope plus its id."""

    model_config = ConfigDict(frozen=True)

    id: str
    event: MeetingEvent

    @classmethod
    def from_entry(cls, entry_id: str, fields: dict[str, str]) -> StoredEvent:
        return cls(
            id=entry_id,
            event=MeetingEvent(
                v=int(fields["v"]),
                kind=EventKind(fields["kind"]),
                meeting_id=uuid.UUID(fields["meeting_id"]),
                workspace_id=uuid.UUID(fields["workspace_id"]),
                at=datetime.fromisoformat(fields["at"]),
                payload=json.loads(fields["payload"]),
            ),
        )


def stream_key(meeting_id: uuid.UUID) -> str:
    return f"meeting:{meeting_id}:events"


def parse_stream_id(entry_id: str) -> tuple[int, int]:
    """'1703240000000-7' -> (1703240000000, 7). For ordering comparisons."""
    ms, _, seq = entry_id.partition("-")
    return int(ms), int(seq)
