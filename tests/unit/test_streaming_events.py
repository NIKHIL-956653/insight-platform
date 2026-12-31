"""Event envelope: round-trips, versioning, cursor ordering."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest

from insight.streaming.events import (
    SCHEMA_VERSION,
    EventKind,
    MeetingEvent,
    StoredEvent,
    parse_stream_id,
    stream_key,
)


def make_event(**over: object) -> MeetingEvent:
    base: dict[str, object] = {
        "kind": EventKind.TRANSCRIPT_SEGMENT,
        "meeting_id": uuid.uuid4(),
        "workspace_id": uuid.uuid4(),
        "payload": {"text": "revenue is up 12%", "speaker": "CFO"},
    }
    base.update(over)
    return MeetingEvent(**base)


class TestEnvelope:
    def test_round_trips_through_stream_fields(self) -> None:
        ev = make_event()
        back = StoredEvent.from_entry("1-0", ev.to_fields())
        assert back.event == ev
        assert back.id == "1-0"

    def test_fields_are_all_strings(self) -> None:
        """Redis stream fields are strings; anything else is a runtime error."""
        assert all(isinstance(v, str) for v in make_event().to_fields().values())

    def test_carries_the_schema_version(self) -> None:
        assert make_event().to_fields()["v"] == str(SCHEMA_VERSION)

    def test_timestamp_is_timezone_aware(self) -> None:
        assert make_event().at.tzinfo is UTC

    def test_payload_survives_nested_structures(self) -> None:
        ev = make_event(payload={"a": {"b": [1, 2, {"c": None}]}})
        assert StoredEvent.from_entry("1-0", ev.to_fields()).event.payload == ev.payload

    def test_event_is_immutable(self) -> None:
        with pytest.raises(Exception, match="frozen"):
            make_event().kind = EventKind.MEETING_ENDED  # type: ignore[misc]

    def test_explicit_timestamp_is_preserved(self) -> None:
        at = datetime(2026, 1, 1, tzinfo=UTC)
        assert StoredEvent.from_entry("1-0", make_event(at=at).to_fields()).event.at == at


class TestKeys:
    def test_one_stream_per_meeting(self) -> None:
        a, b = uuid.uuid4(), uuid.uuid4()
        assert stream_key(a) != stream_key(b)
        assert str(a) in stream_key(a)


class TestCursorOrdering:
    @pytest.mark.parametrize(
        ("older", "newer"),
        [
            ("1-0", "2-0"),
            ("1-0", "1-1"),
            ("1-9", "1-10"),  # numeric, not lexical
            ("999-0", "1000-0"),
        ],
    )
    def test_ids_compare_numerically(self, older: str, newer: str) -> None:
        assert parse_stream_id(older) < parse_stream_id(newer)

    def test_lexical_comparison_would_be_wrong(self) -> None:
        """The reason parse_stream_id exists."""
        assert "1-10" < "1-9"  # string compare: wrong
        assert parse_stream_id("1-10") > parse_stream_id("1-9")  # ours: right
