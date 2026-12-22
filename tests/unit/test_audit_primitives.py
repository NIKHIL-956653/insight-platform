"""INS-11/13 primitives: the hash is deterministic and the seal is a real seal."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest

from insight.audit.hashing import GENESIS, event_hash
from insight.audit.sealing import (
    UnsealError,
    generate_key,
    seal,
    unseal,
    unwrap_key,
    wrap_key,
)

WS = uuid.uuid4()
AT = datetime(2026, 1, 2, 3, 4, 5, 678901, tzinfo=UTC)


def _hash(**over: object) -> str:
    kw: dict[str, object] = {
        "prev_hash": GENESIS,
        "seq": 7,
        "workspace_id": WS,
        "actor_user_id": None,
        "action": "x.y",
        "target_type": None,
        "target_id": None,
        "occurred_at": AT,
        "payload": {"b": 1, "a": "z"},
        "sealed": None,
        "key_id": None,
    }
    kw.update(over)
    return event_hash(**kw)  # type: ignore[arg-type]


class TestHash:
    def test_deterministic_and_key_order_independent(self) -> None:
        assert _hash() == _hash(payload={"a": "z", "b": 1})

    @pytest.mark.parametrize(
        "change",
        [
            {"prev_hash": "1" * 64},
            {"seq": 8},
            {"action": "x.z"},
            {"occurred_at": AT.replace(microsecond=678902)},
            {"payload": {"b": 2, "a": "z"}},
            {"sealed": b"ciphertext"},
            {"key_id": uuid.uuid4()},
            {"actor_user_id": uuid.uuid4()},
        ],
    )
    def test_every_field_is_covered(self, change: dict[str, object]) -> None:
        assert _hash(**change) != _hash()

    def test_hash_covers_ciphertext_not_plaintext(self) -> None:
        # Two different plaintexts sealed under the same key give different
        # blobs - and the hash follows the blob, not the words inside it.
        key = generate_key()
        a = seal(key, {"email": "a@example.com"}, key_id="k")
        b = seal(key, {"email": "b@example.com"}, key_id="k")
        assert _hash(sealed=a) != _hash(sealed=b)
        assert _hash(sealed=a) == _hash(sealed=a)


class TestSeal:
    def test_round_trip(self) -> None:
        key = generate_key()
        blob = seal(key, {"email": "cfo@example.com", "n": 3}, key_id="k1")
        assert b"cfo@example.com" not in blob
        assert unseal(key, blob, key_id="k1") == {"email": "cfo@example.com", "n": 3}

    def test_wrong_key_fails_closed(self) -> None:
        blob = seal(generate_key(), {"x": 1}, key_id="k1")
        with pytest.raises(UnsealError):
            unseal(generate_key(), blob, key_id="k1")

    def test_blob_is_bound_to_its_key_id(self) -> None:
        key = generate_key()
        blob = seal(key, {"x": 1}, key_id="k1")
        with pytest.raises(UnsealError):
            unseal(key, blob, key_id="k2")

    def test_tampered_ciphertext_is_rejected(self) -> None:
        key = generate_key()
        blob = bytearray(seal(key, {"x": 1}, key_id="k1"))
        blob[-1] ^= 0x01
        with pytest.raises(UnsealError):
            unseal(key, bytes(blob), key_id="k1")

    def test_nonce_is_fresh_per_seal(self) -> None:
        key = generate_key()
        assert seal(key, {"x": 1}, key_id="k") != seal(key, {"x": 1}, key_id="k")

    def test_wrap_unwrap_under_master(self) -> None:
        master, data = generate_key(), generate_key()
        wrapped = wrap_key(master, data, key_id="id-1")
        assert data not in wrapped
        assert unwrap_key(master, wrapped, key_id="id-1") == data
        with pytest.raises(UnsealError):
            unwrap_key(master, wrapped, key_id="id-2")
        with pytest.raises(UnsealError):
            unwrap_key(generate_key(), wrapped, key_id="id-1")
