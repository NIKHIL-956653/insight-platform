"""The hash chain (INS-11).

Each audit event stores the hash of the previous event in its chain and its
own hash over (previous hash + its canonical content). Change any stored
field of any historical event and every hash from that point on stops
matching - which is what `verify_chain` looks for.

What the hash covers is deliberate:

* the *ciphertext* of the sealed payload, never the plaintext. Crypto-
  shredding (INS-13) deletes a key, not a row, so the ciphertext stays and
  the chain still verifies.
* ``seq``, so reordering two events is detected, not just editing one.

Canonical form is JSON with sorted keys and no whitespace. Payload values
should be strings, integers and booleans: JSONB round-trips those exactly.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from typing import Any

GENESIS = "0" * 64
SYSTEM_WORKSPACE = uuid.UUID(int=0)  # chain for events that precede a tenant (login, etc.)


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def event_hash(
    *,
    prev_hash: str,
    seq: int,
    workspace_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    action: str,
    target_type: str | None,
    target_id: str | None,
    occurred_at: datetime,
    payload: dict[str, Any],
    sealed: bytes | None,
    key_id: uuid.UUID | None,
) -> str:
    """Hash of one event given the hash of the one before it."""
    body = canonical(
        {
            "seq": seq,
            "workspace_id": str(workspace_id),
            "actor_user_id": str(actor_user_id) if actor_user_id else None,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "occurred_at": occurred_at.isoformat(),
            "payload": payload,
            "sealed_sha256": sha256_hex(sealed) if sealed is not None else None,
            "key_id": str(key_id) if key_id else None,
        }
    )
    return sha256_hex(prev_hash.encode() + b"\n" + body)
