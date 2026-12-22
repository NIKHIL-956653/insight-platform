"""Crypto-shredding primitives (INS-13).

Sensitive payload fields are sealed with AES-256-GCM under a *data key*.
Data keys are issued per (workspace, subject) and stored wrapped under the
master key from Settings. Deleting a wrapped key makes every field sealed
under it permanently unreadable, while the rows - and the hash chain over
their ciphertext - are untouched.

"Subject" is whatever erasure will be requested by: a user id, a document
id, a hashed email. The caller decides; this module does not interpret it.
"""

from __future__ import annotations

import json
import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BYTES = 32
NONCE_BYTES = 12


class UnsealError(Exception):
    """Wrong key, tampered ciphertext, or a key that has been shredded."""


def generate_key() -> bytes:
    return AESGCM.generate_key(bit_length=KEY_BYTES * 8)


def _aead(key: bytes, data: bytes, *, aad: bytes) -> bytes:
    nonce = os.urandom(NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, data, aad)


def _open(key: bytes, blob: bytes, *, aad: bytes) -> bytes:
    if len(blob) <= NONCE_BYTES:
        raise UnsealError("ciphertext too short")
    try:
        return AESGCM(key).decrypt(blob[:NONCE_BYTES], blob[NONCE_BYTES:], aad)
    except InvalidTag as exc:
        raise UnsealError("authentication failed") from exc


# -- data keys under the master key -----------------------------------------


def wrap_key(master: bytes, data_key: bytes, *, key_id: str) -> bytes:
    """Encrypt a data key under the master key, bound to its id."""
    return _aead(master, data_key, aad=key_id.encode())


def unwrap_key(master: bytes, wrapped: bytes, *, key_id: str) -> bytes:
    return _open(master, wrapped, aad=key_id.encode())


# -- payload fields under a data key -----------------------------------------


def seal(data_key: bytes, fields: dict[str, Any], *, key_id: str) -> bytes:
    """Encrypt a dict of sensitive fields. Bound to the key id so a blob
    cannot be swapped onto a row that names a different key."""
    plain = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    return _aead(data_key, plain, aad=key_id.encode())


def unseal(data_key: bytes, blob: bytes, *, key_id: str) -> dict[str, Any]:
    out: dict[str, Any] = json.loads(_open(data_key, blob, aad=key_id.encode()))
    return out
