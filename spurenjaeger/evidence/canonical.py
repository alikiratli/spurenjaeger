"""Deterministic serialisation, so a hash means the same thing everywhere.

Every integrity claim this package makes reduces to "hash these fields and
compare". That only holds if two runs — on different machines, different
Python versions, after a round trip through JSON — produce byte-identical
input to the hash function. Hence one place that decides the encoding, and
nowhere else allowed to call ``json.dumps`` on something that gets hashed.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

#: what a hash-chain record points at when there is no predecessor
GENESIS_HASH = "0" * 64

#: files are hashed in chunks; a disk image must not be read into memory
_CHUNK = 1024 * 1024


def canonical_bytes(payload: Any) -> bytes:
    """The one encoding whose hash is authoritative.

    Sorted keys (dict order is not part of the meaning), no insignificant
    whitespace, and literal UTF-8 rather than ASCII escapes, so that a username
    in Cyrillic hashes the same as it reads.
    """
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")


def digest(payload: Any) -> str:
    """SHA-256 of a JSON-able value, hex encoded."""
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def file_digest(path: Path | str, algorithm: str = "sha256") -> str:
    """SHA-256 of a file's contents, read in chunks.

    This is what actually pins a piece of evidence: the ledger stores it at
    acquisition time, and anyone can recompute it later to show the image
    they are holding is the image that was seized.
    """
    hasher = hashlib.new(algorithm)
    with Path(path).open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            hasher.update(chunk)
    return hasher.hexdigest()
