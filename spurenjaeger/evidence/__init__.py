"""Evidence handling: one event shape, whatever produced it.

``event``
    A source-agnostic event, so a disk finding and a log line can sit in one
    timeline and be correlated by one set of rules.
"""

from __future__ import annotations

from .adapters import from_alert, from_auth_event
from .canonical import GENESIS_HASH, canonical_bytes, digest, file_digest
from .event import Event, Provenance, TimeBasis, ensure_utc

__all__ = [
    "GENESIS_HASH",
    "Event",
    "Provenance",
    "TimeBasis",
    "canonical_bytes",
    "digest",
    "ensure_utc",
    "file_digest",
    "from_alert",
    "from_auth_event",
]
