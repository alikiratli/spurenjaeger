"""Evidence handling: one event shape, and a custody record you can check.

Three pieces, deliberately independent of the auth-log pipeline that came
first:

``event``
    A source-agnostic event, so a disk finding and a log line can sit in one
    timeline and be correlated by one set of rules.

``ledger``
    One custodian's append-only, hash-chained stream of custody records.

``case``
    Several streams bound into the unit that matters outside the tool, with
    each stream anchored to a sibling's head so no one can rewrite their own
    history unnoticed.
"""

from __future__ import annotations

from .adapters import from_alert, from_auth_event
from .canonical import GENESIS_HASH, canonical_bytes, digest, file_digest
from .case import Case, CaseVerification, StreamCheck
from .event import Event, Provenance, TimeBasis, ensure_utc
from .ledger import (
    Ledger,
    LedgerError,
    LedgerRecord,
    Verification,
    default_actor,
    stream_filename,
)

__all__ = [
    "GENESIS_HASH",
    "Case",
    "CaseVerification",
    "Event",
    "Ledger",
    "LedgerError",
    "LedgerRecord",
    "Provenance",
    "StreamCheck",
    "TimeBasis",
    "Verification",
    "canonical_bytes",
    "default_actor",
    "digest",
    "ensure_utc",
    "file_digest",
    "from_alert",
    "from_auth_event",
    "stream_filename",
]
