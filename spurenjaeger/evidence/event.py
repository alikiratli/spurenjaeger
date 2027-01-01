"""One event shape, whatever produced it.

An auth log line, a file carved out of a disk image and a process seen in a
memory dump have nothing in common as records — but they answer the same six
questions, and those are the questions correlation needs: *when*, *what kind*,
*who*, *on what*, *from where*, *and how do we know*.

Everything source-specific stays in ``attributes``. The point is not to model
every tool's output faithfully; it is to give the correlation engine one set
of fields it can rely on being there, so a rule can span a disk finding and a
log line without knowing which tool produced either.

Two details that exist because of real forensic pain:

``origin_timestamp`` and ``clock_offset``
    A seized machine's clock is whatever the machine said it was. Rewriting
    timestamps in place destroys the ability to show your work; carrying the
    stated time *and* the correction separately means the report can state
    both, and a mis-measured skew can be redone without re-ingesting.

``provenance``
    Every event points back at the evidence item and the exact place inside it
    that produced it. An event that cannot be traced back to a byte offset is
    an assertion, not a finding.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from .canonical import digest


class TimeBasis:
    """How much the stated time of an event is worth.

    Not an enum with behaviour, just the vocabulary — a string keeps the
    JSON readable and lets a new ingest module name a basis this package has
    not thought of yet.
    """

    STATED = "stated"        # the source claimed this time (log line, EXIF)
    FILESYSTEM = "filesystem"  # a filesystem timestamp, trivially forgeable
    OBSERVED = "observed"    # our own clock at collection time
    INFERRED = "inferred"    # derived from ordering or another event
    UNKNOWN = "unknown"


def ensure_utc(stamp: datetime) -> datetime:
    """Naive input is read as UTC, aware input is converted.

    Refusing naive datetimes outright would be cleaner, but half the forensic
    formats in existence have no zone at all; a documented assumption beats a
    crash in the middle of an ingest.
    """
    if stamp.tzinfo is None:
        return stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc)


@dataclass(slots=True, frozen=True)
class Provenance:
    """Where an event came from, precisely enough to go back and look."""

    #: identifier of the evidence item, as registered in the ledger
    evidence_id: str
    #: position inside it: "auth.log:1423", "sda1:/etc/passwd", "pid:1204"
    locator: str | None = None
    #: the module that produced the event, so a parser bug has a blast radius
    collector: str | None = None
    #: hash of the exact bytes this event was derived from, when available
    raw_digest: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Provenance":
        return cls(**data)


@dataclass(slots=True)
class Event:
    """A normalised occurrence, ready for correlation."""

    #: as stated by the source, before any skew correction
    origin_timestamp: datetime
    #: namespaced verb: "auth.login_failure", "fs.file_written", "proc.exec"
    kind: str
    provenance: Provenance
    #: who acted: a username, a process name, a service account
    actor: str | None = None
    #: what was acted upon: an account, a path, a registry key
    target: str | None = None
    #: where the action came from: an IP, a tty, a device, a host
    origin: str | None = None
    #: everything the source knows that this schema deliberately does not
    attributes: dict[str, Any] = field(default_factory=dict)
    #: 0 informational, 1 notable, 2 suspicious, 3 likely compromise
    severity: int = 0
    #: how much the stated time is worth; see TimeBasis
    time_basis: str = TimeBasis.STATED
    #: seconds to add to origin_timestamp to reach true time, once measured
    clock_offset: float = 0.0

    def __post_init__(self) -> None:
        self.origin_timestamp = ensure_utc(self.origin_timestamp)

    @property
    def timestamp(self) -> datetime:
        """The corrected time — what a timeline should be built on."""
        if not self.clock_offset:
            return self.origin_timestamp
        return self.origin_timestamp + timedelta(seconds=self.clock_offset)

    @property
    def namespace(self) -> str:
        """The part before the dot: "auth", "fs", "proc"."""
        return self.kind.split(".", 1)[0]

    def with_offset(self, seconds: float) -> "Event":
        """A copy carrying a measured clock correction.

        Correction is a copy rather than a mutation so that the uncorrected
        event stays available: a report has to be able to show both.
        """
        clone = Event(**{**self.to_dict(raw=True), "clock_offset": seconds})
        return clone

    def to_dict(self, raw: bool = False) -> dict[str, Any]:
        """JSON-able form. ``raw=True`` omits the derived convenience keys."""
        data: dict[str, Any] = {
            "origin_timestamp": self.origin_timestamp,
            "kind": self.kind,
            "provenance": self.provenance,
            "actor": self.actor,
            "target": self.target,
            "origin": self.origin,
            "attributes": dict(self.attributes),
            "severity": self.severity,
            "time_basis": self.time_basis,
            "clock_offset": self.clock_offset,
        }
        if raw:
            return data
        data["origin_timestamp"] = self.origin_timestamp.isoformat()
        data["provenance"] = self.provenance.to_dict()
        data["timestamp"] = self.timestamp.isoformat()
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Event":
        data = dict(data)
        data.pop("timestamp", None)  # derived, never authoritative
        stamp = data["origin_timestamp"]
        if isinstance(stamp, str):
            data["origin_timestamp"] = datetime.fromisoformat(stamp)
        prov = data["provenance"]
        if isinstance(prov, dict):
            data["provenance"] = Provenance.from_dict(prov)
        return cls(**data)

    def digest(self) -> str:
        """Content hash, stable across processes and round trips.

        This is the handle the ledger uses to refer to an event without
        copying it, so a custody record can say "finding X was derived from
        these three events" and that claim survives the events being
        re-exported later.
        """
        return digest(self.to_dict())

    def summary(self) -> str:
        who = self.actor or "?"
        where = self.origin or "local"
        what = f" {self.target}" if self.target else ""
        return f"{self.kind} {who}{what} from {where}"
