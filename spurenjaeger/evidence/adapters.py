"""Translating what Spurenjaeger already produces into the neutral schema.

This is the seam that turns a single-purpose auth log monitor into one input
among several. Nothing in the existing pipeline changes: AuthEvent stays the
parser's output, and the adapter is applied at the boundary, by whoever wants
to correlate auth events against something else.
"""

from __future__ import annotations

from typing import Any

from ..detect import Alert
from ..models import AuthEvent
from .canonical import digest
from .event import Event, Provenance, TimeBasis

#: what produced the events, recorded so a parser bug has a blast radius
AUTH_COLLECTOR = "spurenjaeger.parsers.AuthLogParser"
DETECTOR_COLLECTOR = "spurenjaeger.detect.BruteForceDetector"


def from_auth_event(event: AuthEvent, evidence_id: str,
                    locator: str | None = None) -> Event:
    """One parsed auth log line as a neutral event.

    The origin is the source address when there is one and the terminal when
    there is not, matching how the detector already decides what counts as
    "the same origin" - two places disagreeing about that would silently
    split one attacker into two.
    """
    attributes: dict[str, Any] = {
        "service": event.service,
        "invalid_user": event.invalid_user,
        "scope": event.scope.value,
    }
    for name in ("host", "pid", "source_port", "method", "tty", "command",
                 "mac", "mac_source", "mac_note"):
        value = getattr(event, name)
        if value is not None:
            attributes[name] = value

    return Event(
        origin_timestamp=event.timestamp,
        kind=f"auth.{event.event_type.value}",
        actor=event.username,
        target=event.target_user,
        origin=event.source_ip or event.tty,
        attributes=attributes,
        severity=event.severity,
        # A syslog line states a time the host believed. It is as trustworthy
        # as that host's clock, which is exactly the point of recording it as
        # "stated" rather than silently treating it as ground truth.
        time_basis=TimeBasis.STATED,
        provenance=Provenance(
            evidence_id=evidence_id,
            locator=locator,
            collector=AUTH_COLLECTOR,
            raw_digest=digest(event.raw) if event.raw else None,
        ),
    )


def from_alert(alert: Alert, evidence_id: str) -> Event:
    """A correlation result as an event in its own right.

    Alerts are conclusions, not observations, so they enter the timeline as
    ``alert.*`` and carry the window they were drawn from. Keeping them in the
    same stream is what will let a later rule correlate an auth alert with a
    disk finding without a second code path.
    """
    return Event(
        origin_timestamp=alert.timestamp,
        kind=f"alert.{alert.kind.value}",
        actor=alert.succeeded_as,
        target=None,
        origin=alert.source,
        attributes={
            "failures": alert.failures,
            "usernames": list(alert.usernames),
            "window_seconds": alert.window_seconds,
            "elapsed_seconds": alert.elapsed_seconds,
            "first_seen": alert.first_seen.isoformat(),
            "last_seen": alert.last_seen.isoformat(),
            "scope": alert.scope.value,
            "mac": alert.mac,
            "summary": alert.summary(),
        },
        severity=alert.severity,
        # Derived from the events it summarises, not stated by any source.
        time_basis=TimeBasis.INFERRED,
        provenance=Provenance(
            evidence_id=evidence_id,
            locator=None,
            collector=DETECTOR_COLLECTOR,
        ),
    )
