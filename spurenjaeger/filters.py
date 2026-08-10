"""Event filtering, shared by the CLI and the GUI.

Keeping the predicate here rather than in either front end means the two agree
by construction: `--failures-only` on the command line and the "Failures only"
toggle in the window cannot drift apart. It is also plain Python, so it is
testable without a display.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .models import AuthEvent, NetworkScope


@dataclass(slots=True)
class EventFilter:
    #: free text, matched case-insensitively against the fields below
    query: str = ""
    #: only failed logins and attempts against non-existent accounts
    failures_only: bool = False
    #: only peers on an attached subnet, i.e. those whose MAC is resolvable
    local_only: bool = False
    #: exact matches
    username: str | None = None
    source_ip: str | None = None

    def matches(self, event: AuthEvent) -> bool:
        if self.failures_only and not event.event_type.is_failure:
            return False
        if self.local_only and event.scope is not NetworkScope.LOCAL:
            return False
        if self.username is not None and event.username != self.username:
            return False
        if self.source_ip is not None and event.source_ip != self.source_ip:
            return False

        query = self.query.strip().lower()
        if not query:
            return True
        return query in _haystack(event)

    def apply(self, events: Iterable[AuthEvent]) -> Iterator[AuthEvent]:
        return (event for event in events if self.matches(event))

    @property
    def is_empty(self) -> bool:
        return not (
            self.query.strip()
            or self.failures_only
            or self.local_only
            or self.username
            or self.source_ip
        )


def _haystack(event: AuthEvent) -> str:
    return " ".join(
        part.lower()
        for part in (
            event.username,
            event.target_user,
            event.source_ip,
            event.mac,
            event.service,
            event.event_type.value,
            event.tty,
            event.raw,
        )
        if part
    )
