"""Turning a stream of authentication events into alerts.

Three things are worth telling someone about:

* a burst of failures from one source — the ordinary brute force
* one source trying many different accounts — enumeration or spraying
* a success arriving on the heels of failures — the one that actually matters,
  because it is what a successful brute force looks like from the log side

Windows are measured against the *event's own* timestamp, never the wall
clock. A historical scan of last month's log therefore produces exactly the
same alerts it would have produced live, which is what makes the results
reproducible and the tests meaningful.
"""

from __future__ import annotations

import enum
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .models import AuthEvent, EventType, NetworkScope


class AlertKind(enum.Enum):
    BRUTE_FORCE = "brute_force"
    USER_ENUMERATION = "user_enumeration"
    SUCCESS_AFTER_FAILURES = "success_after_failures"

    @property
    def severity(self) -> int:
        """2 = suspicious, 3 = likely compromise."""
        return 3 if self is AlertKind.SUCCESS_AFTER_FAILURES else 2


@dataclass(slots=True)
class Alert:
    kind: AlertKind
    timestamp: datetime
    source: str
    failures: int
    window_seconds: float
    usernames: tuple[str, ...]
    first_seen: datetime
    last_seen: datetime
    scope: NetworkScope = NetworkScope.NONE
    mac: str | None = None
    #: set on SUCCESS_AFTER_FAILURES: the account that got in
    succeeded_as: str | None = None

    @property
    def severity(self) -> int:
        return self.kind.severity

    @property
    def elapsed_seconds(self) -> float:
        return max((self.last_seen - self.first_seen).total_seconds(), 0.0)

    def summary(self) -> str:
        users = ", ".join(self.usernames[:4])
        if len(self.usernames) > 4:
            users += f", +{len(self.usernames) - 4} more"
        window = f"{self.elapsed_seconds:.0f}s"

        if self.kind is AlertKind.SUCCESS_AFTER_FAILURES:
            text = (
                f"{self.succeeded_as} logged in after {self.failures} failed "
                f"attempt(s) from this source within {window}"
            )
        elif self.kind is AlertKind.USER_ENUMERATION:
            text = (
                f"{len(self.usernames)} different accounts tried in {window} "
                f"({users})"
            )
        else:
            text = f"{self.failures} failed attempts in {window} ({users})"

        if self.mac:
            text += f" [{self.mac}]"
        elif self.scope is NetworkScope.REMOTE:
            text += " [routed, no MAC obtainable]"
        return text

    def to_dict(self) -> dict:
        return {
            "kind": self.kind.value,
            "timestamp": self.timestamp.isoformat(),
            "source": self.source,
            "failures": self.failures,
            "window_seconds": self.window_seconds,
            "elapsed_seconds": self.elapsed_seconds,
            "usernames": list(self.usernames),
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "scope": self.scope.value,
            "mac": self.mac,
            "succeeded_as": self.succeeded_as,
            "summary": self.summary(),
        }


@dataclass(slots=True)
class DetectorConfig:
    #: failures from one source within the window before it counts as a burst
    failure_threshold: int = 5
    #: length of the sliding window, in seconds
    window_seconds: float = 60.0
    #: distinct accounts from one source before it counts as enumeration
    distinct_user_threshold: int = 4
    #: failures that must precede a success for it to look like a break-in
    success_after_failures_threshold: int = 3
    #: an alert of the same kind for the same source is suppressed for this long
    realert_seconds: float = 300.0
    #: cap on tracked sources, so a flood from many addresses cannot grow
    #: memory without bound; the least recently seen source is dropped first
    max_tracked_sources: int = 4096

    def validate(self) -> None:
        if self.failure_threshold < 1:
            raise ValueError("failure_threshold must be at least 1")
        if self.window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        if self.distinct_user_threshold < 1:
            raise ValueError("distinct_user_threshold must be at least 1")
        if self.max_tracked_sources < 1:
            raise ValueError("max_tracked_sources must be at least 1")


@dataclass(slots=True)
class _SourceState:
    #: (timestamp, username) of failures still inside the window
    failures: deque = field(default_factory=deque)
    last_alert: dict = field(default_factory=dict)
    scope: NetworkScope = NetworkScope.NONE
    mac: str | None = None


def source_key(event: AuthEvent) -> str:
    """What counts as "the same origin" for correlation.

    A network peer is its address. A local session has no address, so the tty
    stands in — `sudo` guessing at a terminal is a brute force too, and
    lumping every local session under one key would make it invisible.
    """
    if event.source_ip:
        return event.source_ip
    if event.tty:
        return f"tty:{event.tty}"
    return "local"


class BruteForceDetector:
    """Sliding-window correlation over authentication events.

    Feed events in the order they appear in the log. Each call returns the
    alerts that event triggered, usually none.
    """

    def __init__(self, config: DetectorConfig | None = None) -> None:
        self.config = config or DetectorConfig()
        self.config.validate()
        self._sources: "OrderedDict[str, _SourceState]" = OrderedDict()

    def reset(self) -> None:
        self._sources.clear()

    @property
    def tracked_sources(self) -> int:
        return len(self._sources)

    def feed(self, event: AuthEvent) -> list[Alert]:
        key = source_key(event)
        state = self._state_for(key)
        state.scope = event.scope
        if event.mac:
            state.mac = event.mac

        window = timedelta(seconds=self.config.window_seconds)
        self._prune(state, event.timestamp, window)

        alerts: list[Alert] = []
        if event.event_type.is_failure:
            state.failures.append((event.timestamp, event.username or "?"))
            alerts.extend(self._check_failures(key, state, event))
        elif event.event_type is EventType.LOGIN_SUCCESS:
            alert = self._check_success(key, state, event)
            if alert is not None:
                alerts.append(alert)
        return alerts

    def feed_all(self, events) -> list[Alert]:
        """Convenience for one-shot passes over a finished log."""
        alerts: list[Alert] = []
        for event in events:
            alerts.extend(self.feed(event))
        return alerts

    # -- internals ---------------------------------------------------------
    def _state_for(self, key: str) -> _SourceState:
        state = self._sources.get(key)
        if state is None:
            state = _SourceState()
            self._sources[key] = state
            while len(self._sources) > self.config.max_tracked_sources:
                self._sources.popitem(last=False)
        else:
            self._sources.move_to_end(key)
        return state

    @staticmethod
    def _prune(state: _SourceState, now: datetime, window: timedelta) -> None:
        cutoff = now - window
        while state.failures and state.failures[0][0] < cutoff:
            state.failures.popleft()

    def _suppressed(self, state: _SourceState, kind: AlertKind,
                    now: datetime) -> bool:
        previous = state.last_alert.get(kind)
        if previous is None:
            return False
        return (now - previous).total_seconds() < self.config.realert_seconds

    def _build(self, kind: AlertKind, key: str, state: _SourceState,
               event: AuthEvent, succeeded_as: str | None = None) -> Alert:
        state.last_alert[kind] = event.timestamp
        usernames = tuple(dict.fromkeys(name for _stamp, name in state.failures))
        return Alert(
            kind=kind,
            timestamp=event.timestamp,
            source=key,
            failures=len(state.failures),
            window_seconds=self.config.window_seconds,
            usernames=usernames,
            first_seen=state.failures[0][0] if state.failures else event.timestamp,
            last_seen=state.failures[-1][0] if state.failures else event.timestamp,
            scope=state.scope,
            mac=state.mac,
            succeeded_as=succeeded_as,
        )

    def _check_failures(self, key: str, state: _SourceState,
                        event: AuthEvent) -> list[Alert]:
        alerts: list[Alert] = []
        distinct = {name for _stamp, name in state.failures}

        if (len(state.failures) >= self.config.failure_threshold
                and not self._suppressed(state, AlertKind.BRUTE_FORCE,
                                         event.timestamp)):
            alerts.append(self._build(AlertKind.BRUTE_FORCE, key, state, event))

        if (len(distinct) >= self.config.distinct_user_threshold
                and not self._suppressed(state, AlertKind.USER_ENUMERATION,
                                         event.timestamp)):
            alerts.append(
                self._build(AlertKind.USER_ENUMERATION, key, state, event)
            )
        return alerts

    def _check_success(self, key: str, state: _SourceState,
                       event: AuthEvent) -> Alert | None:
        if len(state.failures) < self.config.success_after_failures_threshold:
            return None
        if self._suppressed(state, AlertKind.SUCCESS_AFTER_FAILURES,
                            event.timestamp):
            return None
        return self._build(
            AlertKind.SUCCESS_AFTER_FAILURES, key, state, event,
            succeeded_as=event.username or "?",
        )
