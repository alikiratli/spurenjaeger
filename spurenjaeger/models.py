"""Core data types shared by parsers, enrichers, storage and the UI layer."""

from __future__ import annotations

import enum
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


class EventType(enum.Enum):
    """Kind of authentication event extracted from a log line."""

    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILURE = "login_failure"
    INVALID_USER = "invalid_user"
    SESSION_OPENED = "session_opened"
    SESSION_CLOSED = "session_closed"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    LOGOUT = "logout"
    CONNECTION_CLOSED = "connection_closed"

    @property
    def is_failure(self) -> bool:
        return self in (EventType.LOGIN_FAILURE, EventType.INVALID_USER)

    @property
    def severity(self) -> int:
        """0 = informational, 1 = notable, 2 = suspicious."""
        if self.is_failure:
            return 2
        if self in (EventType.LOGIN_SUCCESS, EventType.PRIVILEGE_ESCALATION):
            return 1
        return 0


class NetworkScope(enum.Enum):
    """Where the peer address lives, which decides whether a MAC is obtainable."""

    NONE = "none"          # event carries no source address (local console, sudo)
    LOOPBACK = "loopback"  # 127.0.0.0/8 or ::1
    LOCAL = "local"        # inside one of our interface subnets -> MAC resolvable
    REMOTE = "remote"      # routed traffic -> MAC of the last hop only, never the peer
    UNKNOWN = "unknown"    # could not determine interface subnets

    @property
    def mac_obtainable(self) -> bool:
        return self is NetworkScope.LOCAL


@dataclass(slots=True)
class AuthEvent:
    """A single authentication-relevant occurrence."""

    timestamp: datetime
    event_type: EventType
    service: str
    raw: str
    host: str | None = None
    pid: int | None = None
    username: str | None = None
    target_user: str | None = None
    source_ip: str | None = None
    source_port: int | None = None
    method: str | None = None
    tty: str | None = None
    command: str | None = None
    #: True when the daemon reported the account as non-existent
    invalid_user: bool = False

    # Filled in by the enrichment stage.
    scope: NetworkScope = NetworkScope.NONE
    mac: str | None = None
    mac_source: str | None = None
    mac_note: str | None = None

    # Filled in by storage.
    id: int | None = field(default=None, compare=False)

    @property
    def severity(self) -> int:
        return self.event_type.severity

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat()
        data["event_type"] = self.event_type.value
        data["scope"] = self.scope.value
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AuthEvent":
        data = dict(data)
        data["timestamp"] = datetime.fromisoformat(data["timestamp"])
        data["event_type"] = EventType(data["event_type"])
        data["scope"] = NetworkScope(data.get("scope", "none"))
        return cls(**data)

    def summary(self) -> str:
        """One-line human readable description."""
        who = self.username or "?"
        if self.event_type is EventType.PRIVILEGE_ESCALATION and self.target_user:
            who = f"{who} -> {self.target_user}"
        where = self.source_ip or self.tty or "local"
        if self.mac:
            where = f"{where} [{self.mac}]"
        method = f" ({self.method})" if self.method else ""
        return f"{self.service}: {self.event_type.value} {who} from {where}{method}"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
