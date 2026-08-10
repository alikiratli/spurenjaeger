"""Log line -> AuthEvent translation."""

from __future__ import annotations

from datetime import datetime

from ..models import AuthEvent
from .rules import RULES_BY_SERVICE, fields_from_match, normalise_tag
from .syslog import SyslogLine, parse_syslog_line

__all__ = ["AuthLogParser", "SyslogLine", "parse_syslog_line"]


class AuthLogParser:
    """Stateless translator from raw auth-log lines to AuthEvent objects.

    Lines that are well-formed syslog but carry no authentication meaning
    (SSH key negotiation noise, cron session churn, ...) yield None. That is
    the normal case for most of the file, so callers should simply skip them.
    """

    def __init__(self, services: set[str] | None = None) -> None:
        #: restrict parsing to a subset of daemons; None means all known ones
        self.services = services

    def parse(self, line: str, reference: datetime | None = None) -> AuthEvent | None:
        framed = parse_syslog_line(line, reference=reference)
        if framed is None:
            return None
        return self.parse_framed(framed)

    def parse_framed(self, framed: SyslogLine) -> AuthEvent | None:
        service = normalise_tag(framed.tag)
        if self.services is not None and service not in self.services:
            return None

        rules = RULES_BY_SERVICE.get(service)
        if not rules:
            return None

        for rule in rules:
            match = rule.pattern.match(framed.message)
            if not match:
                continue
            values = fields_from_match(match, rule)
            return AuthEvent(
                timestamp=framed.timestamp,
                event_type=rule.event_type,
                service=service,
                raw=framed.raw,
                host=framed.host,
                pid=framed.pid,
                invalid_user=rule.invalid_user,
                **values,  # type: ignore[arg-type]
            )
        return None

    def parse_stream(self, lines, reference: datetime | None = None):
        """Yield every AuthEvent found in an iterable of raw lines."""
        for line in lines:
            event = self.parse(line, reference=reference)
            if event is not None:
                yield event
