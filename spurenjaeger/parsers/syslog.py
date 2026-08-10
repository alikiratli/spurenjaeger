"""Syslog line framing: split a raw log line into timestamp / host / tag / message.

Debian based systems (Kali included) ship two timestamp flavours in
/var/log/auth.log depending on the rsyslog template in use:

    Aug 10 12:34:56 kali sshd[1234]: Accepted password for root from ...
    2026-08-10T12:34:56.789012+02:00 kali sshd[1234]: Accepted password for ...

The traditional BSD format carries no year, so it is inferred from a reference
point (defaults to "now"), rolling back one year when that would put the entry
in the future.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta

_TRADITIONAL_TS = r"(?P<ts>[A-Z][a-z]{2}\s{1,2}\d{1,2}\s+\d{2}:\d{2}:\d{2})"
_ISO_TS = r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
_TAIL = r"\s+(?P<host>\S+)\s+(?P<tag>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<message>.*)$"

_TRADITIONAL_RE = re.compile(r"^" + _TRADITIONAL_TS + _TAIL)
_ISO_RE = re.compile(r"^" + _ISO_TS + _TAIL)

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


@dataclass(slots=True)
class SyslogLine:
    timestamp: datetime
    host: str
    tag: str
    pid: int | None
    message: str
    raw: str


def _parse_traditional_timestamp(value: str, reference: datetime) -> datetime:
    month_name, rest = value.split(maxsplit=1)
    day_str, clock = rest.split(maxsplit=1)
    hour, minute, second = (int(part) for part in clock.split(":"))
    stamp = datetime(
        reference.year,
        _MONTHS[month_name],
        int(day_str),
        hour,
        minute,
        second,
        tzinfo=reference.tzinfo,
    )
    # No year in the log: a stamp noticeably in the future belongs to last year.
    if stamp - reference > timedelta(days=1):
        stamp = stamp.replace(year=reference.year - 1)
    return stamp


def _parse_iso_timestamp(value: str, reference: datetime) -> datetime:
    value = value.replace(",", ".")
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        # rsyslog can be configured to emit ISO stamps without an offset. Every
        # timestamp this module returns must be aware, or a file mixing the two
        # formats would make the two uncomparable the moment anything tries to
        # subtract them.
        stamp = stamp.replace(tzinfo=reference.tzinfo)
    return stamp


def parse_syslog_line(line: str, reference: datetime | None = None) -> SyslogLine | None:
    """Return the framed line, or None when it is not a syslog record we handle."""
    raw = line.rstrip("\n")
    if not raw.strip():
        return None

    reference = reference or datetime.now().astimezone()

    match = _ISO_RE.match(raw)
    if match:
        timestamp = _parse_iso_timestamp(match.group("ts"), reference)
    else:
        match = _TRADITIONAL_RE.match(raw)
        if not match:
            return None
        timestamp = _parse_traditional_timestamp(match.group("ts"), reference)

    pid = match.group("pid")
    return SyslogLine(
        timestamp=timestamp,
        host=match.group("host"),
        tag=match.group("tag"),
        pid=int(pid) if pid else None,
        message=match.group("message"),
        raw=raw,
    )
