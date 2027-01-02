"""Journal source: which records are asked for, and what becomes of them."""

from __future__ import annotations

import json

from spurenjaeger.models import EventType
from spurenjaeger.parsers import AuthLogParser
from spurenjaeger.parsers.rules import KNOWN_TAGS
from spurenjaeger.sources.journal import DEFAULT_IDENTIFIERS, JournalSource, _build_command


def _record(identifier: str, message: str) -> str:
    return json.dumps({
        "__REALTIME_TIMESTAMP": "1786400000000000",
        "_HOSTNAME": "arch",
        "SYSLOG_IDENTIFIER": identifier,
        "SYSLOG_PID": "4242",
        "MESSAGE": message,
    })


def test_split_openssh_daemons_are_requested():
    """OpenSSH 9.8+ logs logins as sshd-session, not sshd.

    journalctl matches identifiers exactly, so asking for "sshd" alone returns
    no login at all on Arch and every other distribution with a current sshd.
    """
    command = _build_command(DEFAULT_IDENTIFIERS, False, None, None)
    for identifier in ("sshd", "sshd-session", "sshd-auth"):
        assert f"--identifier={identifier}" in command


def test_every_tag_the_parser_knows_is_requested():
    assert KNOWN_TAGS <= set(DEFAULT_IDENTIFIERS)


def test_sshd_session_record_becomes_a_login_event():
    line = JournalSource._decode(_record(
        "sshd-session",
        "Failed password for invalid user admin from 203.0.113.7 port 40022 ssh2",
    ))
    event = AuthLogParser().parse(line)
    assert event is not None
    assert event.event_type is EventType.LOGIN_FAILURE
    assert event.service == "sshd"
    assert event.source_ip == "203.0.113.7"
