"""Parser coverage over real-world auth.log shapes."""

from __future__ import annotations

from datetime import datetime

import pytest

from spurenjaeger.models import EventType
from spurenjaeger.parsers import AuthLogParser
from spurenjaeger.parsers.syslog import parse_syslog_line

REFERENCE = datetime(2026, 8, 10, 12, 0, 0).astimezone()


@pytest.fixture
def parser() -> AuthLogParser:
    return AuthLogParser()


def parse(parser: AuthLogParser, line: str):
    return parser.parse(line, reference=REFERENCE)


# -- framing ---------------------------------------------------------------
def test_traditional_timestamp_gets_reference_year():
    framed = parse_syslog_line(
        "Aug 10 12:34:56 kali sshd[1234]: test", reference=REFERENCE
    )
    assert framed is not None
    assert framed.timestamp.year == 2026
    assert framed.host == "kali"
    assert framed.tag == "sshd"
    assert framed.pid == 1234


def test_future_stamp_rolls_back_a_year():
    framed = parse_syslog_line(
        "Dec 31 23:59:59 kali sshd[1]: test", reference=REFERENCE
    )
    assert framed is not None
    assert framed.timestamp.year == 2025


def test_iso_timestamp_format():
    framed = parse_syslog_line(
        "2026-08-10T12:34:56.123456+02:00 kali sshd[7]: test", reference=REFERENCE
    )
    assert framed is not None
    assert framed.timestamp.year == 2026
    assert framed.timestamp.minute == 34


def test_non_syslog_line_is_ignored():
    assert parse_syslog_line("this is not a log line") is None
    assert parse_syslog_line("") is None


# -- sshd ------------------------------------------------------------------
def test_accepted_password(parser):
    event = parse(parser, "Aug 10 12:34:56 kali sshd[1234]: "
                          "Accepted password for root from 192.168.1.50 port 54321 ssh2")
    assert event.event_type is EventType.LOGIN_SUCCESS
    assert event.username == "root"
    assert event.source_ip == "192.168.1.50"
    assert event.source_port == 54321
    assert event.method == "password"


def test_accepted_publickey(parser):
    event = parse(parser, "Aug 10 12:34:56 kali sshd[9]: Accepted publickey for kali "
                          "from 10.0.0.5 port 4444 ssh2: RSA SHA256:abc")
    assert event.event_type is EventType.LOGIN_SUCCESS
    assert event.method == "publickey"


def test_failed_password_existing_user(parser):
    event = parse(parser, "Aug 10 12:35:01 kali sshd[1235]: "
                          "Failed password for root from 203.0.113.7 port 5555 ssh2")
    assert event.event_type is EventType.LOGIN_FAILURE
    assert event.invalid_user is False
    assert event.username == "root"


def test_failed_password_invalid_user(parser):
    event = parse(parser, "Aug 10 12:35:01 kali sshd[1235]: Failed password for "
                          "invalid user admin from 203.0.113.7 port 5555 ssh2")
    assert event.event_type is EventType.LOGIN_FAILURE
    assert event.invalid_user is True
    assert event.username == "admin"


def test_invalid_user_line(parser):
    event = parse(parser, "Aug 10 12:36:00 kali sshd[1236]: "
                          "Invalid user test from 198.51.100.3 port 6666")
    assert event.event_type is EventType.INVALID_USER
    assert event.username == "test"
    assert event.source_port == 6666


def test_connection_closed_preauth(parser):
    event = parse(parser, "Aug 10 12:37:00 kali sshd[1237]: Connection closed by "
                          "authenticating user root 192.168.1.9 port 1234 [preauth]")
    assert event.event_type is EventType.CONNECTION_CLOSED
    assert event.source_ip == "192.168.1.9"


def test_session_opened(parser):
    event = parse(parser, "Aug 10 12:38:00 kali sshd[1238]: pam_unix(sshd:session): "
                          "session opened for user root(uid=0) by (uid=0)")
    assert event.event_type is EventType.SESSION_OPENED
    assert event.username == "root"


def test_max_auth_attempts(parser):
    event = parse(parser, "Aug 10 12:39:00 kali sshd[9]: error: maximum authentication "
                          "attempts exceeded for root from 45.155.205.233 port 40 ssh2")
    assert event.event_type is EventType.LOGIN_FAILURE
    assert event.source_ip == "45.155.205.233"


# -- sudo / su / login -----------------------------------------------------
def test_sudo_command(parser):
    event = parse(parser, "Aug 10 12:40:00 kali sudo:     kali : TTY=pts/0 ; "
                          "PWD=/home/kali ; USER=root ; COMMAND=/usr/bin/apt update")
    assert event.event_type is EventType.PRIVILEGE_ESCALATION
    assert event.username == "kali"
    assert event.target_user == "root"
    assert event.tty == "pts/0"
    assert event.command == "/usr/bin/apt update"


def test_sudo_auth_failure(parser):
    event = parse(parser, "Aug 10 12:41:00 kali sudo: pam_unix(sudo:auth): "
                          "authentication failure; logname=kali uid=1000 euid=0 "
                          "tty=/dev/pts/0 ruser=kali rhost=  user=kali")
    assert event.event_type is EventType.LOGIN_FAILURE
    assert event.username == "kali"


def test_su_failure(parser):
    event = parse(parser, "Aug 10 12:42:00 kali su[1240]: FAILED SU (to root) kali "
                          "on pts/0")
    assert event.event_type is EventType.LOGIN_FAILURE
    assert event.target_user == "root"
    assert event.username == "kali"


def test_console_login_failure(parser):
    event = parse(parser, "Aug 10 12:43:00 kali login[1241]: FAILED LOGIN (1) on "
                          "'/dev/tty1' FOR 'root', Authentication failure")
    assert event.event_type is EventType.LOGIN_FAILURE
    assert event.username == "root"
    assert event.tty == "/dev/tty1"
    assert event.source_ip is None


# -- noise -----------------------------------------------------------------
@pytest.mark.parametrize("line", [
    "Aug 10 12:44:00 kali CRON[999]: pam_unix(cron:session): session opened for user root",
    "Aug 10 12:44:01 kali sshd[1]: Server listening on 0.0.0.0 port 22.",
    "Aug 10 12:44:02 kali systemd[1]: Started Session 3 of user kali.",
])
def test_uninteresting_lines_yield_nothing(parser, line):
    assert parse(parser, line) is None


def test_stream_skips_noise(parser):
    lines = [
        "Aug 10 12:44:01 kali sshd[1]: Server listening on 0.0.0.0 port 22.",
        "Aug 10 12:34:56 kali sshd[2]: Accepted password for root from 10.0.0.1 port 22 ssh2",
        "garbage",
    ]
    events = list(parser.parse_stream(lines, reference=REFERENCE))
    assert len(events) == 1
    assert events[0].username == "root"
