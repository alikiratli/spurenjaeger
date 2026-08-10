"""Source selection and the end-to-end pipeline."""

from __future__ import annotations

import pytest

from spurenjaeger.models import EventType, NetworkScope
from spurenjaeger.monitor import Monitor, MonitorError
from spurenjaeger.network.resolver import MacResolver

SAMPLE = """Aug 10 12:34:56 kali sshd[1]: Accepted password for root from 10.0.0.9 port 22 ssh2
Aug 10 12:34:57 kali sshd[2]: Server listening on 0.0.0.0 port 22.
Aug 10 12:35:00 kali sshd[3]: Failed password for invalid user admin from 203.0.113.7 port 40 ssh2
Aug 10 12:36:00 kali sudo:     kali : TTY=pts/0 ; PWD=/home/kali ; USER=root ; COMMAND=/bin/ls
"""


class _OfflineResolver(MacResolver):
    """Never touches the system: classification only, no lookups or probes."""

    def __init__(self):
        super().__init__(probe=False)

    def networks(self, force=False):
        return []

    def table(self, force=False):
        return {}


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text(SAMPLE, encoding="utf-8")
    return path


def test_scan_reads_a_file(log):
    monitor = Monitor(log_path=log, resolver=_OfflineResolver())
    events = monitor.scan(include_rotated=False)
    assert len(events) == 3          # the "Server listening" line is not an event
    assert events[0].event_type is EventType.LOGIN_SUCCESS
    assert events[-1].event_type is EventType.PRIVILEGE_ESCALATION


def test_scan_enriches_every_event(log):
    monitor = Monitor(log_path=log, resolver=_OfflineResolver())
    for event in monitor.scan(include_rotated=False):
        assert event.scope is not None
        if event.source_ip is None:
            assert event.scope is NetworkScope.NONE


def test_missing_explicit_file_is_an_error_not_a_fallback(tmp_path):
    """A requested source must never be silently swapped for another one."""
    monitor = Monitor(log_path=tmp_path / "does-not-exist.log")
    with pytest.raises(MonitorError, match="log file not found"):
        monitor.resolve_source()


def test_explicit_file_wins_over_autodetection(log):
    monitor = Monitor(log_path=log)
    kind, path = monitor.resolve_source()
    assert kind == "file"
    assert path == log


def test_rotated_archives_are_included(tmp_path):
    live = tmp_path / "auth.log"
    live.write_text(
        "Aug 10 12:40:00 kali sshd[9]: Accepted password for kali from 10.0.0.1 port 22 ssh2\n",
        encoding="utf-8",
    )
    (tmp_path / "auth.log.1").write_text(
        "Aug 10 11:00:00 kali sshd[8]: Failed password for root from 10.0.0.2 port 22 ssh2\n",
        encoding="utf-8",
    )
    monitor = Monitor(log_path=live, resolver=_OfflineResolver())

    assert len(monitor.scan(include_rotated=False)) == 1
    with_archive = monitor.scan(include_rotated=True)
    assert len(with_archive) == 2
    assert with_archive[0].source_ip == "10.0.0.2"   # oldest first
