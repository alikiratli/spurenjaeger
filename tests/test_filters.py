"""The filter predicate shared by the CLI and the GUI."""

from __future__ import annotations

from datetime import datetime

import pytest

from spurenjaeger.filters import EventFilter
from spurenjaeger.models import AuthEvent, EventType, NetworkScope

NOW = datetime(2026, 8, 10, 12, 0, 0)


def make(**overrides) -> AuthEvent:
    defaults = dict(
        timestamp=NOW,
        event_type=EventType.LOGIN_FAILURE,
        service="sshd",
        raw="Aug 10 12:00:00 kali sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2",
        username="root",
        source_ip="10.0.0.5",
        scope=NetworkScope.LOCAL,
        mac="aa:bb:cc:dd:ee:ff",
    )
    defaults.update(overrides)
    return AuthEvent(**defaults)


def test_empty_filter_matches_everything():
    assert EventFilter().is_empty
    assert EventFilter().matches(make())


def test_failures_only():
    filt = EventFilter(failures_only=True)
    assert filt.matches(make(event_type=EventType.LOGIN_FAILURE))
    assert filt.matches(make(event_type=EventType.INVALID_USER))
    assert not filt.matches(make(event_type=EventType.LOGIN_SUCCESS))
    assert not filt.matches(make(event_type=EventType.SESSION_OPENED))


def test_local_only():
    filt = EventFilter(local_only=True)
    assert filt.matches(make(scope=NetworkScope.LOCAL))
    assert not filt.matches(make(scope=NetworkScope.REMOTE))
    assert not filt.matches(make(scope=NetworkScope.NONE))


def test_exact_username_and_ip():
    assert EventFilter(username="root").matches(make())
    assert not EventFilter(username="kali").matches(make())
    assert EventFilter(source_ip="10.0.0.5").matches(make())
    assert not EventFilter(source_ip="10.0.0.6").matches(make())


@pytest.mark.parametrize("query", [
    "root",            # username
    "10.0.0.5",        # ip
    "AA:BB:CC",        # mac, case-insensitive
    "sshd",            # service
    "login_failure",   # event type
    "Failed password", # raw line
])
def test_free_text_searches_all_relevant_fields(query):
    assert EventFilter(query=query).matches(make())


def test_free_text_miss():
    assert not EventFilter(query="postgres").matches(make())


def test_conditions_combine_with_and():
    filt = EventFilter(failures_only=True, local_only=True, query="root")
    assert filt.matches(make())
    assert not filt.matches(make(scope=NetworkScope.REMOTE))
    assert not filt.matches(make(event_type=EventType.LOGIN_SUCCESS))
    assert not filt.matches(make(username="kali", raw="nothing relevant"))


def test_apply_filters_a_sequence():
    events = [
        make(event_type=EventType.LOGIN_SUCCESS),
        make(event_type=EventType.LOGIN_FAILURE),
        make(event_type=EventType.LOGIN_FAILURE, scope=NetworkScope.REMOTE),
    ]
    result = list(EventFilter(failures_only=True, local_only=True).apply(events))
    assert len(result) == 1
    assert result[0].scope is NetworkScope.LOCAL


def test_whitespace_query_is_not_a_filter():
    assert EventFilter(query="   ").is_empty
    assert EventFilter(query="   ").matches(make(raw="anything"))
