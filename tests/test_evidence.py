"""Neutral event schema, canonical hashing, and the auth-log adapters."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

import pytest

from spurenjaeger.detect import Alert, AlertKind
from spurenjaeger.evidence import (
    Event,
    Provenance,
    TimeBasis,
    canonical_bytes,
    digest,
    ensure_utc,
    file_digest,
    from_alert,
    from_auth_event,
)
from spurenjaeger.models import AuthEvent, EventType, NetworkScope

BASE = datetime(2026, 8, 27, 21, 0, 0, tzinfo=timezone.utc)


def event(**overrides) -> Event:
    defaults = dict(
        origin_timestamp=BASE,
        kind="auth.login_failure",
        provenance=Provenance(evidence_id="auth.log", locator="auth.log:12"),
        actor="root",
        origin="203.0.113.19",
        severity=2,
    )
    defaults.update(overrides)
    return Event(**defaults)


# -- canonical hashing -----------------------------------------------------
def test_key_order_does_not_change_the_hash():
    assert digest({"a": 1, "b": 2}) == digest({"b": 2, "a": 1})


def test_whitespace_is_not_encoded():
    assert canonical_bytes({"a": 1, "b": [2, 3]}) == b'{"a":1,"b":[2,3]}'


def test_non_ascii_is_encoded_literally():
    # A Turkish username must hash the same as it reads, not as escapes.
    assert "şirin".encode("utf-8") in canonical_bytes({"user": "şirin"})


def test_file_digest_matches_hashlib(tmp_path):
    target = tmp_path / "image.raw"
    target.write_bytes(b"x" * (3 * 1024 * 1024 + 17))  # crosses the chunk size
    assert file_digest(target) == hashlib.sha256(target.read_bytes()).hexdigest()


# -- time handling ---------------------------------------------------------
def test_naive_timestamps_are_read_as_utc():
    assert ensure_utc(datetime(2026, 1, 1, 12, 0)).tzinfo is timezone.utc


def test_aware_timestamps_are_converted_not_relabelled():
    stamp = datetime(2026, 1, 1, 12, 0, tzinfo=timezone(timedelta(hours=3)))
    assert ensure_utc(stamp) == datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)


def test_constructor_normalises_to_utc():
    assert event(origin_timestamp=datetime(2026, 8, 27, 21, 0)).origin_timestamp \
        == BASE


def test_offset_shifts_the_timeline_but_not_the_stated_time():
    skewed = event(clock_offset=-90.0)
    assert skewed.origin_timestamp == BASE
    assert skewed.timestamp == BASE - timedelta(seconds=90)


def test_with_offset_leaves_the_original_alone():
    original = event()
    corrected = original.with_offset(42.0)
    assert original.clock_offset == 0.0
    assert corrected.clock_offset == 42.0
    assert corrected.timestamp == BASE + timedelta(seconds=42)


def test_uncorrected_event_reports_the_stated_time():
    assert event().timestamp == event().origin_timestamp


# -- schema ----------------------------------------------------------------
def test_namespace_is_the_part_before_the_dot():
    assert event(kind="fs.file_written").namespace == "fs"


def test_round_trip_preserves_identity():
    original = event(attributes={"service": "sshd", "port": 22})
    restored = Event.from_dict(original.to_dict())
    assert restored.digest() == original.digest()
    assert restored.provenance == original.provenance


def test_digest_changes_when_content_changes():
    assert event().digest() != event(actor="admin").digest()


def test_derived_timestamp_is_not_authoritative_on_import():
    payload = event(clock_offset=60.0).to_dict()
    payload["timestamp"] = "1970-01-01T00:00:00+00:00"  # a stale export
    restored = Event.from_dict(payload)
    assert restored.timestamp == BASE + timedelta(seconds=60)


# -- adapters --------------------------------------------------------------
def auth_event(**overrides) -> AuthEvent:
    defaults = dict(
        timestamp=BASE,
        event_type=EventType.LOGIN_FAILURE,
        service="sshd",
        raw="Aug 27 21:00:00 host sshd[1]: Failed password for root",
        username="root",
        source_ip="203.0.113.19",
        scope=NetworkScope.REMOTE,
    )
    defaults.update(overrides)
    return AuthEvent(**defaults)


def test_auth_event_maps_onto_the_neutral_schema():
    converted = from_auth_event(auth_event(), "auth.log", locator="auth.log:12")
    assert converted.kind == "auth.login_failure"
    assert converted.actor == "root"
    assert converted.origin == "203.0.113.19"
    assert converted.severity == 2
    assert converted.attributes["service"] == "sshd"
    assert converted.provenance.locator == "auth.log:12"


def test_local_session_falls_back_to_the_terminal_as_origin():
    local = auth_event(source_ip=None, tty="pts/3", scope=NetworkScope.NONE)
    assert from_auth_event(local, "auth.log").origin == "pts/3"


def test_unset_optional_fields_are_left_out_of_attributes():
    attributes = from_auth_event(auth_event(), "auth.log").attributes
    assert "command" not in attributes
    assert "mac" not in attributes


def test_raw_line_is_pinned_by_digest():
    original = auth_event()
    converted = from_auth_event(original, "auth.log")
    assert converted.provenance.raw_digest == digest(original.raw)


def test_privilege_escalation_keeps_both_accounts():
    escalation = auth_event(
        event_type=EventType.PRIVILEGE_ESCALATION,
        username="ali", target_user="root", source_ip=None, tty="pts/1",
    )
    converted = from_auth_event(escalation, "auth.log")
    assert (converted.actor, converted.target) == ("ali", "root")


def test_alerts_enter_the_timeline_as_conclusions():
    alert = Alert(
        kind=AlertKind.SUCCESS_AFTER_FAILURES,
        timestamp=BASE,
        source="203.0.113.19",
        failures=4,
        window_seconds=60.0,
        usernames=("root", "admin"),
        first_seen=BASE - timedelta(seconds=30),
        last_seen=BASE,
        scope=NetworkScope.REMOTE,
        succeeded_as="root",
    )
    converted = from_alert(alert, "auth.log")
    assert converted.kind == "alert.success_after_failures"
    assert converted.namespace == "alert"
    assert converted.time_basis == TimeBasis.INFERRED
    assert converted.actor == "root"
    assert converted.attributes["usernames"] == ["root", "admin"]
    assert converted.severity == 3


@pytest.mark.parametrize("kind", ["auth.login_success", "fs.file_written"])
def test_summary_is_one_line(kind):
    assert "\n" not in event(kind=kind).summary()
