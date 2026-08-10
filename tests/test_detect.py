"""Sliding-window brute force correlation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from spurenjaeger.detect import (
    AlertKind,
    BruteForceDetector,
    DetectorConfig,
    source_key,
)
from spurenjaeger.models import AuthEvent, EventType, NetworkScope

BASE = datetime(2026, 8, 10, 22, 0, 0, tzinfo=timezone.utc)


def event(offset_seconds: float, *, failure: bool = True, user: str = "root",
          ip: str | None = "203.0.113.19", **overrides) -> AuthEvent:
    defaults = dict(
        timestamp=BASE + timedelta(seconds=offset_seconds),
        event_type=EventType.LOGIN_FAILURE if failure else EventType.LOGIN_SUCCESS,
        service="sshd",
        raw="synthetic",
        username=user,
        source_ip=ip,
        scope=NetworkScope.REMOTE if ip else NetworkScope.NONE,
    )
    defaults.update(overrides)
    return AuthEvent(**defaults)


@pytest.fixture
def detector() -> BruteForceDetector:
    return BruteForceDetector(DetectorConfig(
        failure_threshold=5,
        window_seconds=60.0,
        distinct_user_threshold=4,
        success_after_failures_threshold=3,
        realert_seconds=300.0,
    ))


# -- brute force -----------------------------------------------------------
def test_below_threshold_is_silent(detector):
    alerts = detector.feed_all(event(i) for i in range(4))
    assert alerts == []


def test_threshold_fires_once(detector):
    alerts = detector.feed_all(event(i) for i in range(5))
    assert len(alerts) == 1
    assert alerts[0].kind is AlertKind.BRUTE_FORCE
    assert alerts[0].failures == 5
    assert alerts[0].source == "203.0.113.19"


def test_further_failures_do_not_re_alert_immediately(detector):
    alerts = detector.feed_all(event(i) for i in range(20))
    kinds = [a.kind for a in alerts if a.kind is AlertKind.BRUTE_FORCE]
    assert len(kinds) == 1, "one burst should produce one alert"


def test_re_alerts_after_the_cooldown(detector):
    detector.feed_all(event(i) for i in range(5))          # first alert at t=4
    later = [event(400 + i) for i in range(5)]             # well past 300s
    alerts = [a for a in detector.feed_all(later)
              if a.kind is AlertKind.BRUTE_FORCE]
    assert len(alerts) == 1


def test_failures_spread_beyond_the_window_never_fire(detector):
    # Five failures, but 30s apart, so at most three ever sit in a 60s window.
    alerts = detector.feed_all(event(i * 30) for i in range(5))
    assert alerts == []


def test_window_slides_rather_than_resets(detector):
    # Four at t=0..3, then one at t=59: all five are inside the 60s window.
    events = [event(i) for i in range(4)] + [event(59)]
    alerts = [a for a in detector.feed_all(events)
              if a.kind is AlertKind.BRUTE_FORCE]
    assert len(alerts) == 1


def test_sources_are_tracked_separately(detector):
    events = []
    for i in range(4):
        events.append(event(i, ip="203.0.113.19"))
        events.append(event(i, ip="198.51.100.7"))
    assert detector.feed_all(events) == []
    assert detector.tracked_sources == 2


def test_successes_do_not_count_as_failures(detector):
    # Four failures is under the threshold of five; the successes padding them
    # out must not make up the difference.
    events = [event(0), event(1), event(2), event(3)]
    events += [event(4 + i, failure=False) for i in range(6)]
    assert [a for a in detector.feed_all(events)
            if a.kind is AlertKind.BRUTE_FORCE] == []


# -- user enumeration ------------------------------------------------------
def test_many_accounts_from_one_source(detector):
    events = [event(i, user=name)
              for i, name in enumerate(["root", "admin", "test", "oracle"])]
    alerts = [a for a in detector.feed_all(events)
              if a.kind is AlertKind.USER_ENUMERATION]
    assert len(alerts) == 1
    assert set(alerts[0].usernames) == {"root", "admin", "test", "oracle"}


def test_same_account_repeatedly_is_not_enumeration(detector):
    alerts = [a for a in detector.feed_all(event(i) for i in range(10))
              if a.kind is AlertKind.USER_ENUMERATION]
    assert alerts == []


# -- success after failures ------------------------------------------------
def test_success_after_failures_is_flagged(detector):
    events = [event(i) for i in range(3)]
    events.append(event(4, failure=False, user="kali"))
    alerts = [a for a in detector.feed_all(events)
              if a.kind is AlertKind.SUCCESS_AFTER_FAILURES]
    assert len(alerts) == 1
    assert alerts[0].succeeded_as == "kali"
    assert alerts[0].severity == 3


def test_success_without_enough_failures_is_not_flagged(detector):
    events = [event(0), event(1), event(2, failure=False)]
    assert [a for a in detector.feed_all(events)
            if a.kind is AlertKind.SUCCESS_AFTER_FAILURES] == []


def test_success_long_after_failures_is_not_flagged(detector):
    events = [event(i) for i in range(3)]
    events.append(event(600, failure=False))   # window has long since emptied
    assert [a for a in detector.feed_all(events)
            if a.kind is AlertKind.SUCCESS_AFTER_FAILURES] == []


# -- local sessions --------------------------------------------------------
def test_local_sudo_failures_are_correlated_by_tty():
    detector = BruteForceDetector(DetectorConfig(failure_threshold=3))
    events = [event(i, ip=None, tty="pts/0", service="sudo", user="kali")
              for i in range(3)]
    alerts = detector.feed_all(events)
    assert len(alerts) == 1
    assert alerts[0].source == "tty:pts/0"


def test_source_key_prefers_ip_then_tty_then_local():
    assert source_key(event(0)) == "203.0.113.19"
    assert source_key(event(0, ip=None, tty="pts/1")) == "tty:pts/1"
    assert source_key(event(0, ip=None)) == "local"


# -- bookkeeping -----------------------------------------------------------
def test_tracked_sources_are_capped():
    detector = BruteForceDetector(DetectorConfig(max_tracked_sources=10))
    detector.feed_all(event(0, ip=f"203.0.113.{i}") for i in range(50))
    assert detector.tracked_sources == 10


def test_mac_is_carried_into_the_alert():
    detector = BruteForceDetector(DetectorConfig(failure_threshold=2))
    events = [
        event(0, ip="192.168.1.42", scope=NetworkScope.LOCAL,
              mac="a4:83:e7:2b:19:c0"),
        event(1, ip="192.168.1.42", scope=NetworkScope.LOCAL,
              mac="a4:83:e7:2b:19:c0"),
    ]
    alert = detector.feed_all(events)[0]
    assert alert.mac == "a4:83:e7:2b:19:c0"
    assert "a4:83:e7:2b:19:c0" in alert.summary()


def test_routed_alert_says_no_mac_is_obtainable():
    detector = BruteForceDetector(DetectorConfig(failure_threshold=2))
    alert = detector.feed_all([event(0), event(1)])[0]
    assert alert.mac is None
    assert "no MAC obtainable" in alert.summary()


def test_alert_serialises():
    detector = BruteForceDetector(DetectorConfig(failure_threshold=2))
    alert = detector.feed_all([event(0), event(1)])[0]
    data = alert.to_dict()
    assert data["kind"] == "brute_force"
    assert data["failures"] == 2
    assert data["source"] == "203.0.113.19"
    assert isinstance(data["usernames"], list)


def test_reset_forgets_everything(detector):
    detector.feed_all(event(i) for i in range(4))
    detector.reset()
    assert detector.tracked_sources == 0
    assert detector.feed_all(event(i) for i in range(4)) == []


@pytest.mark.parametrize("config,message", [
    (DetectorConfig(failure_threshold=0), "failure_threshold"),
    (DetectorConfig(window_seconds=0), "window_seconds"),
    (DetectorConfig(distinct_user_threshold=0), "distinct_user_threshold"),
    (DetectorConfig(max_tracked_sources=0), "max_tracked_sources"),
])
def test_nonsense_configuration_is_rejected(config, message):
    with pytest.raises(ValueError, match=message):
        BruteForceDetector(config)
