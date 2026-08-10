"""GTK front end tests.

Skipped wherever the bindings or a display are missing, so the suite still runs
on a headless build machine or a Windows checkout. To run them under Xvfb:

    xvfb-run -a python -m pytest tests/test_gui.py
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta

import pytest

from spurenjaeger.models import AuthEvent, EventType, NetworkScope

gtk_missing = None
try:
    import gi

    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk

    if not Gtk.init_check([])[0]:
        gtk_missing = "no display available"
except (ImportError, ValueError) as error:  # pragma: no cover - env dependent
    gtk_missing = f"PyGObject/GTK3 unavailable ({error})"

if gtk_missing is None and not os.environ.get("DISPLAY"):
    gtk_missing = "no DISPLAY set"

pytestmark = pytest.mark.skipif(bool(gtk_missing), reason=gtk_missing or "")

if not gtk_missing:
    from spurenjaeger.gui.app import _as_path
    from spurenjaeger.gui.details import DetailPane
    from spurenjaeger.gui.eventtable import EventTable
    from spurenjaeger.gui.window import MainWindow

BASE = datetime(2026, 8, 10, 22, 0, 0)


def event(minutes: int, **overrides) -> AuthEvent:
    defaults = dict(
        timestamp=BASE + timedelta(minutes=minutes),
        event_type=EventType.LOGIN_FAILURE,
        service="sshd",
        raw="Aug 10 22:00:00 kali sshd[1]: Failed password for root from "
            "203.0.113.19 port 40000 ssh2",
        username="root",
        source_ip="203.0.113.19",
        scope=NetworkScope.REMOTE,
    )
    defaults.update(overrides)
    return AuthEvent(**defaults)


@pytest.fixture
def events() -> list[AuthEvent]:
    return [
        event(0),
        event(1, event_type=EventType.INVALID_USER, username="admin",
              invalid_user=True),
        event(2, event_type=EventType.LOGIN_SUCCESS, username="kali",
              source_ip="192.168.1.42", scope=NetworkScope.LOCAL,
              mac="a4:83:e7:2b:19:c0", mac_source="iproute", method="publickey"),
        event(3, event_type=EventType.PRIVILEGE_ESCALATION, service="sudo",
              username="kali", target_user="root", tty="pts/0",
              source_ip=None, scope=NetworkScope.NONE),
    ]


@pytest.fixture
def table(events):
    selected: list[AuthEvent | None] = []
    widget = EventTable(on_select=selected.append)
    widget.append_many(events)
    widget.selected = selected  # type: ignore[attr-defined]
    return widget


def test_table_holds_every_event(table, events):
    assert len(table.events) == len(events)
    assert table.visible_count == len(events)


def test_failures_filter(table):
    table.set_filter(failures_only=True)
    assert table.visible_count == 2
    assert all(e.event_type.is_failure for e in table.visible_events)


def test_local_filter_keeps_only_resolvable_peers(table):
    table.set_filter(local_only=True)
    assert [e.mac for e in table.visible_events] == ["a4:83:e7:2b:19:c0"]


def test_text_filter_matches_mac_case_insensitively(table):
    table.set_filter(query="A4:83:E7")
    assert table.visible_count == 1


def test_filters_are_cleared_again(table, events):
    table.set_filter(failures_only=True, local_only=True, query="root")
    table.set_filter(failures_only=False, local_only=False, query="")
    assert table.visible_count == len(events)


def test_selection_reports_the_right_event(table, events):
    table.view.get_selection().select_path(Gtk.TreePath.new_from_string("2"))
    assert table.selected_event() is events[2]
    assert table.selected[-1] is events[2]


def test_clear_resets_everything(table):
    table.clear()
    assert table.events == []
    assert table.visible_count == 0
    assert table.selected[-1] is None


def test_detail_pane_renders_each_scope(events):
    pane = DetailPane()
    for item in events:
        pane.show_event(item)   # must not raise for any scope
    pane.show_event(None)


@pytest.fixture(scope="session")
def app():
    """One application per session: the id can only be exported on the bus once."""
    application = Gtk.Application(application_id="org.spurenjaeger.Test")
    application.register()
    return application


@pytest.fixture
def window(app, tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("", encoding="utf-8")
    win = MainWindow(application=app, log_path=log)
    yield win
    win.destroy()


def test_window_starts_stopped(window):
    assert not window.monitor.running
    assert not window.start_button.get_active()


def test_window_reports_its_source(window, tmp_path):
    assert str(tmp_path / "auth.log") in window.monitor.describe_source()


def test_missing_log_file_surfaces_an_error(window, tmp_path):
    window.monitor.log_path = tmp_path / "gone.log"
    window.start_button.set_active(True)
    assert not window.start_button.get_active(), "must not enter monitoring state"
    assert window.info_bar.get_visible()
    assert not window.monitor.running


@pytest.mark.parametrize("value,expected", [
    ("/var/log/auth.log", "/var/log/auth.log"),
    (b"/var/log/auth.log", "/var/log/auth.log"),
    # A GVariant bytestring unpacks to a list of ints; Path() rejects it, so
    # --log used to crash the GUI on startup.
    (list(b"/var/log/auth.log"), "/var/log/auth.log"),
    (None, None),
    ("", None),
])
def test_log_option_accepts_every_glib_shape(value, expected):
    result = _as_path(value)
    assert (str(result) if result is not None else None) == expected


def test_status_line_counts_events(window, events):
    window.table.append_many(events)
    window._update_status()
    text = window.status_label.get_text()
    assert "4 event(s)" in text
    assert "1 successful" in text
    assert "2 failed" in text
    assert "1 with a resolved MAC" in text


def burst(count: int) -> list[AuthEvent]:
    """Failures seconds apart, so they land inside the correlation window."""
    return [
        event(0, timestamp=BASE + timedelta(seconds=i), username=f"user{i}")
        for i in range(count)
    ]


def test_alerts_are_raised_and_surfaced(window):
    window.table.append_many(burst(6))
    window._recompute_alerts()
    assert window.alerts, "a burst of six failures should alert"
    assert window.alert_bar.get_visible()
    assert window._alert_label.get_text()


def test_status_line_mentions_alerts(window):
    window.table.append_many(burst(6))
    window._recompute_alerts()
    window._update_status()
    assert "alert(s)" in window.status_label.get_text()


def test_quiet_log_raises_nothing(window, events):
    window.table.append_many(events)
    window._recompute_alerts()
    assert window.alerts == []
    assert not window.alert_bar.get_visible()


def test_clear_forgets_alerts(window):
    window.table.append_many(burst(6))
    window._recompute_alerts()
    assert window.alerts
    window._on_clear(None)
    assert window.alerts == []
    assert window.detector.tracked_sources == 0
    assert not window.alert_bar.get_visible()


def test_recompute_is_idempotent(window):
    window.table.append_many(burst(6))
    window._recompute_alerts()
    first = len(window.alerts)
    window._recompute_alerts()
    assert len(window.alerts) == first, "re-running must not duplicate alerts"
