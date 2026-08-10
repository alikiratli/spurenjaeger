"""Main application window.

Threading contract: the Monitor runs on its own thread and never touches GTK.
Events reach the UI through Monitor.queue, drained on the main loop by a
GLib timeout; errors arrive through a callback that immediately hands off to
GLib.idle_add. Nothing else crosses the boundary.
"""

from __future__ import annotations

import json
import queue
import threading
from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

from .. import __version__  # noqa: E402
from ..detect import Alert, BruteForceDetector  # noqa: E402
from ..models import AuthEvent, EventType  # noqa: E402
from ..monitor import Monitor, MonitorError  # noqa: E402
from .details import DetailPane  # noqa: E402
from .eventtable import EventTable  # noqa: E402

#: How often the UI drains the monitor queue. Low enough to feel live, high
#: enough that a burst of a thousand lines does not redraw a thousand times.
DRAIN_INTERVAL_MS = 250

#: Upper bound on rows drained per tick, so a log flood cannot freeze the UI.
DRAIN_BATCH = 200

#: Below this the detail pane is considered collapsed and worth reopening.
DETAIL_MIN_HEIGHT = 120
#: How much room a freshly opened detail pane gets.
DETAIL_PREFERRED_HEIGHT = 260
#: Any position past the window height; GTK clamps it to the pane's minimum.
COLLAPSED_POSITION = 10_000


class MainWindow(Gtk.ApplicationWindow):
    def __init__(
        self,
        application: Gtk.Application,
        log_path: Path | None = None,
        use_journal: bool | None = None,
    ) -> None:
        super().__init__(application=application, title="Spurenjäger")
        self.set_default_size(1120, 720)

        self.monitor = Monitor(log_path=log_path, use_journal=use_journal)
        self.monitor.subscribe_error(self._on_monitor_error)
        # Fed only from the main loop — by the queue drain and by the history
        # handler — so the two can never interleave into it.
        self.detector = BruteForceDetector()
        self.alerts: list[Alert] = []
        self._drain_source: int | None = None
        self._loading_history = False

        self._build_header()
        self._build_body()
        self.connect("destroy", self._on_destroy)
        self._refresh_source_label()
        self._update_status()

    # -- construction ------------------------------------------------------
    def _build_header(self) -> None:
        header = Gtk.HeaderBar(show_close_button=True)
        header.set_title("Spurenjäger")
        self.set_titlebar(header)
        self._header = header

        self.start_button = Gtk.ToggleButton()
        self._start_icon = Gtk.Image.new_from_icon_name(
            "media-playback-start-symbolic", Gtk.IconSize.BUTTON
        )
        self.start_button.set_image(self._start_icon)
        self.start_button.set_tooltip_text("Start / stop live monitoring")
        self.start_button.connect("toggled", self._on_start_toggled)
        header.pack_start(self.start_button)

        history_button = Gtk.Button()
        history_button.set_image(
            Gtk.Image.new_from_icon_name("document-open-recent-symbolic",
                                         Gtk.IconSize.BUTTON)
        )
        history_button.set_tooltip_text("Load events already present in the log")
        history_button.connect("clicked", self._on_load_history)
        header.pack_start(history_button)

        menu_button = Gtk.MenuButton()
        menu_button.set_image(
            Gtk.Image.new_from_icon_name("open-menu-symbolic", Gtk.IconSize.BUTTON)
        )
        menu_button.set_popover(self._build_menu())
        header.pack_end(menu_button)

    def _build_menu(self) -> Gtk.Popover:
        popover = Gtk.Popover()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        box.set_margin_top(8)
        box.set_margin_bottom(8)
        box.set_margin_start(8)
        box.set_margin_end(8)

        for label, handler in (
            ("Choose log file…", self._on_choose_file),
            ("Use systemd journal", self._on_use_journal),
            ("Export shown events…", self._on_export),
            ("Clear", self._on_clear),
            ("About", self._on_about),
        ):
            button = Gtk.ModelButton(text=label)
            button.connect("clicked", handler)
            box.pack_start(button, False, False, 0)

        box.show_all()
        popover.add(box)
        return popover

    def _build_body(self) -> None:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.add(root)

        self.info_bar = Gtk.InfoBar()
        self.info_bar.set_message_type(Gtk.MessageType.ERROR)
        self.info_bar.set_show_close_button(True)
        self.info_bar.connect("response", lambda bar, _r: bar.hide())
        self._info_label = Gtk.Label(xalign=0.0)
        self._info_label.set_line_wrap(True)
        self.info_bar.get_content_area().add(self._info_label)
        self.info_bar.set_no_show_all(True)
        root.pack_start(self.info_bar, False, False, 0)

        self.alert_bar = Gtk.InfoBar()
        self.alert_bar.set_message_type(Gtk.MessageType.WARNING)
        self.alert_bar.set_show_close_button(True)
        self.alert_bar.connect("response", lambda bar, _r: bar.hide())
        self._alert_label = Gtk.Label(xalign=0.0)
        self._alert_label.set_line_wrap(True)
        self.alert_bar.get_content_area().add(self._alert_label)
        self.alert_bar.set_no_show_all(True)
        root.pack_start(self.alert_bar, False, False, 0)

        root.pack_start(self._build_filter_bar(), False, False, 0)

        self.details = DetailPane()
        self.table = EventTable(on_select=self._on_event_selected)

        self.paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
        self.paned.pack1(self.table, resize=True, shrink=False)
        self.paned.pack2(self.details, resize=False, shrink=False)
        # Start collapsed: nothing is selected yet, so the table gets the room.
        # GTK clamps this to the detail pane's minimum once it is allocated.
        self.paned.set_position(COLLAPSED_POSITION)
        root.pack_start(self.paned, True, True, 0)

        self.status_label = Gtk.Label(xalign=0.0)
        self.status_label.set_margin_top(4)
        self.status_label.set_margin_bottom(4)
        self.status_label.set_margin_start(12)
        self.status_label.set_margin_end(12)
        root.pack_start(self.status_label, False, False, 0)

    def _build_filter_bar(self) -> Gtk.Box:
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        bar.set_margin_top(8)
        bar.set_margin_bottom(8)
        bar.set_margin_start(12)
        bar.set_margin_end(12)

        self.search = Gtk.SearchEntry()
        self.search.set_placeholder_text("Filter by user, IP, MAC or raw text")
        self.search.connect(
            "search-changed",
            lambda entry: self._apply_filter(query=entry.get_text()),
        )
        bar.pack_start(self.search, True, True, 0)

        self.failures_toggle = Gtk.ToggleButton(label="Failures only")
        self.failures_toggle.set_tooltip_text(
            "Show only failed logins and attempts against non-existent accounts"
        )
        self.failures_toggle.connect(
            "toggled",
            lambda button: self._apply_filter(failures_only=button.get_active()),
        )
        bar.pack_start(self.failures_toggle, False, False, 0)

        self.local_toggle = Gtk.ToggleButton(label="Same subnet only")
        self.local_toggle.set_tooltip_text(
            "Show only peers whose MAC address can actually be resolved"
        )
        self.local_toggle.connect(
            "toggled",
            lambda button: self._apply_filter(local_only=button.get_active()),
        )
        bar.pack_start(self.local_toggle, False, False, 0)

        return bar

    def _on_event_selected(self, event: AuthEvent | None) -> None:
        """Give the detail pane room only when it has something to show.

        `shrink=False` on the second child means GTK clamps the position to the
        pane's own minimum, so pushing the divider all the way down collapses
        the details to a single line rather than hiding them outright.
        """
        self.details.show_event(event)
        height = self.paned.get_allocated_height()
        if height <= 1:
            return  # not laid out yet; the initial position already applies
        if event is None:
            self.paned.set_position(height)
        elif self.paned.get_position() > height - DETAIL_MIN_HEIGHT:
            self.paned.set_position(max(120, height - DETAIL_PREFERRED_HEIGHT))

    # -- monitoring --------------------------------------------------------
    def _on_start_toggled(self, button: Gtk.ToggleButton) -> None:
        if button.get_active():
            self._start_monitoring()
        else:
            self._stop_monitoring()

    def _start_monitoring(self) -> None:
        try:
            self.monitor.resolve_source()
        except MonitorError as error:
            self._show_error(str(error))
            self.start_button.set_active(False)
            return

        self.info_bar.hide()
        self.monitor.start()
        self._drain_source = GLib.timeout_add(DRAIN_INTERVAL_MS, self._drain_queue)
        self._start_icon.set_from_icon_name(
            "media-playback-stop-symbolic", Gtk.IconSize.BUTTON
        )
        self._update_status()

    def _stop_monitoring(self) -> None:
        if self._drain_source is not None:
            GLib.source_remove(self._drain_source)
            self._drain_source = None
        self.monitor.stop()
        self._drain_queue()  # flush whatever arrived just before stopping
        self._start_icon.set_from_icon_name(
            "media-playback-start-symbolic", Gtk.IconSize.BUTTON
        )
        self._update_status()

    def _drain_queue(self) -> bool:
        batch: list[AuthEvent] = []
        while len(batch) < DRAIN_BATCH:
            try:
                batch.append(self.monitor.queue.get_nowait())
            except queue.Empty:
                break
        if batch:
            self.table.append_many(batch)
            new_alerts = []
            for event in batch:
                new_alerts.extend(self.detector.feed(event))
            if new_alerts:
                self.alerts.extend(new_alerts)
                self._show_alert(new_alerts[-1])
            self._update_status()
        return self._drain_source is not None

    def _on_monitor_error(self, error: Exception) -> None:
        # Arrives on the monitor thread: hand straight over to the main loop.
        GLib.idle_add(self._handle_monitor_error, error)

    def _handle_monitor_error(self, error: Exception) -> bool:
        self._show_error(str(error))
        self.start_button.set_active(False)
        return False

    # -- history -----------------------------------------------------------
    def _on_load_history(self, _button) -> None:
        if self._loading_history:
            return
        try:
            self.monitor.resolve_source()
        except MonitorError as error:
            self._show_error(str(error))
            return

        self._loading_history = True
        self._set_status("Reading log history…")

        def worker() -> None:
            try:
                events = self.monitor.scan()
            except Exception as error:  # surfaced on the main loop below
                GLib.idle_add(self._history_failed, error)
                return
            GLib.idle_add(self._history_loaded, events)

        threading.Thread(target=worker, name="spurenjaeger-history",
                         daemon=True).start()

    def _history_loaded(self, events: list[AuthEvent]) -> bool:
        self._loading_history = False
        self.table.append_many(events)
        # History is older than anything already streamed in, and the sliding
        # window assumes events arrive in time order. Rebuilding from the whole
        # table in timestamp order is cheap and always correct.
        self._recompute_alerts()
        self._update_status()
        return False

    def _recompute_alerts(self) -> None:
        self.detector.reset()
        ordered = sorted(self.table.events, key=lambda event: event.timestamp)
        self.alerts = self.detector.feed_all(ordered)
        if self.alerts:
            self._show_alert(self.alerts[-1])
        else:
            self.alert_bar.hide()

    def _history_failed(self, error: Exception) -> bool:
        self._loading_history = False
        self._show_error(str(error))
        self._update_status()
        return False

    # -- menu actions ------------------------------------------------------
    def _on_choose_file(self, _button) -> None:
        dialog = Gtk.FileChooserDialog(
            title="Choose an authentication log",
            parent=self,
            action=Gtk.FileChooserAction.OPEN,
        )
        dialog.add_buttons(
            "Cancel", Gtk.ResponseType.CANCEL, "Open", Gtk.ResponseType.OK
        )
        dialog.set_current_folder("/var/log")
        if dialog.run() == Gtk.ResponseType.OK:
            self._switch_source(Path(dialog.get_filename()), use_journal=False)
        dialog.destroy()

    def _on_use_journal(self, _button) -> None:
        self._switch_source(None, use_journal=True)

    def _switch_source(self, log_path: Path | None, use_journal: bool | None) -> None:
        was_running = self.monitor.running
        if was_running:
            self.start_button.set_active(False)
        self.monitor.log_path = log_path
        self.monitor.use_journal = use_journal
        self._refresh_source_label()
        if was_running:
            self.start_button.set_active(True)

    def _on_clear(self, _button) -> None:
        self.table.clear()
        self.detector.reset()
        self.alerts.clear()
        self.alert_bar.hide()
        self._update_status()

    def _on_export(self, _button) -> None:
        events = self.table.visible_events
        if not events:
            self._show_error("Nothing to export.")
            return

        dialog = Gtk.FileChooserDialog(
            title="Export events as JSON",
            parent=self,
            action=Gtk.FileChooserAction.SAVE,
        )
        dialog.add_buttons(
            "Cancel", Gtk.ResponseType.CANCEL, "Save", Gtk.ResponseType.OK
        )
        dialog.set_do_overwrite_confirmation(True)
        dialog.set_current_name("spurenjaeger-events.json")
        if dialog.run() == Gtk.ResponseType.OK:
            target = Path(dialog.get_filename())
            try:
                target.write_text(
                    json.dumps([event.to_dict() for event in events],
                               indent=2, default=str),
                    encoding="utf-8",
                )
                self._set_status(f"Exported {len(events)} event(s) to {target}")
            except OSError as error:
                self._show_error(f"Could not write {target}: {error}")
        dialog.destroy()

    def _on_about(self, _button) -> None:
        dialog = Gtk.AboutDialog(transient_for=self, modal=True)
        dialog.set_program_name("Spurenjäger")
        dialog.set_version(__version__)
        dialog.set_comments(
            "Linux authentication log monitor with network attribution.\n\n"
            "MAC addresses are reported only for peers on an attached subnet; "
            "for routed connections the peer's MAC is not observable and is "
            "never guessed."
        )
        dialog.set_license_type(Gtk.License.GPL_3_0)
        dialog.run()
        dialog.destroy()

    # -- state -------------------------------------------------------------
    def _apply_filter(self, **kwargs) -> None:
        self.table.set_filter(**kwargs)
        self._update_status()

    def _refresh_source_label(self) -> None:
        try:
            self._header.set_subtitle(self.monitor.describe_source())
        except MonitorError as error:
            self._header.set_subtitle(str(error))

    def _update_status(self) -> None:
        events = self.table.events
        failures = sum(1 for event in events if event.event_type.is_failure)
        successes = sum(
            1 for event in events if event.event_type is EventType.LOGIN_SUCCESS
        )
        identified = sum(1 for event in events if event.mac)
        state = "monitoring" if self.monitor.running else "stopped"
        status = (
            f"{state} · {len(events)} event(s), {self.table.visible_count} shown "
            f"· {successes} successful, {failures} failed "
            f"· {identified} with a resolved MAC"
        )
        if self.alerts:
            breaches = sum(1 for alert in self.alerts if alert.severity >= 3)
            status += f" · {len(self.alerts)} alert(s)"
            if breaches:
                status += f", {breaches} after a successful login"
        self._set_status(status)

    def _set_status(self, text: str) -> None:
        self.status_label.set_markup(f"<small>{GLib.markup_escape_text(text)}</small>")

    def _show_error(self, message: str) -> None:
        self._info_label.set_text(message)
        self.info_bar.show()
        self.info_bar.get_content_area().show_all()

    def _show_alert(self, alert: Alert) -> None:
        stamp = alert.timestamp.strftime("%H:%M:%S")
        label = alert.kind.value.replace("_", " ")
        text = f"{stamp}  {label} — {alert.source}: {alert.summary()}"
        if len(self.alerts) > 1:
            text += f"   ({len(self.alerts)} alerts so far)"
        self._alert_label.set_text(text)
        self.alert_bar.set_message_type(
            Gtk.MessageType.ERROR if alert.severity >= 3 else Gtk.MessageType.WARNING
        )
        self.alert_bar.show()
        self.alert_bar.get_content_area().show_all()

    def _on_destroy(self, _widget) -> None:
        if self._drain_source is not None:
            GLib.source_remove(self._drain_source)
            self._drain_source = None
        self.monitor.stop()
