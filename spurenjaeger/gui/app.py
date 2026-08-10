"""Gtk.Application wrapper and command line handling for the GUI."""

from __future__ import annotations

from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gio, GLib, Gtk  # noqa: E402

from .window import MainWindow  # noqa: E402

APPLICATION_ID = "org.spurenjaeger.Spurenjaeger"


class SpurenjaegerApp(Gtk.Application):
    def __init__(self) -> None:
        super().__init__(
            application_id=APPLICATION_ID,
            flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE,
        )
        self.log_path: Path | None = None
        self.use_journal: bool | None = None
        self.autostart = False

        self.add_main_option(
            "log", ord("l"), GLib.OptionFlags.NONE, GLib.OptionArg.FILENAME,
            "Authentication log file to read", "PATH",
        )
        self.add_main_option(
            "journal", ord("j"), GLib.OptionFlags.NONE, GLib.OptionArg.NONE,
            "Read from the systemd journal instead of a file", None,
        )
        self.add_main_option(
            "start", ord("s"), GLib.OptionFlags.NONE, GLib.OptionArg.NONE,
            "Begin monitoring immediately on launch", None,
        )

    def do_command_line(self, command_line) -> int:
        options = command_line.get_options_dict().end().unpack()

        raw_path = options.get("log")
        if raw_path:
            if isinstance(raw_path, bytes):
                raw_path = raw_path.decode("utf-8", "replace")
            self.log_path = Path(raw_path)
        self.use_journal = True if options.get("journal") else None
        self.autostart = bool(options.get("start"))

        self.activate()
        return 0

    def do_activate(self) -> None:
        window = self.get_active_window()
        if window is None:
            window = MainWindow(
                application=self,
                log_path=self.log_path,
                use_journal=self.use_journal,
            )
            window.show_all()
            if self.autostart:
                window.start_button.set_active(True)
        window.present()
