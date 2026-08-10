"""Gtk.Application wrapper and command line handling for the GUI."""

from __future__ import annotations

from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gio, GLib, Gtk  # noqa: E402

from .window import MainWindow  # noqa: E402

APPLICATION_ID = "org.spurenjaeger.Spurenjaeger"


def _as_path(value) -> Path | None:
    """Turn whatever GLib handed back for an option into a Path, or None.

    Option values arrive as str, but bytestring variants (and the list of ints
    they unpack to) are accepted too, so a decoding quirk cannot crash startup.
    """
    if not value:
        return None
    if isinstance(value, str):
        return Path(value)
    if isinstance(value, bytes):
        return Path(value.decode("utf-8", "replace"))
    if isinstance(value, (list, tuple)):
        return Path(bytes(value).decode("utf-8", "replace"))
    return Path(str(value))


class SpurenjaegerApp(Gtk.Application):
    def __init__(self) -> None:
        super().__init__(
            application_id=APPLICATION_ID,
            flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE,
        )
        self.log_path: Path | None = None
        self.use_journal: bool | None = None
        self.autostart = False

        # STRING, not FILENAME: the latter arrives as a GVariant bytestring that
        # unpacks to a list of ints, which Path() rightly refuses.
        self.add_main_option(
            "log", ord("l"), GLib.OptionFlags.NONE, GLib.OptionArg.STRING,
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

        self.log_path = _as_path(options.get("log"))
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
