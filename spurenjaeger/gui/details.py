"""Detail pane for the selected event.

Shows the parsed fields, the network attribution reasoning, and the raw log
line the event came from. The raw line matters: an analyst should always be
able to check what the parser actually saw.
"""

from __future__ import annotations

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Pango", "1.0")
from gi.repository import GLib, Gtk, Pango  # noqa: E402

from ..models import AuthEvent, NetworkScope  # noqa: E402

SCOPE_EXPLANATION = {
    NetworkScope.LOCAL: "Peer is on an attached subnet, so its MAC is readable "
                        "from the kernel neighbour table.",
    NetworkScope.REMOTE: "Routed connection. Every hop rewrites the layer-2 "
                         "header, so the peer's MAC never reaches this host — "
                         "only the gateway's, which is not the same thing.",
    NetworkScope.LOOPBACK: "The connection was made from this machine.",
    NetworkScope.UNKNOWN: "Local subnets could not be enumerated, so the peer "
                          "could not be placed.",
    NetworkScope.NONE: "No network peer involved (console or local session).",
}


class DetailPane(Gtk.Box):
    def __init__(self) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.set_margin_top(8)
        self.set_margin_bottom(8)
        self.set_margin_start(12)
        self.set_margin_end(12)

        self._grid = Gtk.Grid(column_spacing=18, row_spacing=4)
        self.pack_start(self._grid, False, False, 0)

        self._explanation = Gtk.Label(xalign=0.0)
        self._explanation.set_line_wrap(True)
        self._explanation.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        self.pack_start(self._explanation, False, False, 0)

        self._raw_frame = Gtk.Frame(label="Raw log line")
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.NEVER)
        scroller.set_min_content_height(52)
        self._raw = Gtk.Label(xalign=0.0)
        self._raw.set_selectable(True)
        self._raw.set_line_wrap(True)
        self._raw.set_line_wrap_mode(Pango.WrapMode.CHAR)
        self._raw.set_margin_top(6)
        self._raw.set_margin_bottom(6)
        self._raw.set_margin_start(8)
        self._raw.set_margin_end(8)
        scroller.add(self._raw)
        self._raw_frame.add(scroller)
        self.pack_start(self._raw_frame, True, True, 0)

        # Mark the children visible once, then take the frame out of show_all()'s
        # reach so it can be toggled: an empty framed box sitting there when no
        # event is selected is just wasted screen.
        self._raw_frame.show_all()
        self._raw_frame.set_no_show_all(True)

        self.show_event(None)

    def show_event(self, event: AuthEvent | None) -> None:
        for child in self._grid.get_children():
            self._grid.remove(child)

        if event is None:
            self._explanation.set_markup(
                "<i>Select an event to see its details.</i>"
            )
            self._raw.set_text("")
            self._raw_frame.hide()
            self._grid.show_all()
            return

        rows = [
            ("Time", event.timestamp.strftime("%Y-%m-%d %H:%M:%S %Z").strip()),
            ("Service", event.service),
            ("Event", event.event_type.value),
            ("User", event.username or "—"),
        ]
        if event.target_user:
            rows.append(("Target user", event.target_user))
        if event.method:
            rows.append(("Method", event.method))
        if event.invalid_user:
            rows.append(("Account", "does not exist on this host"))
        if event.tty:
            rows.append(("TTY", event.tty))
        if event.command:
            rows.append(("Command", event.command))
        rows.append(("Source IP", event.source_ip or "—"))
        if event.source_port:
            rows.append(("Source port", str(event.source_port)))
        rows.append(("MAC", event.mac or "not available"))
        if event.mac_source:
            rows.append(("MAC source", event.mac_source))
        if event.mac_note:
            rows.append(("Neighbour", event.mac_note))
        if event.host:
            rows.append(("Logged by", event.host))

        # Two columns of label/value pairs so the pane stays short.
        half = (len(rows) + 1) // 2
        for position, (name, value) in enumerate(rows):
            column = 0 if position < half else 2
            row = position if position < half else position - half
            key = Gtk.Label(xalign=0.0)
            key.set_markup(f"<b>{GLib.markup_escape_text(name)}</b>")
            value_label = Gtk.Label(label=value, xalign=0.0)
            value_label.set_selectable(True)
            value_label.set_ellipsize(Pango.EllipsizeMode.END)
            value_label.set_max_width_chars(48)
            value_label.set_tooltip_text(value)
            self._grid.attach(key, column, row, 1, 1)
            self._grid.attach(value_label, column + 1, row, 1, 1)

        self._explanation.set_text(SCOPE_EXPLANATION[event.scope])
        self._raw.set_markup(f"<tt>{GLib.markup_escape_text(event.raw)}</tt>")
        self._grid.show_all()
        self.show_all()
        self._raw_frame.show()
