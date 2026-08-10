"""The scrolling event table.

Rows are backed by a Gtk.ListStore holding only display strings; the AuthEvent
objects themselves live in a parallel list and are reached through an index
column. That keeps the store cheap while filtering and selection still have
the full event available.
"""

from __future__ import annotations

from collections.abc import Callable

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk  # noqa: E402

from ..filters import EventFilter  # noqa: E402
from ..models import AuthEvent, NetworkScope  # noqa: E402

COL_TIME = 0
COL_EVENT = 1
COL_USER = 2
COL_ORIGIN = 3
COL_MAC = 4
COL_SCOPE = 5
COL_SERVICE = 6
COL_COLOUR = 7
COL_WEIGHT = 8
COL_INDEX = 9

#: Chosen to stay legible on both light and dark GTK themes.
SEVERITY_COLOUR = {2: "#e01b24", 1: "#3584e4", 0: "#8b8a88"}
SEVERITY_WEIGHT = {2: 700, 1: 700, 0: 400}

SCOPE_LABEL = {
    NetworkScope.LOCAL: "same subnet",
    NetworkScope.REMOTE: "routed",
    NetworkScope.LOOPBACK: "localhost",
    NetworkScope.UNKNOWN: "unknown",
    NetworkScope.NONE: "—",
}

#: (title, column, minimum width, expands)
COLUMNS = (
    ("Time", COL_TIME, 150, False),
    ("Event", COL_EVENT, 160, False),
    ("User", COL_USER, 110, False),
    ("Origin", COL_ORIGIN, 150, False),
    ("MAC", COL_MAC, 150, False),
    ("Scope", COL_SCOPE, 110, False),
    ("Service", COL_SERVICE, 80, True),
)


class EventTable(Gtk.ScrolledWindow):
    """Filtered, auto-scrolling view over the captured events."""

    def __init__(self, on_select: Callable[[AuthEvent | None], None]) -> None:
        super().__init__()
        self.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        self.set_hexpand(True)
        self.set_vexpand(True)

        self._events: list[AuthEvent] = []
        self._on_select = on_select
        self._filter = EventFilter()

        self.store = Gtk.ListStore(str, str, str, str, str, str, str, str, int, int)
        self.filtered = self.store.filter_new()
        self.filtered.set_visible_func(self._is_visible)

        self.view = Gtk.TreeView(model=self.filtered)
        self.view.set_enable_search(False)
        for title, column, width, expand in COLUMNS:
            renderer = Gtk.CellRendererText()
            renderer.set_property("family", "monospace")
            tree_column = Gtk.TreeViewColumn(
                title,
                renderer,
                text=column,
                foreground=COL_COLOUR,
                weight=COL_WEIGHT,
            )
            tree_column.set_resizable(True)
            tree_column.set_min_width(width)
            tree_column.set_expand(expand)
            self.view.append_column(tree_column)

        self.view.get_selection().connect("changed", self._on_selection_changed)
        self.add(self.view)

    # -- data --------------------------------------------------------------
    @property
    def events(self) -> list[AuthEvent]:
        return list(self._events)

    @property
    def visible_count(self) -> int:
        return self.filtered.iter_n_children(None)

    @property
    def visible_events(self) -> list[AuthEvent]:
        """Events passing the current filter, in display order."""
        result: list[AuthEvent] = []
        tree_iter = self.filtered.get_iter_first()
        while tree_iter is not None:
            index = self.filtered.get_value(tree_iter, COL_INDEX)
            result.append(self._events[index])
            tree_iter = self.filtered.iter_next(tree_iter)
        return result

    def append(self, event: AuthEvent) -> None:
        at_bottom = self._is_scrolled_to_bottom()
        index = len(self._events)
        self._events.append(event)
        self.store.append(self._row(event, index))
        if at_bottom:
            # Only follow the tail when the user has not scrolled away to read
            # something; yanking the view out from under them would be worse
            # than missing the newest row.
            self._scroll_to_bottom()

    def append_many(self, events: list[AuthEvent]) -> None:
        at_bottom = self._is_scrolled_to_bottom()
        for event in events:
            index = len(self._events)
            self._events.append(event)
            self.store.append(self._row(event, index))
        if at_bottom:
            self._scroll_to_bottom()

    def clear(self) -> None:
        self._events.clear()
        self.store.clear()
        self._on_select(None)

    def selected_event(self) -> AuthEvent | None:
        model, tree_iter = self.view.get_selection().get_selected()
        if tree_iter is None:
            return None
        return self._events[model.get_value(tree_iter, COL_INDEX)]

    # -- filtering ---------------------------------------------------------
    def set_filter(
        self,
        query: str | None = None,
        failures_only: bool | None = None,
        local_only: bool | None = None,
    ) -> None:
        if query is not None:
            self._filter.query = query
        if failures_only is not None:
            self._filter.failures_only = failures_only
        if local_only is not None:
            self._filter.local_only = local_only
        self.filtered.refilter()

    def _is_visible(self, model, tree_iter, _data) -> bool:
        index = model.get_value(tree_iter, COL_INDEX)
        try:
            event = self._events[index]
        except IndexError:
            return False
        return self._filter.matches(event)

    # -- rendering ---------------------------------------------------------
    @staticmethod
    def _row(event: AuthEvent, index: int) -> list:
        return [
            event.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            event.event_type.value,
            event.username or "—",
            event.source_ip or event.tty or "—",
            event.mac or "—",
            SCOPE_LABEL[event.scope],
            event.service,
            SEVERITY_COLOUR[event.severity],
            SEVERITY_WEIGHT[event.severity],
            index,
        ]

    # -- scrolling ---------------------------------------------------------
    def _is_scrolled_to_bottom(self, tolerance: float = 40.0) -> bool:
        adjustment = self.get_vadjustment()
        if adjustment is None:
            return True
        remaining = (
            adjustment.get_upper()
            - adjustment.get_page_size()
            - adjustment.get_value()
        )
        return remaining <= tolerance

    def _scroll_to_bottom(self) -> None:
        adjustment = self.get_vadjustment()
        if adjustment is None:
            return
        # The row has not been laid out yet, so upper is still the old value;
        # deferring one idle cycle lets GTK size it first.
        def scroll():
            adjustment.set_value(
                adjustment.get_upper() - adjustment.get_page_size()
            )
            return False

        GLib.idle_add(scroll)

    def _on_selection_changed(self, _selection) -> None:
        self._on_select(self.selected_event())
