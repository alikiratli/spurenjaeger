"""Wiring: source -> parser -> network enrichment -> consumers.

The monitor is deliberately UI-agnostic. It can be driven three ways:

* ``scan()``      - one-shot pass over existing log content (CLI reports)
* ``stream()``    - blocking generator of live events (CLI watch mode)
* ``start()``     - background thread feeding a queue and/or callbacks (GUI)
"""

from __future__ import annotations

import queue
import threading
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from .models import AuthEvent
from .network.resolver import MacResolver
from .parsers import AuthLogParser
from .sources.journal import JournalSource, journalctl_available
from .sources.logfile import LogFileSource, default_log_path, read_history

EventCallback = Callable[[AuthEvent], None]
ErrorCallback = Callable[[Exception], None]


class MonitorError(RuntimeError):
    """No usable log source, or the configured one is unreadable."""


class Monitor:
    def __init__(
        self,
        log_path: Path | None = None,
        use_journal: bool | None = None,
        parser: AuthLogParser | None = None,
        resolver: MacResolver | None = None,
    ) -> None:
        self.parser = parser or AuthLogParser()
        self.resolver = resolver or MacResolver()
        self.log_path = Path(log_path) if log_path else None
        self.use_journal = use_journal

        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._file_source: LogFileSource | None = None
        self._journal_source: JournalSource | None = None
        self._callbacks: list[EventCallback] = []
        self._error_callbacks: list[ErrorCallback] = []
        self.queue: "queue.Queue[AuthEvent]" = queue.Queue()
        #: last failure raised by the background thread, if any
        self.error: Exception | None = None

    # -- source selection --------------------------------------------------
    def resolve_source(self) -> tuple[str, Path | None]:
        """Decide between file and journal. Returns (kind, path).

        An explicitly requested source is never silently substituted: asking
        for a file that does not exist is an error, not a reason to quietly
        report the journal's contents instead. Auto-detection only applies
        when the caller expressed no preference.
        """
        if self.use_journal is True:
            if not journalctl_available():
                raise MonitorError("journalctl is not available on this system")
            return "journal", None

        if self.log_path is not None:
            if not self.log_path.exists():
                raise MonitorError(f"log file not found: {self.log_path}")
            return "file", self.log_path

        path = default_log_path()
        if path is not None:
            return "file", path
        if self.use_journal is False:
            raise MonitorError(
                "no auth log found (/var/log/auth.log, /var/log/secure)"
            )
        if journalctl_available():
            return "journal", None
        raise MonitorError(
            "no auth log found (/var/log/auth.log, /var/log/secure) and "
            "journalctl is unavailable"
        )

    def describe_source(self) -> str:
        kind, path = self.resolve_source()
        return str(path) if kind == "file" else "systemd journal"

    # -- pipeline ----------------------------------------------------------
    def process(self, lines: Iterable[str]) -> Iterator[AuthEvent]:
        for event in self.parser.parse_stream(lines):
            yield self.resolver.enrich(event)

    def scan(
        self,
        include_rotated: bool = True,
        limit: int | None = None,
        since: str | None = None,
    ) -> list[AuthEvent]:
        """Parse what is already on disk / in the journal."""
        kind, path = self.resolve_source()
        if kind == "file":
            assert path is not None
            if not path.exists():
                raise MonitorError(f"log file not found: {path}")
            if not _readable(path):
                raise MonitorError(
                    f"{path} is not readable - run with sudo or add your user "
                    "to the 'adm' group"
                )
            lines: Iterable[str] = read_history(path, include_rotated=include_rotated)
        else:
            source = JournalSource(since=since)
            lines = source.read_history()

        events = list(self.process(lines))
        if limit is not None:
            events = events[-limit:]
        return events

    def stream(self, from_start: bool = False) -> Iterator[AuthEvent]:
        """Blocking generator over live events."""
        kind, path = self.resolve_source()
        if kind == "file":
            assert path is not None
            if not _readable(path):
                raise MonitorError(
                    f"{path} is not readable - run with sudo or add your user "
                    "to the 'adm' group"
                )
            self._file_source = LogFileSource(path, from_start=from_start)
            lines = self._file_source.follow()
        else:
            self._journal_source = JournalSource()
            lines = self._journal_source.follow()

        for event in self.process(lines):
            if self._stop.is_set():
                break
            yield event

    # -- background operation (used by the GUI) ----------------------------
    def subscribe(self, callback: EventCallback) -> None:
        self._callbacks.append(callback)

    def subscribe_error(self, callback: ErrorCallback) -> None:
        """Called from the monitor thread when streaming dies.

        A GUI consumer must marshal back onto its own main loop; the callback
        does not run on it.
        """
        self._error_callbacks.append(callback)

    def start(self, from_start: bool = False) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self.error = None
        self._thread = threading.Thread(
            target=self._run,
            args=(from_start,),
            name="spurenjaeger-monitor",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        if self._file_source:
            self._file_source.stop()
        if self._journal_source:
            self._journal_source.stop()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def _run(self, from_start: bool) -> None:
        try:
            for event in self.stream(from_start=from_start):
                self.queue.put(event)
                for callback in self._callbacks:
                    try:
                        callback(event)
                    except Exception:  # a bad consumer must not kill the monitor
                        continue
        except Exception as error:
            # Raising here would only print a traceback into a thread nobody
            # watches; the failure has to reach whoever started the monitor.
            if self._stop.is_set():
                return
            self.error = error
            for callback in self._error_callbacks:
                try:
                    callback(error)
                except Exception:
                    continue


def _readable(path: Path) -> bool:
    try:
        with path.open("rb"):
            return True
    except OSError:
        return False
