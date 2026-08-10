"""Reading auth logs from plain files, live and historically.

Follow mode has to survive logrotate: the file can be renamed out from under
us (new inode at the same path) or truncated in place (size shrinks). Both are
detected and handled by reopening, so no events are lost across a rotation.
"""

from __future__ import annotations

import gzip
import os
import time
from collections.abc import Iterator
from pathlib import Path

#: Distribution defaults, in priority order.
DEFAULT_LOG_PATHS = (
    Path("/var/log/auth.log"),    # Debian, Ubuntu, Kali
    Path("/var/log/secure"),      # RHEL, Fedora, CentOS
)


def default_log_path() -> Path | None:
    for candidate in DEFAULT_LOG_PATHS:
        if candidate.exists():
            return candidate
    return None


def rotated_paths(path: Path) -> list[Path]:
    """Rotated siblings of *path*, oldest first (auth.log.3.gz .. auth.log.1)."""
    if not path.parent.is_dir():
        return []
    candidates: list[tuple[int, Path]] = []
    for sibling in path.parent.iterdir():
        name = sibling.name
        if not name.startswith(path.name + "."):
            continue
        suffix = name[len(path.name) + 1:].removesuffix(".gz")
        if suffix.isdigit():
            candidates.append((int(suffix), sibling))
    return [entry for _index, entry in sorted(candidates, reverse=True)]


def open_maybe_gzip(path: Path):
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("r", encoding="utf-8", errors="replace")


def read_lines(path: Path) -> Iterator[str]:
    """All lines currently in *path* (transparently handling .gz)."""
    with open_maybe_gzip(path) as handle:
        yield from handle


def read_history(path: Path, include_rotated: bool = True) -> Iterator[str]:
    """Lines from the rotated archive followed by the live file, in time order."""
    if include_rotated:
        for archive in rotated_paths(path):
            try:
                yield from read_lines(archive)
            except OSError:
                continue
    if path.exists():
        yield from read_lines(path)


class LogFileSource:
    """A tail -F style follower over a single log file."""

    def __init__(
        self,
        path: Path,
        from_start: bool = False,
        poll_interval: float = 0.4,
    ) -> None:
        self.path = Path(path)
        self.from_start = from_start
        self.poll_interval = poll_interval
        self._stopped = False

    def stop(self) -> None:
        self._stopped = True

    def follow(self) -> Iterator[str]:
        """Yield lines as they are appended. Blocks; call stop() to end it.

        Yields None-free output: partial trailing writes are buffered until the
        newline arrives, so a half-written line is never parsed.
        """
        handle = None
        identity: tuple[int, int] | None = None
        pending = ""

        try:
            while not self._stopped:
                if handle is None:
                    handle, identity = self._open()
                    if handle is None:
                        time.sleep(self.poll_interval)
                        continue

                chunk = handle.readline()
                if chunk:
                    pending += chunk
                    if pending.endswith("\n"):
                        yield pending
                        pending = ""
                    continue

                # Nothing new: check whether the file was rotated or truncated.
                if self._rotated(handle, identity):
                    handle.close()
                    handle = None
                    pending = ""
                    continue
                time.sleep(self.poll_interval)
        finally:
            if handle is not None:
                handle.close()

    # -- internals ---------------------------------------------------------
    def _open(self):
        try:
            handle = self.path.open("r", encoding="utf-8", errors="replace")
        except OSError:
            return None, None
        try:
            stat = os.fstat(handle.fileno())
        except OSError:
            handle.close()
            return None, None
        if not self.from_start:
            handle.seek(0, os.SEEK_END)
        self.from_start = True  # after a rotation the new file is read whole
        return handle, (stat.st_dev, stat.st_ino)

    def _rotated(self, handle, identity: tuple[int, int] | None) -> bool:
        try:
            on_disk = self.path.stat()
        except OSError:
            return True  # path vanished: wait for it to come back
        if identity is not None and (on_disk.st_dev, on_disk.st_ino) != identity:
            return True
        try:
            if on_disk.st_size < handle.tell():
                return True  # truncated in place (copytruncate)
        except OSError:
            return True
        return False
