"""Log input sources: plain files and the systemd journal."""

from .journal import JournalSource, journalctl_available
from .logfile import (
    DEFAULT_LOG_PATHS,
    LogFileSource,
    default_log_path,
    read_history,
    rotated_paths,
)

__all__ = [
    "DEFAULT_LOG_PATHS",
    "JournalSource",
    "LogFileSource",
    "default_log_path",
    "journalctl_available",
    "read_history",
    "rotated_paths",
]
