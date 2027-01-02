"""Reading auth events from systemd-journald via ``journalctl``.

Arch has no /var/log/auth.log by default, and neither do modern Kali and Ubuntu
installs without rsyslog - the journal is then the only source. Output is requested
as JSON so the fields survive intact, and each record is re-rendered into the
syslog shape the parser already understands.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Iterator
from datetime import datetime, timezone

from ..parsers.rules import KNOWN_TAGS

#: Syslog identifiers to request. journalctl matches them exactly, so this has to
#: be the raw tags rather than the normalised services: since OpenSSH 9.8 logins
#: are logged by "sshd-session", and asking for "sshd" alone misses all of them.
DEFAULT_IDENTIFIERS = tuple(sorted(KNOWN_TAGS | {"systemd-logind"}))


def journalctl_available() -> bool:
    return shutil.which("journalctl") is not None


def _build_command(
    identifiers: tuple[str, ...],
    follow: bool,
    since: str | None,
    lines: int | None,
) -> list[str]:
    command = ["journalctl", "--output=json", "--no-pager"]
    for identifier in identifiers:
        command.append(f"--identifier={identifier}")
    if since:
        command.append(f"--since={since}")
    if lines is not None:
        command.append(f"--lines={lines}")
    if follow:
        command.append("--follow")
    return command


def _render(record: dict) -> str | None:
    """Rebuild a syslog-formatted line from a journal record."""
    message = record.get("MESSAGE")
    identifier = record.get("SYSLOG_IDENTIFIER") or record.get("_COMM")
    if not message or not identifier:
        return None

    micros = record.get("__REALTIME_TIMESTAMP")
    try:
        stamp = datetime.fromtimestamp(int(micros) / 1_000_000, tz=timezone.utc)
    except (TypeError, ValueError):
        stamp = datetime.now(timezone.utc)

    host = record.get("_HOSTNAME", "localhost")
    pid = record.get("SYSLOG_PID") or record.get("_PID")
    tag = f"{identifier}[{pid}]" if pid else identifier
    return f"{stamp.astimezone().isoformat()} {host} {tag}: {message}"


class JournalSource:
    """Streams journal records rendered as syslog lines."""

    def __init__(
        self,
        identifiers: tuple[str, ...] = DEFAULT_IDENTIFIERS,
        since: str | None = None,
    ) -> None:
        self.identifiers = identifiers
        self.since = since
        self._process: subprocess.Popen[str] | None = None
        self._stopped = False

    def stop(self) -> None:
        self._stopped = True
        process, self._process = self._process, None
        if process and process.poll() is None:
            process.terminate()

    def read_history(self, lines: int | None = None) -> Iterator[str]:
        command = _build_command(self.identifiers, False, self.since, lines)
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        for raw in result.stdout.splitlines():
            rendered = self._decode(raw)
            if rendered:
                yield rendered

    def follow(self) -> Iterator[str]:
        command = _build_command(self.identifiers, True, self.since, 0)
        self._process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        try:
            assert self._process.stdout is not None
            for raw in self._process.stdout:
                if self._stopped:
                    break
                rendered = self._decode(raw)
                if rendered:
                    yield rendered
        finally:
            self.stop()

    @staticmethod
    def _decode(raw: str) -> str | None:
        raw = raw.strip()
        if not raw:
            return None
        try:
            record = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return _render(record)
