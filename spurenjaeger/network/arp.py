"""Reading the kernel neighbour (ARP / NDP) table.

Two sources are consulted:

* ``/proc/net/arp`` - IPv4 only, always readable, no external binary needed.
* ``ip neigh show`` - IPv4 + IPv6, includes entry state (REACHABLE, STALE, ...).

Neither requires root. Entries with an all-zero or incomplete hardware address
are dropped: they mean "resolution in progress or failed", not "the peer has
that MAC".
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

PROC_NET_ARP = Path("/proc/net/arp")

_INCOMPLETE_MACS = {"00:00:00:00:00:00", "<incomplete>", ""}
_MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$", re.IGNORECASE)

#: ATF_COM - entry is complete. /proc/net/arp flags are a hex bitmask.
_ATF_COM = 0x02


@dataclass(frozen=True, slots=True)
class NeighbourEntry:
    ip: str
    mac: str
    device: str
    state: str
    source: str  # "proc" or "iproute"


def _valid_mac(mac: str) -> bool:
    return mac.lower() not in _INCOMPLETE_MACS and bool(_MAC_RE.match(mac))


def read_proc_arp(path: Path = PROC_NET_ARP) -> list[NeighbourEntry]:
    """Parse /proc/net/arp. Returns an empty list off-Linux or on read errors."""
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    entries: list[NeighbourEntry] = []
    for line in content.splitlines()[1:]:  # skip the column header
        parts = line.split()
        if len(parts) < 6:
            continue
        ip, _hw_type, flags, mac, _mask, device = parts[:6]
        if not _valid_mac(mac):
            continue
        try:
            complete = bool(int(flags, 16) & _ATF_COM)
        except ValueError:
            complete = True
        entries.append(
            NeighbourEntry(
                ip=ip,
                mac=mac.lower(),
                device=device,
                state="REACHABLE" if complete else "INCOMPLETE",
                source="proc",
            )
        )
    return entries


def read_ip_neigh(timeout: float = 4.0) -> list[NeighbourEntry]:
    """Parse ``ip neigh show``. Adds IPv6 neighbours and entry states."""
    binary = shutil.which("ip")
    if not binary:
        return []
    try:
        result = subprocess.run(
            [binary, "neigh", "show"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if result.returncode != 0:
        return []

    entries: list[NeighbourEntry] = []
    for line in result.stdout.splitlines():
        parts = line.split()
        if not parts:
            continue
        ip = parts[0]
        fields = {}
        for index in range(1, len(parts) - 1):
            if parts[index] in ("dev", "lladdr", "router"):
                fields[parts[index]] = parts[index + 1]
        mac = fields.get("lladdr", "")
        if not _valid_mac(mac):
            continue
        entries.append(
            NeighbourEntry(
                ip=ip,
                mac=mac.lower(),
                device=fields.get("dev", "?"),
                state=parts[-1],
                source="iproute",
            )
        )
    return entries


def neighbour_table() -> dict[str, NeighbourEntry]:
    """Merged view of both sources, keyed by IP. ``ip neigh`` wins on conflict."""
    table: dict[str, NeighbourEntry] = {}
    for entry in read_proc_arp():
        table[entry.ip] = entry
    for entry in read_ip_neigh():
        table[entry.ip] = entry
    return table


def lookup(ip: str) -> NeighbourEntry | None:
    return neighbour_table().get(ip)
