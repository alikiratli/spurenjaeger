"""Attributing an auth event to a physical device where that is possible.

The honest boundaries, which this module enforces rather than papers over:

* No source IP (console login, sudo at a tty) -> nothing to resolve.
* Loopback -> the peer is this machine.
* Peer inside one of our interface subnets -> its MAC is in the neighbour
  table, or can be provoked into it with a single probe packet.
* Anything routed -> the MAC is structurally unavailable. Every hop rewrites
  the layer-2 header, so the only MAC we could read is our own gateway's.
  Reporting that as "the attacker's MAC" would be plain wrong, so we report
  the limitation instead.
"""

from __future__ import annotations

import socket
import time
from dataclasses import dataclass

from ..models import AuthEvent, NetworkScope
from . import arp, interfaces


@dataclass(slots=True)
class Attribution:
    scope: NetworkScope
    mac: str | None = None
    source: str | None = None
    device: str | None = None
    note: str | None = None


class MacResolver:
    """Scope classification plus cached neighbour-table lookups.

    ``probe`` sends one empty UDP datagram to a discarded port on the target
    when it is local but absent from the neighbour cache. That forces the
    kernel to perform ARP/NDP resolution and needs no elevated privileges - no
    raw sockets, no packet crafted by us.
    """

    def __init__(
        self,
        probe: bool = True,
        cache_ttl: float = 30.0,
        probe_wait: float = 0.35,
        retry_ttl: float = 3.0,
    ) -> None:
        self.probe = probe
        self.cache_ttl = cache_ttl
        self.probe_wait = probe_wait
        #: how long an *empty* enumeration is trusted before trying again
        self.retry_ttl = retry_ttl
        self._networks: list[interfaces.LocalNetwork] = []
        self._networks_loaded_at = 0.0
        self._table: dict[str, arp.NeighbourEntry] = {}
        self._table_loaded_at = 0.0

    # -- cached inputs -----------------------------------------------------
    def networks(self, force: bool = False) -> list[interfaces.LocalNetwork]:
        now = time.monotonic()
        # An empty result usually means `ip` timed out rather than "this host
        # has no subnets". Caching that for a full TTL would silently downgrade
        # every event to UNKNOWN, so failures expire much faster than successes.
        ttl = self.cache_ttl if self._networks else self.retry_ttl
        if force or now - self._networks_loaded_at > ttl:
            self._networks = interfaces.local_networks()
            self._networks_loaded_at = now
        return self._networks

    def table(self, force: bool = False) -> dict[str, arp.NeighbourEntry]:
        now = time.monotonic()
        if force or now - self._table_loaded_at > self.cache_ttl:
            self._table = arp.neighbour_table()
            self._table_loaded_at = now
        return self._table

    def invalidate(self) -> None:
        self._table_loaded_at = 0.0
        self._networks_loaded_at = 0.0

    # -- resolution --------------------------------------------------------
    def classify(self, ip: str | None) -> NetworkScope:
        if not ip:
            return NetworkScope.NONE
        if interfaces.is_loopback(ip):
            return NetworkScope.LOOPBACK
        networks = self.networks()
        if not networks:
            return NetworkScope.UNKNOWN
        if interfaces.find_network(ip, networks):
            return NetworkScope.LOCAL
        return NetworkScope.REMOTE

    def resolve(self, ip: str | None) -> Attribution:
        scope = self.classify(ip)

        if scope is NetworkScope.NONE:
            return Attribution(scope, note="no network peer (local session)")
        if scope is NetworkScope.LOOPBACK:
            return Attribution(scope, note="connection originated on this host")
        if scope is NetworkScope.REMOTE:
            return Attribution(
                scope,
                note="routed connection - peer MAC is not observable from here",
            )
        if scope is NetworkScope.UNKNOWN:
            return Attribution(scope, note="could not enumerate local subnets")

        assert ip is not None
        entry = self.table().get(ip)
        if entry is None and self.probe:
            self._provoke_resolution(ip)
            entry = self.table(force=True).get(ip)
        if entry is None:
            return Attribution(
                scope, note="same subnet, but no neighbour entry (host may be offline)"
            )
        return Attribution(
            scope,
            mac=entry.mac,
            source=entry.source,
            device=entry.device,
            note=f"neighbour state {entry.state}",
        )

    def enrich(self, event: AuthEvent) -> AuthEvent:
        """Attach scope/MAC information to an event in place."""
        attribution = self.resolve(event.source_ip)
        event.scope = attribution.scope
        event.mac = attribution.mac
        event.mac_source = attribution.source
        event.mac_note = attribution.note
        return event

    # -- internals ---------------------------------------------------------
    def _provoke_resolution(self, ip: str) -> None:
        """Nudge the kernel into an ARP/NDP exchange for *ip*.

        A UDP datagram to the discard port is enough: it is never answered, but
        the kernel must resolve layer 2 before it can be put on the wire.
        """
        try:
            address = socket.getaddrinfo(ip, 9, proto=socket.IPPROTO_UDP)[0]
        except (socket.gaierror, IndexError):
            return
        family, socktype, proto, _canon, sockaddr = address
        try:
            with socket.socket(family, socktype, proto) as sock:
                sock.settimeout(0.2)
                sock.sendto(b"", sockaddr)
        except OSError:
            return
        time.sleep(self.probe_wait)
