"""Neighbour-table parsing and scope classification."""

from __future__ import annotations

import ipaddress

import pytest

from spurenjaeger.models import NetworkScope
from spurenjaeger.network import arp, interfaces
from spurenjaeger.network.resolver import MacResolver

PROC_ARP = """IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0
192.168.1.42     0x1         0x2         aa:bb:cc:dd:ee:42     *        eth0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0
"""

IP_ADDR = """1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever
2: eth0    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0\\       valid_lft forever
3: wlan0    inet 10.0.5.7/16 brd 10.0.255.255 scope global wlan0\\       valid_lft forever
4: eth0    inet6 fe80::1/64 scope link \\       valid_lft forever
"""


def test_proc_arp_parsing(tmp_path):
    path = tmp_path / "arp"
    path.write_text(PROC_ARP, encoding="utf-8")
    entries = arp.read_proc_arp(path)
    assert [entry.ip for entry in entries] == ["192.168.1.1", "192.168.1.42"]
    assert entries[1].mac == "aa:bb:cc:dd:ee:42"
    assert entries[0].device == "eth0"


def test_incomplete_entries_are_dropped(tmp_path):
    path = tmp_path / "arp"
    path.write_text(PROC_ARP, encoding="utf-8")
    macs = {entry.mac for entry in arp.read_proc_arp(path)}
    assert "00:00:00:00:00:00" not in macs


def test_missing_arp_file_is_not_fatal(tmp_path):
    assert arp.read_proc_arp(tmp_path / "nope") == []


def test_local_network_parsing():
    networks = interfaces.parse_ip_addr_output(IP_ADDR)
    devices = {net.device for net in networks}
    assert devices == {"eth0", "wlan0"}          # lo excluded
    assert all(net.network.version == 4 for net in networks)  # fe80:: is link-local


@pytest.mark.parametrize("ip,expected", [
    ("192.168.1.42", "eth0"),
    ("10.0.9.9", "wlan0"),
    ("192.0.2.1", None),
])
def test_find_network(ip, expected):
    networks = interfaces.parse_ip_addr_output(IP_ADDR)
    found = interfaces.find_network(ip, networks)
    assert (found.device if found else None) == expected


class _StubResolver(MacResolver):
    """MacResolver with the two system inputs replaced by fixtures."""

    def __init__(self, table=None):
        super().__init__(probe=False)
        self._stub_table = table or {}
        self._networks = interfaces.parse_ip_addr_output(IP_ADDR)
        self._networks_loaded_at = float("inf")

    def networks(self, force=False):
        return self._networks

    def table(self, force=False):
        return self._stub_table


def test_scope_classification():
    resolver = _StubResolver()
    assert resolver.classify(None) is NetworkScope.NONE
    assert resolver.classify("127.0.0.1") is NetworkScope.LOOPBACK
    assert resolver.classify("192.168.1.42") is NetworkScope.LOCAL
    assert resolver.classify("203.0.113.7") is NetworkScope.REMOTE


def test_local_peer_gets_mac():
    entry = arp.NeighbourEntry("192.168.1.42", "aa:bb:cc:dd:ee:42", "eth0",
                               "REACHABLE", "proc")
    resolver = _StubResolver({"192.168.1.42": entry})
    result = resolver.resolve("192.168.1.42")
    assert result.scope is NetworkScope.LOCAL
    assert result.mac == "aa:bb:cc:dd:ee:42"


def test_remote_peer_never_reports_a_mac():
    """The gateway MAC must not be passed off as the peer's."""
    gateway = arp.NeighbourEntry("192.168.1.1", "aa:bb:cc:dd:ee:01", "eth0",
                                 "REACHABLE", "proc")
    resolver = _StubResolver({"192.168.1.1": gateway})
    result = resolver.resolve("203.0.113.7")
    assert result.scope is NetworkScope.REMOTE
    assert result.mac is None
    assert "routed" in result.note


def test_local_peer_absent_from_table():
    resolver = _StubResolver({})
    result = resolver.resolve("192.168.1.77")
    assert result.scope is NetworkScope.LOCAL
    assert result.mac is None
    assert "no neighbour entry" in result.note


def test_ipv6_address_is_classified_not_crashed():
    resolver = _StubResolver()
    assert resolver.classify("2001:db8::1") is NetworkScope.REMOTE
    assert resolver.classify("::1") is NetworkScope.LOOPBACK


def test_failed_subnet_enumeration_is_retried(monkeypatch):
    """A timed-out `ip addr` must not pin the session to UNKNOWN."""
    attempts: list[int] = []

    def flaky():
        attempts.append(1)
        if len(attempts) == 1:
            return []
        return interfaces.parse_ip_addr_output(IP_ADDR)

    monkeypatch.setattr(interfaces, "local_networks", flaky)
    resolver = MacResolver(probe=False, retry_ttl=0.0)
    assert resolver.classify("192.168.1.42") is NetworkScope.UNKNOWN
    assert resolver.classify("192.168.1.42") is NetworkScope.LOCAL


def test_successful_enumeration_is_cached(monkeypatch):
    attempts: list[int] = []

    def counted():
        attempts.append(1)
        return interfaces.parse_ip_addr_output(IP_ADDR)

    monkeypatch.setattr(interfaces, "local_networks", counted)
    resolver = MacResolver(probe=False)
    resolver.classify("192.168.1.42")
    resolver.classify("192.168.1.43")
    assert len(attempts) == 1


def test_garbage_address_does_not_raise():
    resolver = _StubResolver()
    assert resolver.classify("not-an-ip") is NetworkScope.REMOTE
    assert ipaddress.ip_network("192.168.1.0/24")  # sanity
