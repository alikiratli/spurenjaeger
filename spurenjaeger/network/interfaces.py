"""Discovering which IP ranges are directly attached to this host.

This is what decides whether a MAC address is obtainable at all: only peers
inside one of our own interface subnets appear in the neighbour table. For
anything routed, the neighbour table would hand back the gateway's MAC, which
must never be reported as the peer's.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
from dataclasses import dataclass

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_IP_ADDR_RE = re.compile(
    r"^\d+:\s+(?P<dev>\S+)\s+inet6?\s+(?P<cidr>[0-9a-fA-F.:]+/\d+)"
)


@dataclass(frozen=True, slots=True)
class LocalNetwork:
    device: str
    network: IPNetwork
    address: IPAddress


def local_networks(timeout: float = 4.0) -> list[LocalNetwork]:
    """Interface subnets, excluding loopback. Empty list if ``ip`` is missing."""
    binary = shutil.which("ip")
    if not binary:
        return []
    try:
        result = subprocess.run(
            [binary, "-o", "addr", "show"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if result.returncode != 0:
        return []
    return parse_ip_addr_output(result.stdout)


def parse_ip_addr_output(output: str) -> list[LocalNetwork]:
    networks: list[LocalNetwork] = []
    for line in output.splitlines():
        match = _IP_ADDR_RE.match(line.strip())
        if not match:
            continue
        device = match.group("dev")
        if device == "lo":
            continue
        try:
            interface = ipaddress.ip_interface(match.group("cidr"))
        except ValueError:
            continue
        if interface.ip.is_link_local:
            continue
        networks.append(
            LocalNetwork(device=device, network=interface.network, address=interface.ip)
        )
    return networks


def find_network(ip: str, networks: list[LocalNetwork]) -> LocalNetwork | None:
    """The attached subnet containing *ip*, or None when the peer is routed."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for candidate in networks:
        if address.version == candidate.network.version and address in candidate.network:
            return candidate
    return None


def is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False
