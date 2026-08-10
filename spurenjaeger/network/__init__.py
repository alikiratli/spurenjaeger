"""Network attribution: neighbour table access and local-subnet reasoning."""

from .arp import NeighbourEntry, neighbour_table
from .interfaces import LocalNetwork, local_networks
from .resolver import Attribution, MacResolver

__all__ = [
    "Attribution",
    "LocalNetwork",
    "MacResolver",
    "NeighbourEntry",
    "local_networks",
    "neighbour_table",
]
