"""Spurenjaeger - Linux authentication log monitor with network attribution.

Watches Linux auth logs for login activity, extracts the source IP of every
attempt and - when the peer sits on the same layer-2 network - resolves its
MAC address.
"""

__version__ = "0.2.0"
__all__ = ["__version__"]
