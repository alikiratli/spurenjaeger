# Spurenjäger

Authentication log monitor for Linux. It watches `auth.log` / the systemd
journal for login activity, extracts the source IP of every attempt, and — when
the peer sits on the same layer-2 network — resolves its MAC address from the
kernel neighbour table.

Built for Debian-family systems (Kali, Debian, Ubuntu); the core has **no
third-party dependencies**, only the Python standard library.

## What it reports honestly

MAC attribution has a hard physical boundary, and the tool respects it instead
of guessing:

| Peer location | MAC obtainable | What Spurenjäger reports |
|---|---|---|
| Same subnet as one of our interfaces | yes | the MAC from the ARP/NDP table |
| Routed (internet, other VLAN) | **no** | `routed — peer MAC is not observable from here` |
| Loopback | n/a | `connection originated on this host` |
| No source IP (console, `sudo` at a tty) | n/a | `no network peer (local session)` |

A routed connection's layer-2 header is rewritten at every hop, so the only MAC
visible locally is the gateway's. Reporting that as "the attacker's MAC" would
be false, so it is never done.

## Install

```bash
git clone <repo> && cd spurenjaeger
pip install -e .
```

Reading `/var/log/auth.log` requires membership in the `adm` group (default for
the desktop user on Debian/Ubuntu/Kali) or `sudo`.

## Usage

```bash
# parse what is already on disk, including rotated files
spurenjaeger scan

# only failed attempts, with details
spurenjaeger scan -f -v

# follow live
spurenjaeger watch

# only peers whose MAC can actually be resolved
spurenjaeger watch --local-only

# machine-readable output
spurenjaeger scan --json

# what the network layer currently sees
spurenjaeger arp
```

Useful flags: `-l/--log <path>`, `-j/--journal`, `-u/--user`, `--ip`,
`-n/--limit`, `--no-rotated`.

## Development without real attacks

A generator produces realistic log traffic so live mode can be exercised
without provoking actual login attempts:

```bash
python tools/make_sample_log.py /tmp/sample-auth.log --count 200 --live
spurenjaeger watch -l /tmp/sample-auth.log -v      # in a second terminal
```

Tests:

```bash
pip install -e ".[dev]"
pytest
```

## Layout

```
spurenjaeger/
  models.py          AuthEvent, EventType, NetworkScope
  parsers/
    syslog.py        line framing + timestamp handling (BSD and ISO formats)
    rules.py         per-daemon regex rules (sshd, sudo, su, login)
  sources/
    logfile.py       tail -F with rotation/truncation recovery, .gz archives
    journal.py       journalctl --output=json streaming
  network/
    arp.py           /proc/net/arp and `ip neigh`
    interfaces.py    attached subnets — decides whether a MAC exists at all
    resolver.py      scope classification, caching, ARP probing
  monitor.py         source → parser → enrichment pipeline
  cli.py             command line front end
```

Adding support for another daemon means appending one `Rule` in
`parsers/rules.py`; nothing else changes.

## Status

Core and CLI are working. A GTK3 front end is next.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
