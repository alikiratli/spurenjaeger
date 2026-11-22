# Spurenjäger

[![PyPI](https://img.shields.io/pypi/v/spurenjaeger)](https://pypi.org/project/spurenjaeger/)
[![Python](https://img.shields.io/pypi/pyversions/spurenjaeger)](https://pypi.org/project/spurenjaeger/)
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](https://github.com/alikiratli/spurenjaeger/blob/main/LICENSE)

> **Development:** Solo project by Ali Kiratli.

Authentication log monitor for Linux. It watches `auth.log` / the systemd
journal for login activity, extracts the source IP of every attempt, and — when
the peer sits on the same layer-2 network — resolves its MAC address from the
kernel neighbour table.

Built for Debian-family systems (Kali, Debian, Ubuntu); the core has **no
third-party dependencies**, only the Python standard library.

![The GTK interface showing live login events, with the detail pane open on a
successful publickey login from a peer on the local subnet whose MAC has been
resolved](https://raw.githubusercontent.com/alikiratli/spurenjaeger/main/docs/screenshot-gui.png)

```
TIME                 EVENT                  USER      ORIGIN          MAC                SCOPE
2026-08-10 21:30:01  login_success          root      192.168.1.42    a4:83:e7:2b:19:c0  same subnet
2026-08-10 21:30:02  login_failure          admin     203.0.113.19    -                  routed
2026-08-10 21:30:03  privilege_escalation   kali      pts/0           -                  -
```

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

## Brute force detection

Events are correlated per source over a sliding window, and three things are
worth telling you about:

| Alert | Fires when |
|---|---|
| `brute_force` | enough failures from one source inside the window (default 5 in 60s) |
| `user_enumeration` | one source tries many different accounts (default 4) |
| `success_after_failures` | a login **succeeds** right after failures from the same source — what a successful brute force looks like from the log |

```
!! 2026-08-11 03:12:16  brute_force             203.0.113.19   5 failed attempts in 16s (root, admin, test, oracle) [routed, no MAC obtainable]
!! 2026-08-11 03:12:16  user_enumeration        203.0.113.19   4 different accounts tried in 16s (root, admin, test, oracle)
!! 2026-08-11 03:12:56  success_after_failures  192.168.1.42   kali logged in after 4 failed attempt(s) from this source within 9s [00:15:5d:ef:af:93]
```

Windows are measured against each event's own timestamp, never the wall clock,
so scanning last month's log produces exactly the alerts it would have produced
live. Repeat alerts for the same source and kind are suppressed for five
minutes, so one attack is one alert rather than one per packet. Detection runs
over every event even when the display is filtered — narrowing the view must
not change what counts as an attack.

Tune with `--threshold N` and `--window SECONDS`, or switch it off with
`--no-alerts`.

## Install

From PyPI, on any distribution:

```bash
pipx install spurenjaeger      # or: pip install --user spurenjaeger
```

The graphical interface additionally needs PyGObject, which must come from the
distribution rather than pip — `sudo apt install python3-gi gir1.2-gtk-3.0` on
Debian-family systems.

As a Debian package (what Kali, Debian and Ubuntu users want):

```bash
sudo apt install devscripts debhelper dh-python pybuild-plugin-pyproject \
                 python3-all python3-setuptools python3-pytest
dpkg-buildpackage -us -uc -b
sudo dpkg -i ../spurenjaeger_0.2.0_all.deb
sudo apt install -f          # pulls the recommended GTK packages
```

Or straight from the source tree for development:

```bash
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

## Graphical interface

```bash
sudo apt install python3-gi gir1.2-gtk-3.0    # distro packages, not PyPI
spurenjaeger-gui                              # or: spurenjaeger-gui -l /var/log/auth.log -s
```

Live event table coloured by severity, filters for failures and for peers whose
MAC is actually resolvable, a detail pane showing the attribution reasoning and
the raw log line, and JSON export of whatever is currently on screen.

The monitor runs on its own thread and never touches GTK: events reach the
window through a queue drained on the main loop, in bounded batches, so a burst
of log traffic cannot freeze the interface. Auto-scroll pauses while you are
scrolled up reading something.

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
pytest                      # GTK tests skip without PyGObject or a display
xvfb-run -a pytest          # includes them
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
  detect.py          sliding-window correlation into brute force alerts
  filters.py         the filter predicate, shared by both front ends
  cli.py             command line front end
  gui/
    window.py        main window, threading boundary, error surfacing
    eventtable.py    filtered, auto-scrolling event list
    details.py       selected event, attribution reasoning, raw line
    app.py           Gtk.Application and its options
data/
  spurenjaeger.desktop   menu entry for Kali/GNOME/XFCE
debian/                  Debian packaging (dh + pybuild), man pages
```

Adding support for another daemon means appending one `Rule` in
`parsers/rules.py`; nothing else changes.

## Status

Core, CLI, GTK3 interface, brute force detection and packaging for both Debian
and Arch are working, covered by 100 tests. The Debian package is
lintian-clean; the Arch package builds under `makepkg` with no namcap errors.

The changelog targets `unstable`, which is what Debian and Kali expect. Running
lintian on an *Ubuntu* host reports `bad-distribution-in-changes-file` for it;
that tag is an artefact of the host distribution, not a packaging defect.

Next step towards a Kali tool submission: open a request on
[bugs.kali.org](https://bugs.kali.org) describing the tool, its dependencies,
how it differs from existing ones, and pointing at this repository.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
