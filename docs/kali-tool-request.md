# Kali new tool request — draft

Submit at <https://bugs.kali.org> after the prerequisites below are met.

**Report settings**

| Field | Value |
|---|---|
| Category | New Tool Requests |
| Reproducibility | N/A |
| Severity | minor |
| Priority | normal |

**Summary line**

```
Spurenjäger - authentication log monitor with layer-2 attribution of login attempts
```

---

## Description (paste into the report body)

**[Name]**

Spurenjäger (package name: `spurenjaeger`)

**[Version]**

0.2.0 — release tag `v0.2.0`

**[Homepage]**

https://github.com/alikiratli/spurenjaeger

**[Download]**

https://github.com/alikiratli/spurenjaeger/archive/refs/tags/v0.2.0.tar.gz

**[Author]**

Ali Kiratli <alikiratlide@gmail.com>

**[Licence]**

GPL-3.0-or-later. Full text in `LICENSE`, machine-readable `debian/copyright`
in DEP-5 format.

**[Description]**

Spurenjäger reads Linux authentication logs and answers one question per
event: who tried to log in, from where, and can that origin be tied to a
physical device?

It parses `/var/log/auth.log`, `/var/log/secure` or the systemd journal and
recognises events from `sshd`, `sudo`, `su` and `login`: successful logins,
failed passwords, attempts against non-existent accounts, session open/close,
and privilege escalation including the command run under `sudo`. Rotated and
gzipped archives are read too, and live mode survives logrotate without
losing events.

Every event carries the source address, and where the peer sits on an attached
subnet its MAC address is resolved from the kernel neighbour table
(`/proc/net/arp` and `ip neigh`). If the peer is present on the local network
but absent from the neighbour cache, a single UDP datagram to the discard port
provokes ARP/NDP resolution — no raw sockets and no elevated privileges are
needed for this.

The design decision worth highlighting: **a MAC address is reported only when
it is genuinely the peer's.** For routed connections the layer-2 header is
rewritten at every hop, so the only MAC observable locally belongs to the
gateway. Reporting that as the attacker's MAC would be false, so the tool
reports the limitation instead. Each event is classified as `same subnet`,
`routed`, `localhost`, or `no network peer`, and the interface states the
reasoning rather than leaving the analyst to guess.

Events are correlated per source over a sliding window into three alerts: a
burst of failures from one source, one source trying many different accounts,
and — the one that matters — a login succeeding immediately after failures
from the same source, which is what a successful brute force looks like from
the log side. Windows are measured against each event's own timestamp rather
than the wall clock, so scanning an old log produces exactly the alerts it
would have produced live.

Both a command line interface and a GTK 3 window are provided. The GUI shows
events live, coloured by severity, with filters for failed attempts and for
peers whose MAC is actually resolvable, a detail pane carrying the parsed
fields and the raw log line, the newest alert above the table, and JSON
export.

**[Dependencies]**

* `python3` (>= 3.10) — no third-party Python modules; the core runs on a
  stock Kali install using only the standard library
* `python3-gi` and `gir1.2-gtk-3.0` — Recommends, needed only for the GUI. The
  GUI names the missing packages and exits cleanly when they are absent, so
  the CLI stays usable on a headless host.
* `iproute2` — Suggests. Used for `ip neigh` and subnet enumeration; without
  it IPv4 attribution still works through `/proc/net/arp`, but the peer cannot
  be placed and events are reported as scope `unknown` rather than guessed at.

Build-Depends: `debhelper-compat (= 13)`, `dh-python`,
`pybuild-plugin-pyproject`, `python3-all`, `python3-setuptools`,
`python3-pytest <!nocheck>`.

**[Similar tools]**

* `fail2ban`, `sshguard` — reactive blocking. They act on failed attempts but
  do not attribute them; no layer-2 information, no forensic view of what
  already happened.
* `logwatch` — periodic summary mailed out. No live view, no network
  attribution.
* `lnav` — an excellent general log navigator, but not auth-specific: no event
  model, no source classification, no MAC resolution.
* `arpwatch` — watches MAC/IP pairings on the wire but knows nothing about
  authentication events.
* `last`, `lastb`, `journalctl` — raw primitives with no correlation.

Spurenjäger sits where none of these do: it correlates the authentication
event with the layer-2 neighbour table and is explicit about when that
correlation is impossible. The nearest thing today is running `lnav` and
`arp -n` side by side and doing the reasoning by hand.

**[Activity]**

First release `v0.1.0` on 2026-08-10, `v0.2.0` on 2026-08-11 adding brute
force correlation. Actively developed; the repository is the sole upstream.
100 automated tests cover log parsing across both syslog timestamp formats,
scope classification, source selection, the filter predicate, the alert
correlation, and the GTK widgets (the GUI tests skip themselves without a
display, so the suite runs headless).

**[How to install]**

Already packaged for Debian in-tree; the `debian/` directory is part of the
release and builds a lintian-clean package:

```
tar xf spurenjaeger-0.2.0.tar.gz
cd spurenjaeger-0.2.0
sudo apt install debhelper dh-python pybuild-plugin-pyproject \
                 python3-all python3-setuptools python3-pytest
dpkg-buildpackage -us -uc -b
sudo dpkg -i ../spurenjaeger_0.2.0_all.deb
sudo apt install -f
```

The build runs the test suite. The package installs `/usr/bin/spurenjaeger`,
`/usr/bin/spurenjaeger-gui`, man pages for both, and a desktop entry under
`System`/`Security`.

**[How to use]**

```
# what is already in the log, rotated archives included
spurenjaeger scan

# only failed attempts, with the attribution reasoning
spurenjaeger scan -f -v

# follow the log live; survives logrotate
spurenjaeger watch

# only peers whose MAC can actually be resolved
spurenjaeger watch --local-only

# machine readable, for piping into other tooling
spurenjaeger scan --json

# what the network layer currently sees
spurenjaeger arp

# graphical interface
spurenjaeger-gui -s
```

Sample output:

```
TIME                 EVENT                  USER      ORIGIN          MAC                SCOPE
2026-08-10 21:30:01  login_success          root      192.168.1.42    a4:83:e7:2b:19:c0  same subnet
2026-08-10 21:30:02  login_failure          admin     203.0.113.19    -                  routed
2026-08-10 21:30:03  privilege_escalation   kali      pts/0           -                  -
```

Reading the authentication log requires membership in the `adm` group, the
default for the desktop user on Kali, or `sudo`.

**[Packaged]**

Not currently in Debian. Packaging is maintained upstream in the `debian/`
directory of the release, using `dh` with `pybuild`; `dpkg-buildpackage`
produces `spurenjaeger_0.2.0_all.deb`, and `lintian` reports no tags against
the binary package.

---

## Prerequisites

Both are done:

1. The repository is public, so `[Homepage]`, `[Download]` and the licence are
   all reachable.
2. `v0.2.0` is tagged with a GitHub release carrying a prebuilt `.deb`. Kali
   refuses `git clone` of a development branch, and the request points at the
   tag.

## Honest assessment of the odds

Two things are likely to draw questions from the Kali team, and it is better
to have answers ready than to be surprised:

**Project age.** The tool is new, with no user base and no track record. Kali
weighs whether a tool is actually used and maintained. Letting it live
publicly for a while, and being able to point at real usage, materially
improves the case.

**Scope.** Kali's tool policy is oriented towards offensive security work.
Spurenjäger is a defensive/forensic tool. That is not disqualifying — Kali
carries a forensics category — but the request should make the assessment
relevance explicit: verifying what a test generated on the target, checking
whether an engagement was detected and attributable, and lateral-movement
verification on a local segment, where the layer-2 attribution is exactly the
question a defender or a purple-team exercise asks.
