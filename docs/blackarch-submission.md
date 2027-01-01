# BlackArch submission — draft

BlackArch does not use a form. A submission is either an issue on
<https://github.com/BlackArch/blackarch/issues> asking for the tool, or a pull
request adding `packages/spurenjaeger/PKGBUILD`. The PKGBUILD is ready in
`packaging/blackarch/PKGBUILD`.

**Source:** the PKGBUILD builds from the GitHub archive of tag `v0.2.0`
(`https://github.com/alikiratli/spurenjaeger/archive/refs/tags/v0.2.0.tar.gz`),
so no PyPI upload is needed. The `sha512sum` is the checksum of that archive.

---

## Route A — issue (recommended for a first contact)

Title:

```
spurenjaeger: authentication log monitor with layer-2 attribution of login attempts
```

Body:

> **Tool:** spurenjaeger
> **Version:** 0.2.0
> **Homepage:** https://github.com/alikiratli/spurenjaeger
> **Source:** https://github.com/alikiratli/spurenjaeger/archive/refs/tags/v0.2.0.tar.gz
> **Licence:** GPL-3.0-or-later
> **Groups:** `blackarch-defensive`, `blackarch-forensic`, `blackarch-networking`
>
> Spurenjäger reads Linux authentication logs and answers one question per
> event: who tried to log in, from where, and can that origin be tied to a
> physical device?
>
> It parses `/var/log/auth.log`, `/var/log/secure` or the systemd journal and
> recognises `sshd`, `sudo`, `su` and `login` events — successful and failed
> logins, attempts against non-existent accounts, session activity, and
> privilege escalation including the command run under `sudo`. Rotated and
> gzipped archives are read as well, and live mode survives logrotate without
> losing events.
>
> Where the peer sits on an attached subnet, its MAC address is resolved from
> the kernel neighbour table (`/proc/net/arp`, `ip neigh`). If the peer is on
> the local network but missing from the cache, a single UDP datagram to the
> discard port provokes ARP/NDP resolution — no raw sockets, no elevated
> privileges.
>
> The part worth reviewing: **a MAC is reported only when it is genuinely the
> peer's.** Routed connections have their layer-2 header rewritten at every
> hop, so the only locally observable MAC is the gateway's. Passing that off as
> the attacker's MAC would be false, so the tool reports the limitation
> instead. Events are classified as `same subnet`, `routed`, `localhost` or
> `no network peer`, and the reasoning is shown rather than left implicit.
>
> Events are also correlated per source over a sliding window into three
> alerts: a burst of failures, one source trying many accounts, and a login
> succeeding right after failures from the same source — what a successful
> brute force looks like from the log. Windows run on each event's own
> timestamp, so an old log yields the alerts it would have yielded live.
>
> Ships a CLI and a GTK 3 interface. Core has no third-party Python
> dependencies; `python-gobject` and `gtk3` are optdepends for the GUI, which
> names the missing packages and exits cleanly without them.
>
> **Existing tools:** `fail2ban` and `sshguard` block but do not attribute;
> `arpwatch` tracks MAC/IP pairings but knows nothing about authentication
> events; `logwatch` summarises after the fact with no network view. The gap
> this fills is the correlation between the two, and being explicit about when
> the correlation is impossible.
>
> A PKGBUILD is ready and included below (or as a PR if you prefer). It builds
> with the PEP 517 setuptools template, runs the test suite in `check()`, and
> installs both man pages and the desktop entry.
>
> ```
> <paste packaging/blackarch/PKGBUILD here>
> ```

## Route B — pull request

The developer guide asks for this workflow:

1. Build the PKGBUILD in a clean chroot to prove no build dependency is
   missing.
2. Install and run it there to prove no runtime dependency is missing.
3. Install it on a full BlackArch system to check for file conflicts.
4. Add `packages/spurenjaeger/PKGBUILD`.
5. Add `spurenjaeger` to `lists/to-release` — **not** `lists/to-release-arm`.
6. Open the PR titled `spurenjaeger: initial commit`.

Steps 1 and 2 are done: the package builds and runs in a clean Arch chroot
(see below). Step 3 — installing on a full BlackArch system to check for file
conflicts — has not been done, since that needs BlackArch itself. The paths
the package claims are `/usr/bin/spurenjaeger{,-gui}`,
`/usr/share/man/man1/spurenjaeger{,-gui}.1.gz`,
`/usr/share/applications/spurenjaeger.desktop` and the Python site-packages
directory, none of which are shared with another package, so a conflict is
unlikely but unproven.

## What has actually been verified

Built and installed with real `makepkg` in an Arch chroot (Arch bootstrap
rootfs, `base-devel`, Python 3.14.6, namcap 3.6.0):

- The `sha512sums` line validates against the sdist.
- `makepkg -f` completes: `build()`, `check()` and `package()` all succeed,
  producing `spurenjaeger-0.2.0-1-any.pkg.tar.zst`.
- `check()` runs the suite in the build environment — 78 passed, 22 skipped.
  The GTK tests skip themselves because the chroot has no display, which is
  the behaviour they are designed for.
- `namcap` on the built package reports **no errors**. The warnings read
  "Dependency X detected but optional" for `python-gobject`, `gtk3`, `glib2`
  and `pango` — correct, since the GUI genuinely is optional — plus two about
  the console entry points referencing their own modules. `namcap` on the
  PKGBUILD reports only "Missing Maintainer tag", which BlackArch's own
  template and packages also omit.
- `pacman -U` installs it, and the installed copy runs from `/`: `--version`,
  `scan` against a log file with correct scope classification and brute force
  alerts actually firing, both man pages in place, and `spurenjaeger-gui`
  exiting with status 3 and naming the missing packages when PyGObject is
  absent.

Two defects were found and fixed this way:

- `namcap` errored with `Dependency glib2 detected and not included`. The GUI
  uses `GLib` and `Gio` directly and neither was declared; `glib2` (and
  `pango`, for the same reason) are now listed in `optdepends`.
- `license=('GPL3')` errored as not a valid SPDX identifier. Current Arch
  requires SPDX, so it is `GPL-3.0-or-later`. Older BlackArch PKGBUILDs still
  carry the legacy form; namcap no longer accepts it.

One warning during `check()` comes from PyGObject itself
(`GLib.unix_signal_add_full is deprecated`), not from this project.

The chroot build above used the sdist. The source has since been switched to
the GitHub archive of tag `v0.2.0` (01.01.2027). Checked for the archive:

- It downloads from the `source=` URL and its sha512 matches the PKGBUILD
  (`4cebca5f…67b2df5a`); a second download gave the same checksum.
- It unpacks to `spurenjaeger-0.2.0/`, so the `cd "$pkgname-$pkgver"` lines
  hold, and it contains `debian/spurenjaeger{,-gui}.1`,
  `data/spurenjaeger.desktop`, `README.md`, `LICENSE` and `tests/`.
- The version in `pyproject.toml` is static (`0.2.0`), so the build does not
  need `.git`.
- `python -m build --wheel --no-isolation` builds
  `spurenjaeger-0.2.0-py3-none-any.whl` from it, and `pytest` gives
  78 passed, 22 skipped — the same result as in the chroot.

Not yet repeated with the archive: `makepkg` and `namcap` in a clean Arch
chroot. Do that once before opening the issue or PR.

**Caveat:** GitHub's auto-generated archives are not guaranteed byte-stable
over time; if GitHub ever regenerates them, the checksum changes and the build
fails until it is updated. To rule this out, attach
`dist/spurenjaeger-0.2.0.tar.gz` to the `v0.2.0` release as an asset and point
`source=` at the asset URL — a file uploaded to a release does not change.
