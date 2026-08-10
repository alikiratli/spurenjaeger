# BlackArch submission — draft

BlackArch does not use a form. A submission is either an issue on
<https://github.com/BlackArch/blackarch/issues> asking for the tool, or a pull
request adding `packages/spurenjaeger/PKGBUILD`. The PKGBUILD is ready in
`packaging/blackarch/PKGBUILD`.

**Prerequisite:** the PKGBUILD sources the release from PyPI, so
`spurenjaeger 0.1.0` must be uploaded there first — the `sha512sum` in the
PKGBUILD is the checksum of the exact sdist in `dist/`. See "If you would
rather not depend on PyPI" below for the alternative.

---

## Route A — issue (recommended for a first contact)

Title:

```
spurenjaeger: authentication log monitor with layer-2 attribution of login attempts
```

Body:

> **Tool:** spurenjaeger
> **Version:** 0.1.0
> **Homepage:** https://github.com/alikiratli/spurenjaeger
> **Source:** https://pypi.org/project/spurenjaeger/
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

Steps 1–3 need an Arch or BlackArch machine. Without one, Route A is the
honest option: send the PKGBUILD and say plainly that it has not been built in
a clean chroot yet.

## What has actually been verified

Not built under `makepkg` — no Arch system was available. What was checked, on
the real sdist:

- `bash -n` on the PKGBUILD: valid.
- The `sha512sum` matches the sdist in `dist/`.
- `build()` — `python -m build --wheel --no-isolation` produces the wheel.
- `check()` — 71 tests pass.
- `package()` — `python -m installer` plus the `install` lines produce the
  expected tree: both entry points, the Python package including `py.typed`,
  both man pages, the desktop entry, README and LICENSE.
- The staged copy runs outside the source tree.

The remaining unknowns are Arch-specific: dependency names resolving
(`python-gobject`, `gtk3`, `iproute2` all exist in Arch), and namcap/file
conflicts.

## If you would rather not depend on PyPI

Replace the source line and checksum with the GitHub release tarball:

```bash
source=("$pkgname-$pkgver.tar.gz::https://github.com/alikiratli/spurenjaeger/archive/refs/tags/v$pkgver.tar.gz")
sha512sums=('<sha512 of that tarball>')
```

Note that GitHub's auto-generated archives are not guaranteed byte-stable over
time, which is why the PyPI sdist — immutable once published — is the better
source.
