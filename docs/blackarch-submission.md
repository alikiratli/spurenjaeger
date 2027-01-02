# BlackArch submission

- Package request: <https://github.com/BlackArch/blackarch/issues/5187>
- BlackArch prefers pull requests, so the package is submitted as one. It adds
  `packages/spurenjaeger/PKGBUILD` (a copy of `packaging/blackarch/PKGBUILD`)
  and a line in `lists/to-release`, titled `spurenjaeger: initial commit`.

The PKGBUILD follows `python/PKGBUILD-python-PEP517-setuptools` from
[blackarch-pkgbuilds](https://github.com/BlackArch/blackarch-pkgbuilds), plus
`check()` and the man pages, desktop entry, icon and AppStream metadata. Its
source is the sdist attached to the GitHub release, as the project is not on
PyPI.

## Verification

`.github/workflows/arch.yml` runs in the `blackarchlinux/blackarch` container:

- `pkgcheck`, the style check BlackArch's own CI runs. It requires the empty
  line at the end of the PKGBUILD.
- `makepkg`, including the test suite in `check()`; `namcap` without errors.
- Every packaged path is looked up in the Arch and BlackArch file databases.
- `pacman -U`, then the installed tool scans a sample log.
- Logins to a real `sshd` are read back from a real journal.

## Updating

Release first, with the sdist attached, then set `pkgver` and `sha512sums` from
the downloaded file. The sdist does not contain the PKGBUILD, so the checksum
is not circular.
