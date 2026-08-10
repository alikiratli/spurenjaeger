"""GTK3 front end.

PyGObject is a distro package, not a PyPI dependency: on Kali/Debian it comes
from `python3-gi`, and mixing that with a pip-installed copy breaks the typelib
lookup. So the import is attempted lazily and, when it fails, the user is told
exactly which package to install instead of being shown a bare ImportError.
"""

from __future__ import annotations

import sys

MISSING_GTK_MESSAGE = """\
Spurenjaeger's graphical interface needs PyGObject with GTK 3 bindings.

On Kali, Debian or Ubuntu:

    sudo apt install python3-gi gir1.2-gtk-3.0

The command line interface works without them:

    spurenjaeger scan
    spurenjaeger watch
"""


def gtk_available() -> bool:
    try:
        import gi

        gi.require_version("Gtk", "3.0")
        from gi.repository import Gtk  # noqa: F401
    except (ImportError, ValueError):
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    if not gtk_available():
        print(MISSING_GTK_MESSAGE, file=sys.stderr)
        return 3

    from .app import SpurenjaegerApp

    return SpurenjaegerApp().run(argv if argv is not None else sys.argv)
