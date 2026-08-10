"""GTK3 front end.

PyGObject is a distro package, not a PyPI dependency: on Kali/Debian it comes
from `python3-gi`, and mixing that with a pip-installed copy breaks the typelib
lookup. So the import is attempted lazily and, when it fails, the user is told
exactly which package to install instead of being shown a bare ImportError.

The display is checked the same way. Gtk.Application.run() does not fail
cleanly when no display can be opened, so the check has to happen before it is
ever reached.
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

NO_DISPLAY_MESSAGE = """\
Spurenjaeger's graphical interface needs a display, and none could be opened.

Over SSH, forward one:

    ssh -X user@host

Or use the command line interface, which needs no display:

    spurenjaeger scan
    spurenjaeger watch
"""


def check_environment() -> str | None:
    """Return None when the GUI can run, otherwise the message to show."""
    try:
        import gi

        gi.require_version("Gtk", "3.0")
        from gi.repository import Gtk
    except (ImportError, ValueError):
        return MISSING_GTK_MESSAGE

    # init_check() reports failure instead of aborting, unlike Gtk.init(), and
    # unlike Gtk.Application.run() it returns rather than blocking.
    if not Gtk.init_check([])[0]:
        return NO_DISPLAY_MESSAGE
    return None


def gtk_available() -> bool:
    return check_environment() is None


def main(argv: list[str] | None = None) -> int:
    problem = check_environment()
    if problem is not None:
        print(problem, file=sys.stderr)
        return 3

    from .app import SpurenjaegerApp

    return SpurenjaegerApp().run(argv if argv is not None else sys.argv)
