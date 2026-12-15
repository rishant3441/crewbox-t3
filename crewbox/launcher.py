"""crewbox's own command as a member types it, and the root commands it prints.

`bin/crewbox` works through a link, so the README has each member link it into their own
`~/.local/bin`, which Ubuntu puts on the PATH: no root needed. `sudo` doesn't look there
(its `secure_path`), so every command crewbox prints for sudo names the launcher by its
full path, links resolved: `sudo /home/alex/crewbox/bin/crewbox server setup`. Not `~`, which
is root's home in a root shell, and not the link, which a member may not have made.
"""

from __future__ import annotations

import os
import shlex
import pwd
import shutil
import sys

LINK = "~/.local/bin/crewbox"
# The launcher of the crewbox that is running: bin/crewbox beside this package.
LAUNCHER = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "bin", "crewbox")


def _home() -> str:
    """The member's home, under sudo too."""
    name = os.environ.get("SUDO_USER") if os.geteuid() == 0 else None
    try:
        return pwd.getpwnam(name).pw_dir if name else pwd.getpwuid(os.geteuid()).pw_dir
    except KeyError:
        return os.path.expanduser("~")


def path() -> str:
    """The launcher's full path, for commands crewbox prints for sudo."""
    if os.path.isfile(LAUNCHER):
        return LAUNCHER
    started = sys.argv[0] if sys.argv else ""
    return os.path.realpath(started) if os.path.basename(started) == "crewbox" else LINK


def sudo(args: str) -> str:
    return f"sudo {path()} {args}"


def _on_wsl() -> bool:
    """A laptop's WSL distro, where the root step is `laptop setup`."""
    try:
        with open("/proc/sys/kernel/osrelease") as f:
            return "microsoft" in f.read().lower()
    except OSError:
        return False


def setup_sudo() -> str:
    """The root setup command for this host: `laptop setup` in WSL, `server setup` elsewhere."""
    return sudo("laptop setup" if _on_wsl() else "server setup")


def setup_hint() -> str | None:
    """One line for a member who started `bin/crewbox` and has no `crewbox` command yet."""
    started = sys.argv[0] if sys.argv else ""
    if os.geteuid() == 0 or os.path.basename(started) != "crewbox" or shutil.which("crewbox"):
        return None
    root = f"sudo doesn't look there, so root steps name the launcher in full: `{setup_sudo()}`."
    if os.path.lexists(os.path.join(_home(), ".local", "bin", "crewbox")):
        return ("crewbox: tip: ~/.local/bin/crewbox is there, but ~/.local/bin isn't on this shell's PATH: log in "
                f'again, or run `export PATH="$HOME/.local/bin:$PATH"` (see the README, Install). {root}')
    target = os.path.realpath(started)
    return (f"crewbox: tip: make `crewbox` a command with `mkdir -p ~/.local/bin && ln -s {shlex.quote(target)} {LINK}`, "
            f"then log in again (see the README, Install). {root}")
