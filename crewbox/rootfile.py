"""Files and folders crewbox writes as root: root's alone, replaced in one step.

crewbox keeps the umask it was started with, which may be 077 (a member's choice, or sudo's): then
`os.makedirs(path, mode=0o755)` makes 700 folders, and `/etc/crewbox` would hide the ports list from
the member, whose `check` reads it. Every folder and file made here is given its mode explicitly,
whatever the umask (an earlier comment said crewbox set 077 itself; only a helper does).
"""

from __future__ import annotations

import os


def ensure_dir(path: str, mode: int = 0o755) -> list[str]:
    """Make `path` and any missing parents, each with `mode` whatever the umask. Returns the folders made."""
    missing = []
    current = path
    while current and current != os.path.dirname(current) and not os.path.isdir(current):
        missing.append(current)
        current = os.path.dirname(current)
    made = []
    for folder in reversed(missing):
        try:
            os.mkdir(folder, mode)
        except FileExistsError:
            continue
        os.chmod(folder, mode)
        made.append(folder)
    return made


def write(path: str, text: str, mode: int = 0o644, dir_mode: int = 0o755) -> None:
    """Write `text` to `path` as root's alone, through a temporary file renamed over it."""
    ensure_dir(os.path.dirname(path), dir_mode)
    tmp = f"{path}.crewbox-tmp"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chown(tmp, 0, 0)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def read(path: str) -> str | None:
    try:
        with open(path) as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return None


def remove(path: str) -> bool:
    """Delete a file if it's there. Returns True if it was."""
    try:
        os.unlink(path)
        return True
    except FileNotFoundError:
        return False


def remove_empty_dir(path: str) -> bool:
    """Delete a folder only if it is empty. Returns True if it was deleted."""
    try:
        os.rmdir(path)
        return True
    except OSError:
        return False
