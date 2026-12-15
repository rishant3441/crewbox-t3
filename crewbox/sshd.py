"""agentbox never logs in over SSH.

An agent can write its own `~agentbox/.ssh/authorized_keys`. On a machine with an SSH server, a key planted there
lets anyone holding it log in as agentbox, outside its user manager and every limit on it. So on any machine
where sshd is installed, setup writes a file in `/etc/ssh/sshd_config.d/` that refuses agentbox whatever keys
it has, and `check` fails if agentbox's home has an `authorized_keys` at all.

sshd reads its configuration when it starts or reloads, so the file counts from then: setup never restarts or
reloads sshd itself (it says how). It checks the new configuration with `sshd -t` first and takes its file
away again if sshd rejects it, so sshd's next start can't fail because of crewbox. The file sorts before the
others in the folder, so no `Match` block of theirs can enclose it, and `sshd -T` confirms agentbox is refused.

`check` trusts sshd over the file where it can: run as root it asks `sshd -T` for agentbox's
effective settings; as the member it warns when `sshd_config` doesn't include the folder before its first
`Match`, or when sshd's unit isn't found; and it looks for key files where `AuthorizedKeysFile` says.
"""

from __future__ import annotations

import glob
import os
import subprocess

from . import AGENT_USER, rootfile
from .agentbox import SYSTEM_PATH, _root_owned
from .ui import CrewboxError, changed, done, listed, plan, say, shown, theirs

ROW = "SSH"
SSHD = "/usr/sbin/sshd"
CONF_DIR = "/etc/ssh/sshd_config.d"
CONF = os.path.join(CONF_DIR, "00-crewbox.conf")
MAIN_CONF = "/etc/ssh/sshd_config"
KEY_FILES = (".ssh/authorized_keys", ".ssh/authorized_keys2")  # sshd's default AuthorizedKeysFile
UNITS = ("ssh.service", "sshd.service")  # Ubuntu's name, and other distributions' (an alias on Ubuntu)
UNIT_DIRS = ("/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")
# Reload sshd if it runs; do nothing if it doesn't (socket-activated and idle: its next start reads the file).
# `reload` fails on a unit that isn't running.
RELOAD = "sudo systemctl try-reload-or-restart"


def unit() -> str:
    """sshd's unit here: Ubuntu's and Debian's ssh.service, or sshd.service elsewhere."""
    for name in UNITS:
        if any(os.path.exists(os.path.join(d, name)) for d in UNIT_DIRS):
            return name
    return UNITS[0]


def reload_command() -> str:
    return f"{RELOAD} {unit()}"


def installed() -> bool:
    return os.path.exists(SSHD)


def render(user: str = AGENT_USER) -> str:
    return (f"# crewbox: {user} never logs in over SSH. An agent can write ~{user}/.ssh/authorized_keys;\n"
            f"# this refuses {user} whatever keys are there. Written by `crewbox server setup` or `laptop setup`;\n"
            "# changes here are overwritten. sshd reads it when it starts or reloads.\n"
            f"# Undo: sudo rm {CONF} && {RELOAD} ssh   (sshd.service on some systems)\n"
            f"DenyUsers {user}\n")


def wanted_files(user: str = AGENT_USER) -> dict[str, str]:
    return {CONF: render(user)} if installed() else {}


def _sshd(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run([SSHD, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          env={"PATH": SYSTEM_PATH + ":/usr/sbin:/sbin", "LANG": "C.UTF-8"}, timeout=60)


def effective(user: str = AGENT_USER) -> dict[str, list[str]] | None:
    """sshd's effective settings for a login as `user` (`sshd -T -C`, as root): each key's values, or None if
    sshd won't say (not root, or a configuration it rejects)."""
    try:
        result = _sshd(["-T", "-C", f"user={user},host=localhost,addr=127.0.0.1"])
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    out: dict[str, list[str]] = {}
    for line in result.stdout.splitlines():
        key, _, value = line.partition(" ")
        out.setdefault(key.lower(), []).extend(value.split())
    return out


def refused(user: str = AGENT_USER) -> bool:
    """sshd's effective configuration for a login as `user` lists it in DenyUsers (`sshd -T`, as root)."""
    found = effective(user)
    return bool(found) and user in found.get("denyusers", [])


def read_config(path: str = MAIN_CONF, depth: int = 0) -> tuple[list[tuple[str, str]], list[str]]:
    """The global section of sshd's configuration, as the member can read it: (keyword, value) in the order sshd
    reads them, `Include`s followed, up to the first `Match`; and the files it couldn't read. sshd takes the
    first value of most keywords."""
    lines: list[tuple[str, str]] = []
    unread: list[str] = []
    try:
        with open(path) as f:
            text = f.read()
    except OSError:
        return lines, [path]
    for raw in text.splitlines():
        words = raw.split("#", 1)[0].split(None, 1)
        if not words:
            continue
        key, value = words[0].lower(), (words[1].strip() if len(words) > 1 else "")
        if key == "match":
            lines.append(("match", value))
            break
        if key == "include" and depth < 8:
            for pattern in value.split():
                pattern = pattern if os.path.isabs(pattern) else os.path.join("/etc/ssh", pattern)
                for included in sorted(glob.glob(pattern)):
                    more, missed = read_config(included, depth + 1)
                    lines.append(("included", included))
                    lines.extend(more)
                    unread.extend(missed)
                    if any(k == "match" for k, _ in more):
                        return lines, unread
            continue
        lines.append((key, value))
    return lines, unread


def matched_values(keyword: str, path: str = MAIN_CONF, depth: int = 0, inside: bool = False) -> list[str]:
    """Every value of `keyword` set inside a `Match` block, as the member can read the files, `Include`s followed.
    As the member crewbox can't tell which blocks match agentbox, so it takes them all."""
    try:
        with open(path) as f:
            text = f.read()
    except OSError:
        return []
    out: list[str] = []
    for raw in text.splitlines():
        words = raw.split("#", 1)[0].split(None, 1)
        if not words:
            continue
        key, value = words[0].lower(), (words[1].strip() if len(words) > 1 else "")
        if key == "match":
            inside = True
        elif key == "include" and depth < 8:
            for pattern in value.split():
                pattern = pattern if os.path.isabs(pattern) else os.path.join("/etc/ssh", pattern)
                for included in sorted(glob.glob(pattern)):
                    out += matched_values(keyword, included, depth + 1, inside)
        elif key == keyword and inside:
            out += value.split()
    return out


def includes_folder(config: list[tuple[str, str]]) -> bool:
    """crewbox's file is read: sshd_config includes it before any Match block."""
    return ("included", CONF) in config


def key_files(config: list[tuple[str, str]] | None, home: str, user: str = AGENT_USER,
              settings: dict[str, list[str]] | None = None, matched: list[str] | None = None) -> list[str]:
    """Where sshd looks for `user`'s keys: `sshd -T`'s AuthorizedKeysFile when root asked, else the first one in
    the configuration's global section, else sshd's default, and each one a `Match` block sets (`matched`).
    %h, %u and %% expanded; relative paths are in the home folder. "none" means no file."""
    values = (settings or {}).get("authorizedkeysfile")
    if values is None:
        values = next((v.split() for k, v in (config or []) if k == "authorizedkeysfile"), list(KEY_FILES))
        values = values + [v for v in (matched or []) if v not in values]
    out = []
    for value in values:
        if value.lower() == "none":
            continue
        path = value.replace("%%", "\0").replace("%h", home).replace("%u", user).replace("\0", "%")
        out.append(path if os.path.isabs(path) else os.path.join(home, path))
    return out


def setup(user: str = AGENT_USER) -> bool:
    """The root step. Returns True if it wrote the file."""
    if not installed():
        done("no SSH server on this machine: nothing to refuse agentbox")
        return False
    text = render(user)
    if rootfile.read(CONF) == text and _root_owned(CONF):
        done(f"sshd refuses {user} ({CONF})")
        return False
    plan(f"write {CONF}: sshd refuses {user}, whatever keys an agent puts in its home")
    rootfile.write(CONF, text)
    checked = _sshd(["-t"])
    if checked.returncode != 0:
        rootfile.remove(CONF)
        raise CrewboxError(f"sshd rejects its configuration with {CONF} in it, so crewbox took the file away "
                           f"again: {(checked.stderr or checked.stdout).strip()[:300]}")
    if not refused(user):
        rootfile.remove(CONF)
        raise CrewboxError(f"With {CONF} in place, `sshd -T` still doesn't refuse {user} (a `Match` block or an "
                           "earlier DenyUsers/AllowUsers may decide first), so crewbox took the file away again.")
    changed(f"sshd refuses {user} from its next start or reload")
    say(f"        crewbox doesn't reload sshd itself. To apply it now: `{reload_command()}` "
        "(open sessions stay; it does nothing if sshd isn't running).")
    return True


def judge_conf(text: str | None, owned: bool, sshd_present: bool, started_us: int = 0,
               written_us: int = 0, *, included: bool | None = True, unit_found: bool = True,
               settings: dict[str, list[str]] | None = None) -> tuple[str, str]:
    """`started_us` is sshd's start and `written_us` the file's last change, both on the monotonic clock (0:
    unknown). systemd keeps no record of a reload, so a start before the file can only be a warning.

    `settings` is `sshd -T`'s answer for a login as agentbox (root only; None when it couldn't ask),
    which decides over the file; `included` whether sshd_config includes the file before its first Match (None:
    couldn't read it); `unit_found` whether systemd knows sshd's unit, so its start time means something."""
    from .launcher import setup_sudo
    if not sshd_present:
        return "SKIP", "no SSH server on this machine"
    if not (text == render() and owned):
        what = "missing" if text is None else ("not root's alone" if not owned else "not what this crewbox writes")
        return "FAIL", (f"{CONF} is {what}, so a key an agent plants lets anyone log in as {AGENT_USER}. Run "
                        f"`{setup_sudo()}`")
    if settings is not None and AGENT_USER not in settings.get("denyusers", []):
        return "FAIL", (f"{CONF} is in place, but `sshd -T` for a login as {AGENT_USER} doesn't list it in "
                        f"DenyUsers: a Match block, or a file sshd reads first, decides before it. A key an agent "
                        f"plants lets anyone log in as {AGENT_USER}")
    if included is False:
        return "WARN", (f"{CONF} is in place, but {MAIN_CONF} doesn't include {CONF_DIR}/*.conf before its first "
                        f"Match block, so sshd may not read it. Add `Include {CONF_DIR}/*.conf` at the top of "
                        f"{MAIN_CONF}, then `{reload_command()}`")
    if not unit_found:
        return "WARN", (f"{CONF} is in place, but systemd knows no unit for sshd ({' or '.join(UNITS)}), so crewbox "
                        f"can't tell when sshd last read its configuration. Restart sshd however it's run here")
    if started_us and written_us > started_us:
        return "WARN", (f"{CONF} is in place, but sshd started before it was written and reads it only when it "
                        f"starts or reloads: unless it was reloaded since (systemd keeps no record of that), it "
                        f"doesn't refuse {AGENT_USER} yet. `{reload_command()}` applies it; open sessions stay")
    asked = (f"; `sshd -T` for a login as {AGENT_USER} lists it in DenyUsers" if settings is not None else
             f"; {MAIN_CONF} includes it" + (" (run as root, `check` also asks `sshd -T`)" if included else ""))
    return "PASS", (f"{CONF}: sshd refuses {AGENT_USER}, whatever keys are in its home; sshd started "
                    "after it was written" + asked if started_us else
                    f"{CONF}: sshd refuses {AGENT_USER}, whatever keys are in its home, from sshd's "
                    "start or reload after it was written" + asked)


def judge_keys(paths: list[str], found: dict[str, dict | None]) -> tuple[str, str]:
    """`paths` is crewbox's own list of the files sshd would take agentbox's keys from (`key_files`: sshd's
    configuration, read as root, and agentbox's home from passwd); `found` is agentbox's stat of them (None where
    there's none), whose keys are agentbox's text (a `Theirs` each, `Agentbox.stat`).

    The row names each file from crewbox's own list, matched to the answer (never the answer's
    key), shown as a value as before (a path sshd's configuration names may hold any character), and says its fix
    in words. `shell_word` refuses agentbox's text, so the command this built from the answer's keys stopped
    the row with "a bug in crewbox" instead. A file crewbox asked about that the answer doesn't name fails (closed).
    The fix removes them as agentbox: an agent could have made a folder on the way a link to someone else's,
    and root would follow it."""
    paths = list(dict.fromkeys(paths))  # each once: sshd's configuration can name a file twice
    unknown = [path for path in paths if path not in found]
    if unknown:
        return "FAIL", (f"crewbox couldn't tell whether {AGENT_USER} has {listed(map(shown, unknown))}: the look as "
                        f"{AGENT_USER} didn't answer for it. Run `crewbox check` again")
    present = [path for path in paths if found[path] is not None]
    if present:
        return "FAIL", (f"{AGENT_USER} has {listed(map(shown, present))}: with an SSH server, anyone with a key "
                        f"in it logs in as {AGENT_USER}, outside its user manager and its limits. Remove "
                        f"{'it' if len(present) == 1 else 'each'} as {AGENT_USER}, never as root (an agent could "
                        f"have put a link to someone else's file on the way): `sudo -u {AGENT_USER} rm --` with the "
                        "file's path after it")
    return "PASS", (f"no authorized_keys file for {AGENT_USER} where sshd looks "
                    f"({listed(map(shown, paths)) or 'nowhere'})")

