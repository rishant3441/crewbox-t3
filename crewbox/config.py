"""crewbox's own settings, out of agentbox's reach.

- The host's approved ports, each "agents may reach" or "blocked for agents",
  are the machine's, not a member's: one list, `/etc/crewbox/ports.json`, root's
  alone (644 in a 755 folder), changed only with sudo. Every member's `check` reads it,
  and so does the firewall. Earlier versions kept it in the member's
  `~/.config/crewbox/ports.json`; the next root run moves it.
- `~/.config/crewbox/host.json`, in the member's own account, holds the T3 Connect
  address `crewbox pair` found, and the address of each machine `crewbox link`
  linked this host to, which `crewbox update` asks and nothing else.

agentbox can change neither, so an agent can't approve its own ports.
"""

from __future__ import annotations

import json
import os
import stat
import time

from .hostinfo import Account, member_account
from .ui import CrewboxError, theirs


def config_dir(member: Account | None = None) -> str:
    member = member or member_account()
    if os.geteuid() == member.uid and os.environ.get("XDG_CONFIG_HOME"):
        base = os.environ["XDG_CONFIG_HOME"]
    else:
        base = os.path.join(member.home, ".config")
    return os.path.join(base, "crewbox")


def _path(name: str, member: Account | None = None) -> str:
    return os.path.join(config_dir(member), name)


def load(name: str, member: Account | None = None) -> dict:
    path = _path(name, member)
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError) as exc:
        raise CrewboxError(f"Could not read {path}: {theirs(exc)}") from exc
    return data if isinstance(data, dict) else {}


def save(name: str, data: dict) -> str:
    """Write a config file as the member. Refuses under sudo, so files never end up owned by root."""
    if os.geteuid() == 0:
        raise CrewboxError("crewbox writes its own config as you, not as root. Run this without sudo.")
    path = _path(name)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = f"{path}.tmp-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)
    return path


# --- approved ports (the machine's, root's alone) -------------------------------

SYSTEM_DIR = "/etc/crewbox"
PORTS_PATH = os.path.join(SYSTEM_DIR, "ports.json")
PORTS_FILE = "ports.json"  # its name in the member's ~/.config/crewbox in earlier versions
MAX_PORTS_FILE = 1 << 20
# Each approved port is either reachable by agents or blocked for them, by the agentbox
# firewall. An approval from before the choice existed counts as blocked.
REACH, BLOCKED = "reach", "blocked"
CHOICE_WORDS = {REACH: "agents may reach", BLOCKED: "blocked for agents"}


def _choice(entry) -> str:
    value = entry.get("agents") if isinstance(entry, dict) else None
    return value if value in CHOICE_WORDS else BLOCKED


def legacy_ports_path(member: Account | None = None) -> str:
    """Where earlier versions kept the list: the member's own ~/.config/crewbox/ports.json."""
    return _path(PORTS_FILE, member)


def _read_json(path: str, owner: int | None = None) -> dict | None:
    """A JSON object from a file, opened without following a link or waiting on a pipe; None if absent.

    Root reads the member's old list this way (`owner` is the member's uid), so a link or a pipe
    there can't make root read something else or hang.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise CrewboxError(f"Could not open {path}: {theirs(exc.strerror)}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CrewboxError(f"{path} is not a regular file; crewbox doesn't read it.")
        if owner is not None and st.st_uid != owner:
            raise CrewboxError(f"{path} belongs to uid {st.st_uid}, not to you; crewbox doesn't read it.")
        if st.st_size > MAX_PORTS_FILE:
            raise CrewboxError(f"{path} is larger than {MAX_PORTS_FILE} bytes; crewbox doesn't read it.")
        with os.fdopen(fd, "r") as f:
            fd = -1
            data = json.load(f)
    except (ValueError, UnicodeDecodeError) as exc:
        raise CrewboxError(f"Could not read {path}: {theirs(exc)}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
    return data if isinstance(data, dict) else {}


def _clean_ports(data: dict) -> dict:
    """Only well-formed entries: a port number, a note, a choice (blocked if missing), and who and when."""
    ports = {}
    for port, entry in ((data or {}).get("ports") or {}).items():
        if not str(port).isdigit() or not 1 <= int(port) <= 65535:
            continue
        entry = entry if isinstance(entry, dict) else {}
        kept = {"note": str(entry.get("note", "")), "agents": _choice(entry)}
        for key in ("approved", "by"):
            if isinstance(entry.get(key), str):
                kept[key] = entry[key]
        ports[str(int(port))] = kept
    return {"ports": dict(sorted(ports.items(), key=lambda item: int(item[0])))}


def ports_source() -> tuple[dict, str | None]:
    """(the list's data, the file it came from): /etc/crewbox/ports.json, or None when there's none.

    Until a root run moves it, a member's own run falls back on their old list, so the
    rows judge what the firewall was made from; `check` fails that row with the move's command.
    """
    data = _read_json(PORTS_PATH)
    if data is not None:
        return data, PORTS_PATH
    if os.geteuid() != 0:
        try:
            legacy = legacy_ports_path()
        except CrewboxError:
            return {}, None
        data = _read_json(legacy)
        if data is not None:
            return data, legacy
    return {}, None


def approved_ports() -> dict[int, str]:
    """{port: note} for every approved port."""
    return {port: note for port, (note, _) in port_choices().items()}


def port_choices() -> dict[int, tuple[str, str]]:
    """{port: (note, REACH or BLOCKED)} for every approved port."""
    data, _ = ports_source()
    entries = data.get("ports")
    choices = {}
    for port, entry in (entries.items() if isinstance(entries, dict) else ()):
        if str(port).isdigit():
            note = (entry or {}).get("note", "") if isinstance(entry, dict) else ""
            choices[int(port)] = (note, _choice(entry))
    return choices


def reach_ports() -> list[int]:
    """The ports marked "agents may reach", for the firewall."""
    return sorted(port for port, (_, choice) in port_choices().items() if choice == REACH)


def ports_file_problem(path: str | None = None) -> str | None:
    """Why the ports list can't be trusted, or None: it and its folder must be root's alone."""
    path = path or PORTS_PATH  # read at the call, not bound at import (it failed a test on a host with the list)
    for p in (path, os.path.dirname(path)):
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            return f"{p} is missing"
        if stat.S_ISLNK(st.st_mode):
            return f"{p} is a link"
        if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return f"{p} is not root's alone (uid {st.st_uid}, mode {stat.S_IMODE(st.st_mode):o})"
    return None


def _require_root(what: str) -> None:
    if os.geteuid() != 0:
        raise CrewboxError(f"{what} changes the host's ports list ({PORTS_PATH}, root's), so it runs with sudo.")


def save_ports(data: dict) -> str:
    """Write the host's list as root: 644 in a 755 folder, replaced in one step."""
    _require_root("Changing the approved ports")
    from . import rootfile
    rootfile.ensure_dir(SYSTEM_DIR, 0o755)  # 755 whatever crewbox's umask: the member's check reads the list
    tmp = f"{PORTS_PATH}.crewbox-tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w") as f:
        json.dump(_clean_ports(data), f, indent=2)
        f.write("\n")
    os.chown(tmp, 0, 0)
    os.chmod(tmp, 0o644)
    os.replace(tmp, PORTS_PATH)
    return PORTS_PATH


def migrate_ports(member: Account) -> tuple[str, str] | None:
    """Root: move a member's old list into /etc/crewbox the first time. Returns (what, path) or None.

    Only when the host has no list yet: once it has one, a member's old file is no longer read,
    and ("stale", path) says so. The old file is left where it is, for its owner to delete.
    """
    _require_root("Moving the approved ports")
    legacy = legacy_ports_path(member)
    if not os.path.lexists(legacy):
        return None
    if os.path.lexists(PORTS_PATH):
        return "stale", legacy
    data = _read_json(legacy, owner=member.uid)
    if data is None:
        return None
    save_ports(data)
    return "moved", legacy


def approve_port(port: int, note: str, agents: str = BLOCKED, by: str | None = None) -> tuple[str, str]:
    """Root: approve a port, reachable by agents or blocked for them. Returns (what happened, path)."""
    _require_root("Approving a port")
    if agents not in CHOICE_WORDS:
        raise CrewboxError(f"{agents!r} is not a choice: use {' or '.join(CHOICE_WORDS)}.")
    data = _clean_ports(_read_json(PORTS_PATH) or {})
    ports = data["ports"]
    current = ports.get(str(port))
    if current and current.get("note") == note and current.get("agents") == agents:
        return "unchanged", PORTS_PATH
    ports[str(port)] = {"note": note, "agents": agents, "approved": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                        **({"by": by} if by else {})}
    path = save_ports(data)
    return ("updated" if current else "added"), path


def revoke_port(port: int) -> tuple[str | None, str]:
    """Root: take a port off the approved list. Returns (its note, or None if it was not approved; path)."""
    _require_root("Revoking a port")
    data = _clean_ports(_read_json(PORTS_PATH) or {})
    entry = data["ports"].pop(str(port), None)
    if entry is None:
        return None, PORTS_PATH
    path = save_ports(data)
    return entry.get("note", ""), path


# --- T3 Connect address ------------------------------------------------------------

STATE_FILE = "host.json"


def connect_url(member: Account | None = None) -> str | None:
    value = load(STATE_FILE, member).get("connectUrl")
    return value if isinstance(value, str) and value else None


def save_connect_url(url: str) -> str:
    data = load(STATE_FILE)
    data["connectUrl"] = url
    return save(STATE_FILE, data)


def link_urls(member: Account | None = None) -> dict[str, str]:
    """{environment id: address} of the machines this host links to, as the member gave them at `crewbox link`:
    `crewbox update` asks only these."""
    links = load(STATE_FILE, member).get("linkUrls")
    if not isinstance(links, dict):
        return {}
    return {k: v for k, v in links.items() if isinstance(k, str) and isinstance(v, str) and v.startswith("https://")}


def save_link_url(environment_id: str, url: str) -> str:
    data = load(STATE_FILE)
    links = data.get("linkUrls") if isinstance(data.get("linkUrls"), dict) else {}
    links[environment_id] = url
    data["linkUrls"] = links
    return save(STATE_FILE, data)
