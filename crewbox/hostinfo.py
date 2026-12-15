"""Facts about the host: human accounts, groups, listening ports."""

from __future__ import annotations

import grp
import ipaddress
import os
import pwd
import re
from dataclasses import dataclass

from . import AGENT_USER
from .ui import CrewboxError, Theirs

# agentbox must be in none of these (nor in any other group but its own).
# crewbox-ps: hidepid's exemption on a laptop; a member sees every account's processes.
PRIVILEGED_GROUPS = ("sudo", "wheel", "adm", "docker", "lxd", "libvirt", "disk", "crewbox-ps")

NOBODY_UID = 65534


@dataclass(frozen=True)
class Account:
    name: str
    uid: int
    home: str


def human_accounts(exclude: str = AGENT_USER) -> list[Account]:
    """Every human account: uid >= 1000, not nobody, not agentbox, with a real home folder."""
    accounts = []
    for pw in pwd.getpwall():
        if pw.pw_uid < 1000 or pw.pw_uid == NOBODY_UID or pw.pw_name == exclude:
            continue
        if not pw.pw_dir or not os.path.isdir(pw.pw_dir):
            continue
        accounts.append(Account(pw.pw_name, pw.pw_uid, pw.pw_dir))
    return sorted(accounts, key=lambda a: a.uid)


def member_account() -> Account:
    """The member running crewbox: the account behind sudo, or the current one."""
    name = os.environ.get("SUDO_USER") if os.geteuid() == 0 else None
    try:
        pw = pwd.getpwnam(name) if name else pwd.getpwuid(os.geteuid())
    except KeyError as exc:
        raise CrewboxError(f"Could not find the account {name!r}.") from exc
    if pw.pw_uid == 0:
        raise CrewboxError("Run crewbox from your own account (with sudo for `server setup`), not as root.")
    if pw.pw_name == AGENT_USER:
        raise CrewboxError(f"Run crewbox from your own account, not as {AGENT_USER}.")
    return Account(pw.pw_name, pw.pw_uid, pw.pw_dir)


def groups_of(user: str) -> tuple[str, list[str]]:
    """(primary group, every supplementary group) for an account."""
    pw = pwd.getpwnam(user)
    try:
        primary = grp.getgrgid(pw.pw_gid).gr_name
    except KeyError:
        primary = str(pw.pw_gid)
    extra = sorted({g.gr_name for g in grp.getgrall() if user in g.gr_mem and g.gr_name != primary})
    return primary, extra


def members_and_humans(exclude: str = AGENT_USER) -> list[Account]:
    """Every human account, plus the member running crewbox whatever their uid.

    `human_accounts` relies on uid >= 1000 and on the account database listing
    everyone, which LDAP or SSSD may not; the member is added either way.
    """
    accounts = human_accounts(exclude=exclude)
    try:
        member = member_account()
    except CrewboxError:
        return accounts
    if member.name != exclude and member.name not in {a.name for a in accounts} and os.path.isdir(member.home):
        accounts.append(member)
    return accounts


# --- processes --------------------------------------------------------------------------


@dataclass(frozen=True)
class Process:
    pid: int
    name: str
    uids: tuple[int, ...]  # real, effective, saved, filesystem
    gids: tuple[int, ...]
    groups: tuple[int, ...]  # supplementary
    cap_eff: int


def parse_status(pid: int, text) -> Process | None:
    """One /proc/<pid>/status file. The name is the process's own choice, so a Theirs; the numbers are the
    kernel's."""
    fields = {}
    for line in (text.raw if isinstance(text, Theirs) else text).splitlines():
        key, _, value = line.partition(":")
        fields[key.strip()] = value.strip()
    try:
        return Process(
            pid=pid,
            name=Theirs(fields.get("Name", "?")),  # A process names itself: agentbox's text
            uids=tuple(int(x) for x in fields["Uid"].split()),
            gids=tuple(int(x) for x in fields["Gid"].split()),
            groups=tuple(int(x) for x in fields.get("Groups", "").split()),
            cap_eff=int(fields.get("CapEff", "0"), 16),
        )
    except (KeyError, ValueError):
        return None


def processes_of(uid: int, proc: str = "/proc") -> list[Process]:
    """Every process running as `uid` (real or effective), read from /proc by this process itself.

    /proc/<pid>/status is readable by every account unless /proc is mounted with
    hidepid: then an account sees only its own, and `check` asks agentbox.
    """
    found = []
    for name in os.listdir(proc):
        if not name.isdigit():
            continue
        try:
            with open(os.path.join(proc, name, "status")) as f:
                process = parse_status(int(name), f.read())
        except OSError:
            continue
        if process and uid in process.uids[:2]:
            found.append(process)
    return found


def is_wsl() -> bool:
    try:
        with open("/proc/sys/kernel/osrelease") as f:
            return "microsoft" in f.read().lower()
    except OSError:
        return False


# --- listening ports ----------------------------------------------------------------


@dataclass(frozen=True)
class Listener:
    address: str
    port: int
    scope: str  # "loopback", "all" (every interface) or "other" (one specific address)
    process: str = ""
    uid: int | None = None  # the socket's owner, from `ss -e`; None when ss gave no details

    @property
    def endpoint(self) -> str:
        return f"[{self.address}]:{self.port}" if ":" in self.address else f"{self.address}:{self.port}"


def _scope(address: str) -> str:
    if address in ("*", "0.0.0.0", "::", "[::]"):
        return "all"
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "other"
    if ip.is_loopback:
        return "loopback"
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None and (mapped.is_loopback or str(mapped) == "0.0.0.0"):
        return "loopback" if mapped.is_loopback else "all"
    return "other"


_PROCESS = re.compile(r'users:\(\("([^"]+)"')


def _socket_uid(fields: list[str]) -> int | None:
    """The owner uid among `ss -e`'s details: `uid:<n>` before `ino:`. ss leaves `uid:` out for root.

    Only whole fields before `ino:` count, so text later on the line (a cgroup path)
    cannot pass for an owner. None when the line has no `ino:` (ss ran without -e).
    """
    for field in fields[5:]:
        if field.startswith("ino:"):
            return 0
        if field.startswith("uid:") and field[4:].isdigit():
            return int(field[4:])
    return None


def parse_ss(text: str) -> list[Listener]:
    """Parse `ss -Hltn` (optionally with -p or -e) into listeners."""
    listeners = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] != "LISTEN":
            continue
        local = fields[3]
        address, _, port_text = local.rpartition(":")
        if not port_text.isdigit():
            continue
        address = address.split("%", 1)[0]  # 127.0.0.53%lo -> 127.0.0.53, [fd7a::1]%tailscale0 -> [fd7a::1]
        address = address.strip("[]")
        process = ""
        match = _PROCESS.search(line)
        if match:
            process = Theirs(match.group(1))  # A process names itself (agentbox's may be among them)
        listeners.append(Listener(address=address, port=int(port_text), scope=_scope(address), process=process,
                                  uid=_socket_uid(fields)))
    return listeners


def reachable_ports(listeners: list[Listener]) -> dict[int, list[Listener]]:
    """Every listening port, on any of the host's addresses: agentbox connects to all of them from the same host."""
    ports: dict[int, list[Listener]] = {}
    for listener in listeners:
        ports.setdefault(listener.port, []).append(listener)
    return dict(sorted(ports.items()))
