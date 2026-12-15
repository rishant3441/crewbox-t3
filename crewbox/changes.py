"""`crewbox changes`: every change crewbox makes on this machine.

One list, built from the code that makes each change: the paths, units and rules come from the
same functions setup writes them with (`firewall.wanted_files`, `wsl.wanted_files`,
`limits.wanted_files`, `hidepid`'s and `jobs`' constants). `crewbox changes` shows it with
whether each change is in place now; `crewbox server uninstall` and `crewbox laptop uninstall`
take the changes off in its order (the account first, so the firewall holds its agents until
it is gone); the README's tables, "What crewbox changes on your machine", are its Markdown
(`crewbox changes --tier server --markdown`), and a test keeps them the same.

A change marked "kept" stays when crewbox is uninstalled, on purpose; its undo says how.
"""

from __future__ import annotations

import glob
import grp
import os
import re
import pwd
import stat
import subprocess
from dataclasses import dataclass, field
from typing import Callable

from . import AGENT_USER, firewall, hidepid, hostinfo, jobs, limits, sshd, wsl
from .agentbox import managed_command, system_program
from .ui import CrewboxError, heading, say

SERVER, LAPTOP = "server", "laptop"
TIERS = (SERVER, LAPTOP)
IN_PLACE, NOT_IN_PLACE, PARTLY, UNKNOWN = "in place", "not in place", "partly", "can't tell"
LINGER_DIR = "/var/lib/systemd/linger"
README_START = "<!-- crewbox changes --tier {tier} --markdown: generated, keep in step with crewbox/changes.py -->"
README_END = "<!-- end of crewbox changes --tier {tier} -->"


@dataclass
class Context:
    """What the paths depend on: the tier, agentbox's uid, the member. Placeholders for the README."""
    tier: str
    uid: object = "<uid>"
    member: str = "<you>"
    member_gid: object = "<your group>"
    homes: list[str] = field(default_factory=lambda: ["<your home>"])
    profile: str | None = None  # the member's Windows profile folder, on a laptop
    live: bool = False

    @property
    def wsl(self) -> bool:
        return self.tier == LAPTOP

    @property
    def setup(self) -> str:
        return f"{self.tier} setup"


@dataclass
class Change:
    key: str
    tiers: tuple[str, ...]
    what: str
    where: list[str]
    notice: str
    check: list[str]
    undo: list[str]
    state: Callable[[], str] = lambda: UNKNOWN
    kept: bool = False  # uninstall leaves it, on purpose
    note: str = ""  # why it's kept, or when it takes effect


def _run(argv: list[str]) -> str:
    try:
        return subprocess.run([system_program(argv[0]), *argv[1:]], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True, timeout=30).stdout.strip()
    except (CrewboxError, OSError, subprocess.SubprocessError):
        return ""


def _enabled(units) -> list[str]:
    out = _run(["systemctl", "is-enabled", *units]).split()
    return out if len(out) == len(units) else ["?"] * len(units)


def _summary(parts: dict[str, bool]) -> str:
    """in place, not in place, or partly with what's missing."""
    if all(parts.values()):
        return IN_PLACE
    if not any(parts.values()):
        return NOT_IN_PLACE
    return f"{PARTLY}: no {', '.join(k for k, v in parts.items() if not v)}"


def _files_state(paths, units=()) -> str:
    parts = {os.path.basename(p): os.path.exists(p) for p in paths}
    if units:
        parts.update({f"{u} enabled": e == "enabled" for u, e in zip(units, _enabled(units))})
    return _summary(parts)


def _private(home: str) -> bool:
    try:
        return stat.S_IMODE(os.stat(home).st_mode) & 0o077 == 0
    except OSError:
        return False


def registry(ctx: Context) -> list[Change]:
    """Every change for ctx's tier, in the order uninstall takes them off; the ones it keeps last."""
    uid, user, wsl_ = ctx.uid, AGENT_USER, ctx.wsl
    home = f"/home/{user}"
    reach = []
    fw_files = firewall.wanted_files(uid, reach, wsl_)
    refresh_paths = [firewall.REFRESH_SCRIPT, os.path.join(firewall.UNIT_DIR, firewall.REFRESH_UNIT),
                     os.path.join(firewall.UNIT_DIR, firewall.REFRESH_TIMER)]
    rule_paths = [p for p in fw_files if p not in refresh_paths]
    fw_units = list(firewall.unit_names(wsl_))
    # The README's table is the same on every machine; `crewbox changes` on a laptop says what's there.
    lock_files = wsl.wanted_files(ctx.member_gid, uid, tailscaled=None if ctx.live else True)
    dropin = limits.dropin_path(uid)
    setup = f"sudo crewbox {ctx.setup}"
    changes = [
        Change(
            "account", TIERS, f"The {user} account",
            [f"{user} in /etc/passwd, with its own group and no password", f"{home}: T3's data, the sign-ins (tokens), "
             "the project's clone, Claude Code's and Codex's settings"],
            f"An account named {user} runs T3, Claude Code and Codex; every agent runs as it. Its home is private "
            "(700).",
            [f"id {user}"],
            [f"# first, the ChatGPT plan tokens crewbox keeps for {user}'s Codex instances: uninstall revokes them "
             "with OpenAI; by hand, use Remove access for each crewbox entry under ChatGPT → Settings → "
             "Security and login → Login connections, since removing the account revokes nothing",
             f"id -u {user}   # note this number first: the rows below need it as <uid>, and once {user} is gone "
             "`id` can't give it",
             managed_command(user, uid, home, f"{home}/.local/bin/t3", ["connect", "unlink"])
             + f"   # as a service of {user}'s user manager, as crewbox runs T3",
             f"sudo loginctl disable-linger {user}   # first: with it on, {user}'s services start again",
             f"sudo loginctl terminate-user {user}",
             f"for i in $(seq 90); do sudo ps -u {user} >/dev/null || break; sleep 1; done   # until none of its "
             "processes is left, for at most 90 s, as uninstall waits",
             f"sudo userdel -r {user}"],
            state=lambda: IN_PLACE if _account() else NOT_IN_PLACE),
        Change(
            "linger", TIERS, f"{user}'s services keep running with nobody logged in",
            [os.path.join(LINGER_DIR, user)],
            "T3 keeps answering friends after you log out" + (" (until WSL itself stops)" if wsl_ else "") + ". "
            f"The refresh timer's restart of {user}'s services after a refused start needs it too.",
            [f"loginctl show-user {user} -p Linger"],
            [f"sudo rm -f {os.path.join(LINGER_DIR, user)}   # the account row's `disable-linger` did this already; "
             f"this is for when {user} is gone, when `disable-linger` can't name it"],
            state=lambda: IN_PLACE if os.path.exists(os.path.join(LINGER_DIR, user)) else NOT_IN_PLACE),
        Change(
            "homes", TIERS, "Home folders made private (700)",
            list(ctx.homes),
            "Other accounts on this machine, agents among them, can't look in your home folder.",
            ["stat -c %a ~"],
            ["chmod 755 ~   # only if you want it open again"],
            state=lambda: _summary({h: _private(h) for h in ctx.homes}), kept=True,
            note="kept on uninstall: crewbox doesn't open your home folder again"),
        Change(
            "public-address", TIERS, "This network's public address refused to agents, kept current every minute",
            refresh_paths + [firewall.PUBLIC_STATE],
            "Agents can't reach your network's public address, so they can't test a service you host at home "
            "(a website, say) by its public address or name. If something deletes the firewall's table, it "
            f"is back within a minute. If {user}'s services were refused at their last start, they start again "
            "within a minute of the firewall" + (" and the WSL lock" if wsl_ else "") + " being back, through the "
            "same checks; services someone stopped stay stopped."
            + (" If the WSL lock's watcher stops, it starts again within a minute." if wsl_ else ""),
            [f"systemctl list-timers {firewall.REFRESH_TIMER}", f"journalctl -u {firewall.REFRESH_UNIT}"],
            [f"sudo systemctl disable --now {firewall.REFRESH_TIMER}",
             f"sudo systemctl stop {firewall.REFRESH_UNIT}   # a run in progress could load the table back",
             f"sudo rm -f {' '.join(refresh_paths + [firewall.PUBLIC_STATE])}", "sudo systemctl daemon-reload"],
            state=lambda: _files_state(refresh_paths[:2], [firewall.REFRESH_TIMER]),
            note=f"with the limits row's drop-in still there, {user}'s services don't start without "
                 f"{firewall.REFRESH_SCRIPT}: they fail closed"),
        Change(
            "firewall", TIERS, "The agentbox firewall",
            rule_paths + [f"nftables table {firewall.TABLE}"],
            "Agents can't reach other machines on your networks (your router, printer, NAS, other computers, "
            "Tailscale devices) or any IPv6 address. On this machine they reach only DNS, ports you approve "
            "(`crewbox ports`) and their own listeners, T3 among them. Your own traffic is untouched.",
            [f"sudo nft list table {firewall.TABLE}", "crewbox check   (the Firewall rows)"],
            [f"sudo systemctl disable --now {' '.join(fw_units)}   # stopping {firewall.UNIT} deletes the table",
             f"sudo nft delete table {firewall.TABLE}   # only if `sudo nft list tables` still lists it",
             f"sudo rm -f {' '.join(rule_paths)}", "sudo systemctl daemon-reload"],
            state=lambda: _files_state([p for p in rule_paths if p.startswith(firewall.RULES_DIR)], fw_units)),
        Change(
            "ports", TIERS, "The approved ports list",
            [firewall.config.PORTS_PATH],
            "None by itself: it is the list `crewbox ports approve` keeps, which the firewall is made from. Its notes "
            "are readable by every account, agents too.",
            ["crewbox check   (the Reachable services row)"],
            [f"sudo rm -f {firewall.config.PORTS_PATH}",
             f"sudo rm -r {firewall.RULES_DIR}   # crewbox's own folder, once the rows above are done (uninstall does "
             "the same)"],
            state=lambda: IN_PLACE if os.path.exists(firewall.config.PORTS_PATH) else "none approved yet"),
        Change(
            "tailscaled", TIERS, "tailscaled's socket closed to agents",
            [f"an ACL entry user:{user}:--- on {', '.join(sorted({os.path.dirname(s) for s in firewall.TAILSCALE_SOCKETS}))}"]
            + ([f"made again at each WSL start by {wsl.LOCK_TAILSCALE_UNIT}, and each time tailscaled starts by "
                f"{wsl.TAILSCALED_DROPIN} (in the WSL lock's row)"] if wsl_ else []),
            "Agents can't use `tailscale` (status, nc, ssh, serve); you still can.",
            [f"getfacl {os.path.dirname(firewall.TAILSCALE_SOCKETS[0 if not wsl_ else 1])}   "
             "# getfacl and setfacl come with `sudo apt install acl`"],
            [f"sudo setfacl -x u:{uid} <the folder>   # after `sudo apt install acl`"],
            state=lambda: _acl_state(uid)),
        Change(
            "hidepid", TIERS, "Other accounts' processes hidden from agents (hidepid)",
            [f"a /proc line in {hidepid.FSTAB}", f"{hidepid.FSTAB}.crewbox-<date>.bak (crewbox's copies, root's)",
             "/proc, mounted with hidepid=invisible"],
            ("Agents see only their own processes. You see every process: you're in "
             f"{hidepid.EXEMPT_GROUP} (from WSL's next start after setup)." if wsl_ else
             "Agents see only their own processes. So do you: `ps`, `top` and `htop` show only your own; "
             "`sudo ps -e` shows them all."),
            ["grep hidepid /proc/self/mountinfo", "crewbox check   (the Processes rows)"],
            [f"sudo <editor> {hidepid.FSTAB}   # delete crewbox's two lines", "sudo mount -o remount,hidepid=0 /proc",
             f"sudo rm {hidepid.FSTAB}.crewbox-*.bak"],
            state=_hidepid_state),
    ]
    if wsl_:
        dropins = [hidepid.dropin_path(u) for u in hidepid.EXEMPT_SERVICES]
        changes.append(Change(
            "crewbox-ps", (LAPTOP,), f"The {hidepid.EXEMPT_GROUP} group, which sees every process",
            [f"group {hidepid.EXEMPT_GROUP}, with you in it", *dropins],
            f"`id` lists {hidepid.EXEMPT_GROUP}. systemd-logind, polkit and NetworkManager run with it too, so they "
            "still see who calls them.",
            [f"getent group {hidepid.EXEMPT_GROUP}"],
            [f"sudo rm -f {' '.join(dropins)}",
             f"sudo rmdir {' '.join(sorted({os.path.dirname(d) for d in dropins}))}   # those that nothing else is in",
             "sudo systemctl daemon-reload", f"sudo groupdel {hidepid.EXEMPT_GROUP}"],
            state=lambda: _summary({"group": _group_exists(hidepid.EXEMPT_GROUP),
                                    "drop-ins": any(os.path.exists(p) for p in dropins)})))
    changes += [
        Change(
            "dbus", TIERS, "systemd's process lists closed to agents",
            [hidepid.DBUS_POLICY],
            "Agents can't ask systemd for other services' processes; `systemctl status` shows them none.",
            ["crewbox check   (the D-Bus policy row)"],
            [f"sudo rm {hidepid.DBUS_POLICY}", "sudo systemctl reload dbus.service"],
            state=lambda: IN_PLACE if os.path.exists(hidepid.DBUS_POLICY) else NOT_IN_PLACE),
        Change(
            "jobs", TIERS, "No cron or at jobs for agents",
            [f"{user} in {jobs.CRON_DENY}", f"{user} in {jobs.AT_DENY} (when at is installed)"],
            "Agents can't schedule cron or at jobs. Yours run as before.",
            [f"sudo -u {user} crontab -l   # \"not allowed\""],
            [f"sudo sed -i '/^{user}$/d' {jobs.CRON_DENY}   # if it's still there: crewbox writes it, but no package "
             "owns it",
             f"sudo sed -i '/^{user}$/d' {jobs.AT_DENY}   # only if at is installed: without it there's no {jobs.AT_DENY}"],
            state=lambda: IN_PLACE if jobs.denied("cron", user)[0] else NOT_IN_PLACE),
        Change(
            "sshd", TIERS, f"No SSH logins as {user}",
            [sshd.CONF + " (only where an SSH server is installed)"],
            f"Nobody can log in as {user} over SSH, whatever keys an agent puts in its home. Your own SSH logins are "
            "untouched. It counts from sshd's next start or reload.",
            [f"sudo sshd -T -C user={user},host=localhost,addr=127.0.0.1 | grep -i denyusers"],
            [f"sudo rm -f {sshd.CONF}   # sshd drops it at its next reload or start; with {user} gone it refuses "
             f"nobody (`{sshd.RELOAD} ssh` now, if you like)"],
            state=lambda: (("no SSH server here" if not os.path.exists(sshd.CONF) else PARTLY + ": no SSH server")
                           if not sshd.installed() else
                           IN_PLACE if rootfile_text(sshd.CONF) == sshd.render(user) else
                           (PARTLY + ": not this crewbox's" if os.path.exists(sshd.CONF) else NOT_IN_PLACE))),
        Change(
            "limits", TIERS, f"What {user}'s services may not do, and when they may start",
            [dropin, f"{limits.GATE_DIR}/*.json: each start's checks, the refresh timer's restarts"
             + (" and the WSL lock's first run" if wsl_ else "") + ", for `crewbox check`; gone at each boot"],
            "Agents can't run setuid or file-capability programs (sudo, su, crontab, fusermount for FUSE mounts, "
            "ping's capability), open vsock sockets, run 32-bit programs or use io_uring (programs get EPERM and "
            f"fall back). The commands crewbox runs as {user} (T3, Claude Code, Codex, their installers, git, its own "
            f"helpers that start a program) run the same way. {user}'s services start at boot only once the firewall"
            + (" and the WSL lock are" if wsl_ else " is") + " in place: if "
            + ("either" if wsl_ else "it") + " fails, T3 and every agent stay down, and `crewbox check` says why.",
            [managed_command(user, uid, home, "/usr/bin/grep", ["NoNewPrivs", "/proc/self/status"]),
             "crewbox check   (the agentbox's services rows)"],
            [f"sudo rm {dropin}", f"sudo rmdir {limits.dropin_dir(uid)}   # if nothing else is in it (a laptop set up "
             "by an early version may still hold crewbox-no-vsock.conf there: remove it too)",
             "sudo systemctl daemon-reload",
             f"sudo systemctl restart user@{uid}.service   # stops T3 and every agent's turn; only while the {user} "
             "account is still there"],
            state=lambda: IN_PLACE if rootfile_text(dropin) == limits.render(wsl_) else
            (PARTLY + ": not this crewbox's" if os.path.exists(dropin) else NOT_IN_PLACE)),
    ]
    if wsl_:
        lock_units = list(wsl.LOCK_UNITS)
        profile = ctx.profile or "%UserProfile%"
        changes += [
            Change(
                "wsl-lock", (LAPTOP,), "Interop and WSLg closed to agents",
                list(lock_files) + [f"{wsl.RUN_WSL}: 750 root:<your group>, at each WSL start",
                                    f"ACL entries denying {user} on {', '.join(wsl.WSLG_DENIED)}"],
                "Only you (your group) can start Windows programs from WSL; other Linux accounts here can't. "
                f"Its service has no start limit, and its watcher a trigger limit where systemd has one (250 and "
                f"later), so WSL windows opening at once don't stop it.",
                [f"stat -c '%a %U:%G' {wsl.RUN_WSL}", "crewbox check   (the WSL rows)"],
                [f"sudo systemctl disable --now {' '.join(lock_units)}", f"sudo rm -f {' '.join(lock_files)}",
                 "sudo systemctl daemon-reload", f"sudo chown root:root {wsl.RUN_WSL} && sudo chmod 755 {wsl.RUN_WSL}",
                 f"sudo setfacl -x u:{uid} {' '.join(wsl.WSLG_DENIED)}   # after `sudo apt install acl`; WSL's next "
                 "start makes them afresh too"]
                + ([f"sudo rmdir {os.path.dirname(wsl.TAILSCALED_DROPIN)}   # if nothing else is in it"]
                   if wsl.TAILSCALED_DROPIN in lock_files else []),
                state=lambda: _files_state(list(lock_files)[:1], lock_units),
                note=f"with the limits row's drop-in still there, {user}'s services don't start without "
                     f"{wsl.LOCK_SCRIPT}: they fail closed"),
            Change(
                "wslconfig", (LAPTOP,), "WSLg off" + (" (and keep-awake, if you chose it)"),
                [f"{os.path.join(profile, wsl.WSLCONFIG)}: [wsl2] guiApplications = false",
                 f"{os.path.join(profile, wsl.WSLCONFIG_BACKUP)}-<date> (a copy before each change)"],
                "Linux GUI apps can't open windows, in every WSL distro on this PC. With keep-awake, WSL keeps "
                "running after you close its last window.",
                ["crewbox check   (the WSLg row)"],
                [f"put back {wsl.WSLCONFIG}'s lines from crewbox's oldest copy, then `wsl --shutdown`"],
                state=lambda: _wslconfig_state(ctx.profile),
                note="from WSL's next start"),
            Change(
                "wsl-conf", (LAPTOP,), "Windows drives private to you",
                [f"{wsl.WSL_CONF}: [automount] options = \"uid=<you>,gid=<your group>,umask=077\"",
                 f"{wsl.WSL_CONF_BACKUP} (your file as it was)"],
                "Other Linux accounts can't read /mnt/c; `chmod` on files there doesn't stick (no metadata).",
                ["crewbox check   (the Windows drives row)"],
                [f"sudo cp {wsl.WSL_CONF_BACKUP} {wsl.WSL_CONF}, then `wsl --shutdown`   # with no "
                 f"{wsl.WSL_CONF_BACKUP} there was no {wsl.WSL_CONF} before: delete its [automount] options line"],
                state=lambda: _automount_state(ctx), kept=True,
                note="kept on uninstall: with agentbox gone, private drives harm nothing"),
        ]
    order = [key for keys, _ in uninstall_steps() for key in keys]
    ours = [c for c in changes if ctx.tier in c.tiers]
    return sorted(ours, key=lambda c: order.index(c.key) if c.key in order else len(order) + changes.index(c))


def uninstall_steps():
    """uninstall's steps, each with the registry rows it undoes (imported here: uninstall imports wsl and the rest,
    not this module, so there's no cycle)."""
    from . import uninstall
    return uninstall.STEPS


def rootfile_text(path: str) -> str | None:
    from .rootfile import read
    return read(path)


def _account() -> bool:
    try:
        pwd.getpwnam(AGENT_USER)
        return True
    except KeyError:
        return False


def _group_exists(name: str) -> bool:
    try:
        grp.getgrnam(name)
        return True
    except KeyError:
        return False


def _acl_state(uid) -> str:
    folders = [os.path.dirname(s) for s in firewall.tailscale_sockets()]
    if not folders:
        return "no tailscaled socket here"
    return _summary({f: isinstance(uid, int) and firewall.denies(f, uid) for f in folders})


def _hidepid_state() -> str:
    line = hidepid.fstab_proc(hidepid._read(hidepid.FSTAB) or "")
    live = hidepid.proc_options(hidepid._read(hidepid.MOUNTINFO) or "") or ""
    return _summary({"fstab line": bool(line and hidepid.hides(line[3])), "hidepid on /proc now": hidepid.hides(live)})


def _wslconfig_state(profile: str | None) -> str:
    text = wsl.wslconfig_text(profile)
    if text is None:
        return UNKNOWN + " (no .wslconfig found)"
    return IN_PLACE if not wsl.gui_on(text) else NOT_IN_PLACE


def _automount_state(ctx: Context) -> str:
    current = wsl.ini_get(hidepid._read(wsl.WSL_CONF) or "", "automount", "options")
    if current is None:
        return NOT_IN_PLACE
    options = wsl.parse_options(current)
    return IN_PLACE if options.get("umask") == "077" and "metadata" not in options else PARTLY + ": not crewbox's private-drive options"


# --- the machine ------------------------------------------------------------------------------


def machine_context() -> Context:
    """This machine: its tier, agentbox's uid (or the one the rules name), the member, the homes."""
    tier = LAPTOP if hostinfo.is_wsl() else SERVER
    try:
        uid: object = pwd.getpwnam(AGENT_USER).pw_uid
    except KeyError:
        found = re.search(r"meta skuid (\d+) jump agentbox_out", firewall._read(firewall.RULES) or "")
        # With the rules gone too, the folder of crewbox's own drop-in still names the uid.
        dropins = [u for u in map(limits.dropin_uid, limits.own_dropins()) if u is not None]
        uid = int(found.group(1)) if found else dropins[0] if dropins else "<uid>"
    try:
        member = hostinfo.member_account()
        name, gid = member.name, pwd.getpwnam(member.name).pw_gid
    except (CrewboxError, KeyError):
        name, gid = "<you>", "<your group>"
    homes = [a.home for a in hostinfo.human_accounts()]
    if _account():
        homes.append(pwd.getpwnam(AGENT_USER).pw_dir)
    profile = wsl.windows_profile() if tier == LAPTOP else None
    return Context(tier, uid, name, gid, homes, profile, live=True)


# --- output -----------------------------------------------------------------------------------


def markdown(ctx: Context) -> str:
    """The README's table for a tier: one row per change."""
    def cell(text: str) -> str:
        """Inside a code span: only the table's own | needs escaping."""
        return text.replace("|", "\\|").replace("\n", " ")

    def text(words: str) -> str:
        """Outside code: <placeholders> would be read as HTML tags and vanish. `Spans` the words have stay as
        they are."""
        parts = cell(words).split("`")
        return "`".join(p if i % 2 else p.replace("<", "&lt;").replace(">", "&gt;") for i, p in enumerate(parts))

    def command(item: str) -> str:
        """A command in code, and what follows it after two spaces (a comment, a note) as text."""
        found = re.match(r"^(.*?)(?:\s{2,}(#\s*)?(.*))?$", item)
        run, comment = found.group(1), found.group(3)
        return f"`{cell(run)}`" + (f" ({text(comment.strip('()'))})" if comment else "")

    def place(item: str) -> str:
        """A path (or a placeholder) in code, the words around it as text."""
        found = re.match(r"^((?:<[^>]+>|/|~)[^\s:,]*)(.*)$", item)
        if not found:
            return text(item)
        return f"`{cell(found.group(1))}`{text(found.group(2))}"

    lines = ["| Change | Where it lives | What you might notice | How to check | How to undo |",
             "| --- | --- | --- | --- | --- |"]
    for c in registry(ctx):
        undo = "<br>".join(command(i) for i in c.undo) + (f"<br>({text(c.note)})" if c.note else "")
        lines.append(f"| {text(c.what)} | {'<br>'.join(place(w) for w in c.where)} | {text(c.notice)} | "
                     f"{'<br>'.join(command(i) for i in c.check)} | {undo} |")
    return "\n".join(lines) + "\n"


def readme_block(tier: str) -> str:
    return (README_START.format(tier=tier) + "\n\n" + markdown(Context(tier)) + "\n"
            + README_END.format(tier=tier))


def update_readme(text: str) -> str:
    """The README with each tier's generated block made afresh (`python3 -m crewbox.changes README.md`)."""
    for tier in TIERS:
        start, end = README_START.format(tier=tier), README_END.format(tier=tier)
        if text.count(start) != 1 or text.count(end) != 1:
            raise CrewboxError(f"the README has no single block for the {tier} tier ({start!r} ... {end!r})")
        before, rest = text.split(start, 1)
        text = before + readme_block(tier) + rest.split(end, 1)[1]
    return text


def show(ctx: Context) -> None:
    heading(f"What crewbox changes on this machine ({ctx.tier} tier)")
    width = 12
    for c in registry(ctx):
        state = c.state() if ctx.live else ""
        say()
        say(f"{c.what}" + (f"   [{state}]" if state else "") + ("   (kept on uninstall)" if c.kept else ""))
        for label, items in (("Where", c.where), ("You notice", [c.notice]), ("Check", c.check), ("Undo", c.undo)):
            for i, item in enumerate(items):
                say(f"  {(label + ':') if i == 0 else '':<{width}}{item}")
        if c.note:
            say(f"  {'':<{width}}({c.note})")
    say()
    if ctx.live:
        say("[in place] says the files and settings are there, read as you; `crewbox check` tries them live.")
    say(f"`sudo crewbox {ctx.tier} uninstall` takes off every one of them but those kept, after showing each "
        "command and asking first.")


def main(args) -> int:
    if args.markdown:
        tier = args.tier or (LAPTOP if hostinfo.is_wsl() else SERVER)
        # A block of crewbox's own lines, each a line of its own. Markdown for the README, so
        # printed as it is: laid out for a terminal, a word moved to the next row would put blanks in the table.
        for line in readme_block(tier).split("\n"):
            say(line, raw=True)
        return 0
    if args.tier:
        show(Context(args.tier))
        return 0
    show(machine_context())
    return 0


if __name__ == "__main__":
    import sys
    with open(sys.argv[1]) as f:
        old = f.read()
    new = update_readme(old)
    if new != old:
        with open(sys.argv[1], "w") as f:
            f.write(new)
    print("updated" if new != old else "already in step")
