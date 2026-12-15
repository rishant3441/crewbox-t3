"""`sudo crewbox server uninstall` and `sudo crewbox laptop uninstall`: take off everything setup made as
root (the laptop's).

It first lists what it finds, with every root command it will run, and goes on only when
the account's name is typed in a terminal (there is no --yes). Then, in this order:

1. the `agentbox` account: T3 Connect unlinked, lingering off, its session ended, its
   processes gone, then `userdel -r` (its home with every sign-in, token, clone and T3's
   data). If that fails, it stops there, so agents stay behind the firewall;
2. on a laptop, the interop and WSLg lock: its units and tailscaled's drop-in stopped, disabled and
   removed, `/run/WSL` given back its own mode, the ACL entries on WSLg's folders taken off;
3. the firewall: its units and the refresh timer stopped and disabled, the table deleted,
   the unit files and `/etc/crewbox` (rules, the ports list, the lock script) removed;
4. the ACL entry on tailscaled's socket folder;
5. hidepid: crewbox's lines in `/etc/fstab` and the remount, on a laptop the `crewbox-ps`
   group and its drop-ins, the D-Bus policy and its reload, and crewbox's copies of `fstab`;
6. agentbox's lines in `/etc/cron.deny` and `/etc/at.deny`, and its services' drop-in;
7. sshd's file refusing agentbox (sshd drops it at its next reload; nothing else needs it then);
8. on a laptop, `.wslconfig`'s lines crewbox set, put back as crewbox's oldest copy has them.

crewbox edits ACLs itself (no `setfacl` needed): the plan says so, with the `setfacl` line that does the same.

`crewbox changes` lists the same changes (`changes.registry`); a test keeps the two in step.
Revoking what was signed in, the member's own `~/.config/crewbox`, the clone and the
devices' T3 apps are left to the member: the README lists them. Home folders stay private,
and a laptop's `/etc/wsl.conf` keeps Windows drives private.
"""

from __future__ import annotations

import errno
import glob
import os
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import time
from dataclasses import dataclass, field

from . import AGENT_USER, chatgptplan, firewall, hidepid, hostinfo, jobs, launcher, limits, revoke, rootfile, sshd, wsl
from .agentbox import Agentbox, managed_command, system_program
from .ui import CrewboxError, changed, done, heading, is_interactive, note, say, shown, theirs, warn

WAIT_SECONDS = 90


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    try:
        program = system_program(cmd[0])
    except CrewboxError as exc:
        return subprocess.CompletedProcess(cmd, 127, "", str(exc))
    return subprocess.run([program, *cmd[1:]], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


@dataclass
class Found:
    uid: int | None = None
    home: str | None = None
    account: bool = False
    units: list[str] = field(default_factory=list)  # the firewall's unit files present (the refresh timer's too)
    table: bool = False
    rules_dir: bool = False
    acl_folders: list[str] = field(default_factory=list)
    fstab_lines: list[str] = field(default_factory=list)
    dbus_policy: bool = False
    backups: list[str] = field(default_factory=list)
    laptop: bool = False
    lock_units: list[str] = field(default_factory=list)  # the WSL lock's unit files present
    run_wsl_locked: bool = False
    wslg_acls: list[str] = field(default_factory=list)
    group: bool = False  # crewbox-ps
    group_dropins: list[str] = field(default_factory=list)
    deny_files: list[str] = field(default_factory=list)  # cron.deny and at.deny with agentbox's line
    limits_dropins: list[str] = field(default_factory=list)
    tailscaled_dropin: bool = False  # a laptop's, which closes tailscaled's folder each time it starts
    sshd_conf: bool = False
    profile: str | None = None  # the member's Windows profile, when .wslconfig has lines to put back
    wslconfig_keys: list[str] = field(default_factory=list)

    def empty(self) -> bool:
        return not (self.account or self.units or self.table or self.rules_dir or self.acl_folders
                    or self.fstab_lines or self.dbus_policy or self.backups or self.lock_units
                    or self.run_wsl_locked or self.wslg_acls or self.group or self.group_dropins or self.deny_files
                    or self.limits_dropins or self.wslconfig_keys or self.tailscaled_dropin or self.sshd_conf)


def rules_uid() -> int | None:
    """agentbox's uid as the rules name it, when the account is gone already."""
    match = re.search(r"meta skuid (\d+) jump agentbox_out", firewall._read(firewall.RULES) or "")
    return int(match.group(1)) if match else None


def acl_folders(uid: int | None) -> list[str]:
    """The folders of tailscaled's socket that hold crewbox's ACL entry for `uid`, each once. On Ubuntu
    /var/run is a link to /run, so /var/run/tailscale and /run/tailscale are one folder; listed twice, its second
    removal found no ACL left and uninstall stopped there. Folders are compared by where they really are."""
    if uid is None:
        return []
    folders, seen = [], set()
    for sock in firewall.TAILSCALE_SOCKETS:
        folder = os.path.dirname(sock)
        real = os.path.realpath(folder)
        if real not in seen and firewall.denies(folder, uid):
            seen.add(real)
            folders.append(folder)
    return folders


def crewbox_fstab_lines(text: str) -> list[str]:
    """crewbox's own lines in fstab, exactly as setup writes them (a server's, or a laptop's with its group's gid);
    nobody else's."""
    ours = (hidepid.FSTAB_COMMENT, hidepid.FSTAB_COMMENT_GROUP, hidepid.FSTAB_LINE)
    return [line for line in text.splitlines()
            if line in ours or (line.split()[:3] == ["proc", "/proc", "proc"] and len(line.split()) == 6
                                and hidepid.CREWBOX_PROC.fullmatch(line.split()[3]) and line.split()[4:] == ["0", "0"])]


def wslconfig_changes(profile: str | None) -> list[str]:
    """The keys crewbox set in .wslconfig that differ from crewbox's oldest copy (what uninstall puts back)."""
    if not profile:
        return []
    backups = wsl.wslconfig_backups(profile)
    try:
        text = wsl.read_wslconfig(os.path.join(profile, wsl.WSLCONFIG))[0]
    except CrewboxError:
        return []
    if text is None or not backups:
        return []
    try:
        with open(backups[0], "rb") as f:
            original = wsl.decode_wslconfig(f.read())[0].replace("\r\n", "\n")
    except (OSError, UnicodeDecodeError):
        return []
    return [f"[{s}] {k}" for s, k in wsl.WSLCONFIG_KEYS if wsl.ini_get(original, s, k) != wsl.ini_get(text, s, k)]


def survey() -> Found:
    found = Found()
    try:
        entry = pwd.getpwnam(AGENT_USER)
        found.uid, found.home, found.account = entry.pw_uid, entry.pw_dir, True
    except KeyError:
        found.uid = rules_uid()
    found.units = [u for u in (firewall.REFRESH_TIMER, firewall.REFRESH_UNIT, firewall.OWN_UNIT, firewall.UNIT)
                   if os.path.lexists(os.path.join(firewall.UNIT_DIR, u))]
    found.table = _run(["nft", "list", "table", *firewall.TABLE.split()]).returncode == 0
    found.rules_dir = os.path.lexists(firewall.RULES_DIR)
    found.acl_folders = acl_folders(found.uid)
    found.fstab_lines = crewbox_fstab_lines(hidepid._read(hidepid.FSTAB) or "")
    found.dbus_policy = os.path.lexists(hidepid.DBUS_POLICY)
    found.backups = sorted(glob.glob(f"{glob.escape(hidepid.FSTAB)}.crewbox-*.bak"))
    found.deny_files = [path for path in (jobs.CRON_DENY, jobs.AT_DENY) if jobs.listed(rootfile.read(path), AGENT_USER)]
    if found.uid is not None:
        found.limits_dropins = [p for p in (limits.dropin_path(found.uid), *limits.old_dropins(found.uid))
                                if os.path.lexists(p)]
    else:
        # Neither the account nor the rules give the uid; crewbox's drop-ins are found by their own names
        # and first line.
        found.limits_dropins = limits.own_dropins()
    found.sshd_conf = os.path.lexists(sshd.CONF)
    found.laptop = found.laptop or hostinfo.is_wsl()
    if found.laptop:
        found.lock_units = [u for u in wsl.LOCK_UNITS if os.path.lexists(os.path.join(wsl.UNIT_DIR, u))]
        found.tailscaled_dropin = os.path.lexists(wsl.TAILSCALED_DROPIN)
        try:
            st = os.lstat(wsl.RUN_WSL)
            found.run_wsl_locked = stat.S_IMODE(st.st_mode) == 0o750
        except OSError:
            pass
        found.wslg_acls = [p for p in wsl.WSLG_DENIED if found.uid is not None and firewall.denies(p, found.uid)]
        try:
            import grp
            grp.getgrnam(hidepid.EXEMPT_GROUP)
            found.group = True
        except KeyError:
            pass
        found.group_dropins = [p for p in (hidepid.dropin_path(u) for u in hidepid.EXEMPT_SERVICES)
                               if os.path.lexists(p)]
        found.profile = wsl.windows_profile()
        found.wslconfig_keys = wslconfig_changes(found.profile)
    return found


def steps(found: Found) -> list[tuple[str, list[str]]]:
    """(what, the root commands that do it), in the order they run."""
    out: list[tuple[str, list[str]]] = []
    user = AGENT_USER
    if found.account:
        home = found.home or f"/home/{user}"
        out.append((f"revoke the ChatGPT plan tokens crewbox keeps for {user}'s Codex instances, with OpenAI's "
                    "revocation endpoint, as `crewbox logout` does; if one can't be revoked, crewbox says so "
                    "and goes on (crewbox's own helper, as agentbox: no root command)", []))
        out.append((f"disconnect this host from T3 Connect, as {user}, under its user manager as crewbox runs T3",
                    [managed_command(user, found.uid, home, f"{home}/.local/bin/t3", ["connect", "unlink"])]))
        out.append((f"stop {user}'s session and wait until none of its processes is left (up to {WAIT_SECONDS} s)",
                    [f"loginctl disable-linger {user}", f"loginctl terminate-user {user}"]))
        out.append((f"remove {user} and its home {home}: every sign-in, token, clone and T3's data there",
                    [f"userdel -r {user}"]))
    if found.lock_units or found.tailscaled_dropin:
        paths = [os.path.join(wsl.UNIT_DIR, u) for u in found.lock_units]
        cmds = [f"systemctl disable --now {' '.join(found.lock_units)}"] if found.lock_units else []
        cmds += [f"rm -f {' '.join(paths + ([wsl.TAILSCALED_DROPIN] if found.tailscaled_dropin else []))}",
                 "systemctl daemon-reload"]
        out.append(("stop the interop and WSLg lock and turn it off at WSL's start"
                    + (", and tailscaled's drop-in that runs it" if found.tailscaled_dropin else ""), cmds))
    if found.run_wsl_locked or found.wslg_acls:
        cmds = [f"chown root:root {wsl.RUN_WSL}", f"chmod 755 {wsl.RUN_WSL}"] if found.run_wsl_locked else []
        cmds += [acl_line(found.uid, p) for p in found.wslg_acls]
        out.append((f"give {wsl.RUN_WSL} and WSLg's folders back as WSL makes them (its next start would too)", cmds))
    if found.units:
        cmds = [f"systemctl disable --now {' '.join(installable_units(found))}"] if installable_units(found) else []
        if firewall.REFRESH_UNIT in found.units:
            cmds.append(f"systemctl stop {firewall.REFRESH_UNIT}")
        out.append(("stop the firewall and its refresh timer, and turn them off at boot (stopping it deletes its "
                    "table)", cmds))
    if found.table or found.units:
        out.append(("delete the table if it's still loaded", [f"nft delete table {firewall.TABLE}"]))
    if found.units or found.rules_dir:
        paths = [os.path.join(firewall.UNIT_DIR, u) for u in found.units]
        cmds = [f"rm -f {' '.join(paths)}", "systemctl daemon-reload"] if paths else []
        if found.rules_dir:
            cmds.append(f"rm -r {firewall.RULES_DIR}")
        out.append((f"remove the firewall's units and {firewall.RULES_DIR} (its rules and the ports list)", cmds))
    for folder in found.acl_folders:
        out.append((f"take the ACL entry for uid {found.uid} off tailscaled's socket folder",
                    [acl_line(found.uid, folder)]))
    if found.fstab_lines:
        out.append((f"take crewbox's {len(found.fstab_lines)} line(s) out of {hidepid.FSTAB} (nothing else in it "
                    "changes), then show other accounts' processes again",
                    [f"edit {hidepid.FSTAB}: delete the line {line!r}" for line in found.fstab_lines]
                    + ["mount -o remount,hidepid=0 /proc"]))
    if found.dbus_policy:
        out.append(("remove the D-Bus policy that keeps systemd's process lists from agentbox",
                    [f"rm -f {hidepid.DBUS_POLICY}", "systemctl reload dbus.service"]))
    if found.group_dropins or found.group:
        cmds = [f"rm -f {' '.join(found.group_dropins)}", "systemctl daemon-reload"] if found.group_dropins else []
        cmds += [f"groupdel {hidepid.EXEMPT_GROUP}"] if found.group else []
        out.append((f"remove the {hidepid.EXEMPT_GROUP} group and the services' drop-ins that join it", cmds))
    if found.backups:
        out.append((f"remove crewbox's copies of {hidepid.FSTAB}", [f"rm -f {' '.join(found.backups)}"]))
    if found.deny_files:
        out.append((f"take {user}'s line out of {' and '.join(found.deny_files)}",
                    [f"edit {path}: delete the line {user!r}" for path in found.deny_files]))
    if found.limits_dropins:
        out.append((f"remove {user}'s services' drop-in", [f"rm -f {' '.join(found.limits_dropins)}",
                                                           "systemctl daemon-reload"]))
    if found.sshd_conf:
        out.append((f"remove sshd's file refusing {user} (with the account gone, it refuses nobody; sshd drops it at "
                    "its next reload or start)", [f"rm -f {sshd.CONF}"]))
    if found.wslconfig_keys:
        out.append((f"put back {', '.join(found.wslconfig_keys)} in {os.path.join(found.profile, wsl.WSLCONFIG)} as "
                    "crewbox's oldest copy has them (WSL reads it at its next start)",
                    [f"edit {os.path.join(found.profile, wsl.WSLCONFIG)}"]))
    return out


LEFT_FOR_YOU = (
    # What crewbox can't revoke itself, and where each is revoked. Removing agentbox revokes nothing.
    f"crewbox can't revoke the Claude tokens you pasted (`claude setup-token`): revoke each at {revoke.CLAUDE_PAGE} "
    "(claude.ai → Settings → Claude Code). Removing agentbox doesn't; until then each keeps working, wherever a copy is.",
    f"crewbox can't revoke the project's GitHub token: revoke it at {revoke.GITHUB_TOKENS_PAGE} (GitHub → Settings → "
    "Developer settings → Personal access tokens → Fine-grained tokens).",
    f"An OpenAI API key (`crewbox login codex --api-key`), if you gave one: delete it at {revoke.OPENAI_KEYS_PAGE}.",
    "Remove crewbox's files in your own account: `rm -rf ~/.config/crewbox ~/.local/bin/crewbox`, and the clone.",
    "In each device's T3 app, remove this server from Settings → Environments.",
    "Home folders crewbox made private (700) stay that way.",
)
LEFT_ON_A_LAPTOP = (
    f"{wsl.WSL_CONF} keeps Windows drives private to you; your old file is {wsl.WSL_CONF_BACKUP}.",
    "Restart WSL (`wsl --shutdown` in PowerShell) when it suits you: services that joined "
    f"{hidepid.EXEMPT_GROUP} keep it until they restart, and .wslconfig's lines count from then.",
)


def left_for_you(found: Found) -> tuple[str, ...]:
    return LEFT_FOR_YOU + (LEFT_ON_A_LAPTOP if found.laptop else ())


def show_plan(found: Found) -> None:
    say("crewbox found these, and removes them in this order. Each root command:")
    for number, (what, cmds) in enumerate(steps(found), start=1):
        say(f"  {number}. {what}")
        for cmd in cmds:
            say(f"       {cmd}")
    say()
    say("Left for you:")
    for line in left_for_you(found):
        say(f"  - {line}")


def acl_line(uid: int | None, folder: str) -> str:
    """The plan's line for an ACL entry crewbox takes off itself, through the attribute."""
    return (f"take user:{uid} off {folder}'s ACL (crewbox does it itself; `setfacl -x u:{uid} {shlex.quote(folder)}` "
            "is the same)")


def process_count(uid: int) -> int:
    count = 0
    for name in os.listdir("/proc"):
        if name.isdigit():
            try:
                if os.stat(f"/proc/{name}").st_uid == uid:
                    count += 1
            except OSError:
                continue
    return count


def _step(cmd: list[str], ok_codes: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess:
    say(f"  run   {' '.join(cmd)}")
    result = _run(cmd)
    if result.returncode not in ok_codes:
        raise CrewboxError(f"`{' '.join(cmd)}` failed (exit {result.returncode}): "
                           f"{(result.stderr or result.stdout).strip()[:300]}")
    return result


def revoke_plan_tokens(agent: Agentbox) -> None:
    """Before `userdel`, revoke every ChatGPT plan token in crewbox's store, as `logout` does. A
    token that can't be revoked is said plainly, with how to be sure, and the uninstall goes on."""
    say(f"  run   revoke the ChatGPT plan tokens in crewbox's store (crewbox's helper, as {AGENT_USER})")
    try:
        records = chatgptplan.all_status(agent)
    except CrewboxError as exc:
        warn(f"crewbox couldn't list the ChatGPT plan tokens it keeps ({exc}), so it revoked none. Removing "
             f"{AGENT_USER} deletes them from this host, but each keeps working until it ends: "
             + revoke.chatgpt_plan("each one"))
        return
    present = [instance_id for instance_id, facts in records.items() if (facts or {}).get("present")]
    if not present:
        note("no ChatGPT plan token in crewbox's store; nothing to revoke")
        return
    for instance_id in present:
        try:
            result = chatgptplan.helper(agent, "revoke", instance_id)
        except CrewboxError as exc:
            warn(f"crewbox couldn't revoke {shown(instance_id)}'s ChatGPT plan token ({exc}). Removing {AGENT_USER} "
                 "deletes it from this host, but it keeps working until it ends: " + revoke.chatgpt_plan("it"))
            continue
        what = revoke.chatgpt_plan_revoked(result)
        if result.get("deleted", result.get("revoke_status") == 200):
            # crewbox's own words first; the checked id is agentbox's, inside them.
            changed(f"the ChatGPT plan token of instance {instance_id}: {what}")
        else:
            # The warning says why (what OpenAI or the network answered), as `logout` does.
            warn(f"the ChatGPT plan token of instance {instance_id}: crewbox couldn't revoke it ({what}), so it may "
                 f"still work until it ends; removing {AGENT_USER} deletes it from this host. " + revoke.chatgpt_plan("it"))


def remove_account(found: Found) -> None:
    agent = Agentbox(AGENT_USER, found.uid, pwd.getpwnam(AGENT_USER).pw_gid, found.home)
    revoke_plan_tokens(agent)  # First, while agentbox and its store are still there
    say(f"  run   t3 connect unlink (as {AGENT_USER})")
    try:
        unlinked = agent.t3("connect", "unlink", timeout=60)
        if unlinked.returncode != 0:
            warn(f"`t3 connect unlink` failed (exit {unlinked.returncode}); the T3 Connect entry for this host may "
                 "stay listed in your devices' apps until you remove it there")
    except (OSError, subprocess.SubprocessError, CrewboxError) as exc:
        # CrewboxError: agentbox's user manager isn't running, and crewbox runs T3 only under it.
        warn(f"`t3 connect unlink` didn't run ({theirs(exc)}); remove this host in your devices' apps")
    _step(["loginctl", "disable-linger", AGENT_USER])
    _step(["loginctl", "terminate-user", AGENT_USER], ok_codes=(0, 1))  # 1: no session left to end
    deadline = time.monotonic() + WAIT_SECONDS
    while process_count(found.uid) and time.monotonic() < deadline:
        time.sleep(1)
    left = process_count(found.uid)
    if left:
        raise CrewboxError(f"{left} of {AGENT_USER}'s processes are still running after {WAIT_SECONDS} s, so it "
                           f"can't be removed yet. Nothing else was removed: the firewall still holds its agents. "
                           f"See `ps -u {AGENT_USER}`, then run `{launcher.sudo('server uninstall')}` again.")
    _step(["userdel", "-r", AGENT_USER], ok_codes=(0, 12))  # 12: home not removed (checked below)
    try:
        pwd.getpwnam(AGENT_USER)
        raise CrewboxError(f"`userdel -r {AGENT_USER}` left the account in place. Nothing else was removed.")
    except KeyError:
        pass
    if found.home and os.path.lexists(found.home):
        warn(f"{found.home} is still there; remove it with `sudo rm -r -- {shlex.quote(found.home)}`")
    changed(f"removed {AGENT_USER} and its home")


def remove_lock(found: Found) -> None:
    """The laptop's interop and WSLg lock: units off and gone, /run/WSL and WSLg's folders as WSL makes them."""
    if found.lock_units:
        _step(["systemctl", "disable", "--now", *found.lock_units])
        for unit in found.lock_units:
            path = os.path.join(wsl.UNIT_DIR, unit)
            say(f"  run   rm -f {path}")
            rootfile.remove(path)
    if found.tailscaled_dropin:
        say(f"  run   rm -f {wsl.TAILSCALED_DROPIN}")
        rootfile.remove(wsl.TAILSCALED_DROPIN)
        rootfile.remove_empty_dir(os.path.dirname(wsl.TAILSCALED_DROPIN))
    if found.lock_units or found.tailscaled_dropin:
        _step(["systemctl", "daemon-reload"])
    if found.run_wsl_locked:
        say(f"  run   chown root:root {wsl.RUN_WSL} && chmod 755 {wsl.RUN_WSL}")
        os.chown(wsl.RUN_WSL, 0, 0)
        os.chmod(wsl.RUN_WSL, 0o755)
    for folder in found.wslg_acls:
        _take_acl(folder, found.uid)
    if found.lock_units or found.run_wsl_locked or found.wslg_acls or found.tailscaled_dropin:
        changed("the interop and WSLg lock is off: Windows programs and WSLg are as WSL makes them again")


def installable_units(found: Found) -> list[str]:
    """The firewall's units with an [Install] section; the refresh service has none (its timer starts it)."""
    return [u for u in found.units if u != firewall.REFRESH_UNIT]


def remove_firewall(found: Found) -> None:
    if installable_units(found):
        _step(["systemctl", "disable", "--now", *installable_units(found)])  # the timer first: no new refresh
    if firewall.REFRESH_UNIT in found.units:
        _step(["systemctl", "stop", firewall.REFRESH_UNIT])  # a refresh running now may load the table again
    if _run(["nft", "list", "table", *firewall.TABLE.split()]).returncode == 0:
        _step(["nft", "delete", "table", *firewall.TABLE.split()])
    for unit in found.units:
        path = os.path.join(firewall.UNIT_DIR, unit)
        say(f"  run   rm -f {path}")
        os.unlink(path)
    if found.units:
        _step(["systemctl", "daemon-reload"])
    if found.rules_dir:
        say(f"  run   rm -r {firewall.RULES_DIR}")
        if os.path.islink(firewall.RULES_DIR) or not os.path.isdir(firewall.RULES_DIR):
            os.unlink(firewall.RULES_DIR)
        else:
            shutil.rmtree(firewall.RULES_DIR)
    if found.units or found.rules_dir or found.table:
        changed("the firewall is off and its files are gone")


def without_user(entries: list[tuple[int, int, int]], uid: int) -> list[tuple[int, int, int]]:
    """The ACL with `user:<uid>` taken out (what `setfacl -x u:<uid>` does), its mask recalculated."""
    kept = [e for e in entries if not (e[0] == firewall.USER and e[2] == uid) and e[0] != firewall.MASK]
    if any(tag in (firewall.USER, firewall.GROUP) for tag, _, _ in kept):
        group_class = 0
        for tag, perm, _ in kept:
            if tag in (firewall.USER, firewall.GROUP_OBJ, firewall.GROUP):
                group_class |= perm
        kept.append((firewall.MASK, group_class, firewall.NO_ID))
    return kept


def _take_acl(folder: str, uid: int) -> None:
    say(f"  run   {acl_line(uid, folder)}")
    try:
        blob = os.getxattr(folder, firewall.ACL_ATTR)
    except OSError as exc:
        if exc.errno != errno.ENODATA:
            raise
        # No ACL on the folder at all, so no entry for uid either (gone already, by another path to it).
        done(f"no ACL entry for uid {uid} on {folder}")
        return
    entries = firewall.acl_entries(blob)
    # Only the base entries left: writing them sets the folder's mode and drops the attribute.
    os.setxattr(folder, firewall.ACL_ATTR, firewall.acl_blob(without_user(entries, uid)))
    if firewall.denies(folder, uid):
        raise CrewboxError(f"The ACL entry on {folder} is still there. Remove it with "
                           f"`sudo setfacl -x u:{uid} {shlex.quote(folder)}`.")
    changed(f"took the ACL entry for uid {uid} off {folder}")


def remove_acl(found: Found) -> None:
    for folder in found.acl_folders:
        _take_acl(folder, found.uid)


def remove_hidepid(found: Found) -> None:
    if found.fstab_lines:
        say(f"  run   edit {hidepid.FSTAB}: delete crewbox's {len(found.fstab_lines)} line(s)")
        text = hidepid._read(hidepid.FSTAB) or ""
        ours = set(found.fstab_lines)
        kept = [line for line in text.splitlines() if line not in ours]
        st = os.stat(hidepid.FSTAB)
        tmp = f"{hidepid.FSTAB}.crewbox-tmp"
        if os.path.lexists(tmp):
            os.unlink(tmp)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, stat.S_IMODE(st.st_mode))
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(kept) + ("\n" if kept else ""))
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        os.replace(tmp, hidepid.FSTAB)
        changed(f"{hidepid.FSTAB} no longer mounts /proc with hidepid")
        if hidepid.hides(hidepid.proc_options(hidepid._read(hidepid.MOUNTINFO) or "") or ""):
            _step(["mount", "-o", "remount,hidepid=0", "/proc"])
            changed("/proc shows every account's processes again")
    if found.dbus_policy:
        say(f"  run   rm -f {hidepid.DBUS_POLICY}")
        os.unlink(hidepid.DBUS_POLICY)
        _step(["systemctl", "reload", "dbus.service"])
        changed(f"removed {hidepid.DBUS_POLICY}")
    if found.group_dropins:
        for path in found.group_dropins:
            say(f"  run   rm -f {path}")
            rootfile.remove(path)
            rootfile.remove_empty_dir(os.path.dirname(path))
        _step(["systemctl", "daemon-reload"])
    if found.group:
        _step(["groupdel", hidepid.EXEMPT_GROUP])
    if found.group or found.group_dropins:
        changed(f"the {hidepid.EXEMPT_GROUP} group and its drop-ins are gone")
    for path in found.backups:
        say(f"  run   rm -f {path}")
        os.unlink(path)
    if found.backups:
        changed(f"removed crewbox's copies of {hidepid.FSTAB}")


def remove_jobs_and_limits(found: Found) -> None:
    for path in found.deny_files:
        say(f"  run   edit {path}: delete the line {AGENT_USER!r}")
        jobs.remove_line(path, AGENT_USER)
    if found.deny_files:
        changed(f"{AGENT_USER} is no longer in {' or '.join(found.deny_files)}")
    for path in found.limits_dropins:
        say(f"  run   rm -f {path}")
        rootfile.remove(path)
        rootfile.remove_empty_dir(os.path.dirname(path))
    if found.limits_dropins:
        _step(["systemctl", "daemon-reload"])
        changed(f"{AGENT_USER}'s services' drop-in is gone")


def remove_sshd(found: Found) -> None:
    if not found.sshd_conf:
        return
    say(f"  run   rm -f {sshd.CONF}")
    rootfile.remove(sshd.CONF)
    changed(f"removed {sshd.CONF} (sshd drops it at its next reload or start; it refuses nobody now)")


def restore_wslconfig(found: Found) -> None:
    if not found.wslconfig_keys or not found.profile:
        return
    say(f"  run   edit {os.path.join(found.profile, wsl.WSLCONFIG)}")
    done_ = wsl.restore_wslconfig(found.profile)
    if done_:
        changed(f"{done_[0]}: {', '.join(done_[1])} as they were before crewbox (from WSL's next start)")


def _remove_account_if_there(found: Found) -> None:
    if found.account:
        remove_account(found)  # first: if it fails, the firewall still holds agentbox's processes


# The steps in order, each with the `crewbox changes` rows (changes.registry's keys) it undoes. The registry lists
# its rows in this order, and a test holds every row but the kept ones to a step here.
STEPS = (
    (("account", "linger"), _remove_account_if_there),
    (("wsl-lock",), remove_lock),
    (("public-address", "firewall", "ports"), remove_firewall),
    (("tailscaled",), remove_acl),
    (("hidepid", "crewbox-ps", "dbus"), remove_hidepid),
    (("jobs", "limits"), remove_jobs_and_limits),
    (("sshd",), remove_sshd),
    (("wslconfig",), restore_wslconfig),
)


def main(args) -> int:
    tier = "laptop" if getattr(args, "command", "server") == "laptop" else "server"
    command = f"{tier} uninstall"
    if os.geteuid() != 0:
        raise CrewboxError(f"Uninstalling needs root: run `{launcher.sudo(command)}`. Nothing was changed.")
    if tier == "laptop" and not hostinfo.is_wsl():
        raise CrewboxError(f"`crewbox laptop uninstall` is for WSL; on a Linux host run "
                           f"`{launcher.sudo('server uninstall')}`. Nothing was changed.")
    if tier == "server" and hostinfo.is_wsl():
        raise CrewboxError(f"This is WSL: run `{launcher.sudo('laptop uninstall')}`, which also takes off the "
                           "laptop's own changes. Nothing was changed.")
    heading("Uninstall crewbox from this " + ("laptop" if tier == "laptop" else "host"))
    found = survey()
    if found.empty():
        say(f"Nothing of crewbox's is left on this host as root (no {AGENT_USER}, firewall, ACL entry or hidepid).")
        for line in left_for_you(found):
            say(f"  - {line}")
        return 0
    show_plan(found)
    say()
    if not is_interactive():
        raise CrewboxError("Uninstalling asks for the account's name in a terminal, and there is none. Nothing was "
                           "changed.")
    try:
        answer = input(f"Type {AGENT_USER} to remove it and everything above, or press Enter to stop: ").strip()
    except EOFError:
        answer = ""
    if answer != AGENT_USER:
        say("Nothing was changed.")
        return 0
    for _, step in STEPS:
        step(found)
    say()
    note("crewbox's root changes are gone. Left for you:")
    for line in left_for_you(found):
        say(f"  - {line}")
    return 0
