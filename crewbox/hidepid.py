"""Other accounts' processes hidden from agentbox.

- `/proc` is mounted with `hidepid=invisible`: an account sees only its own processes.
  Root's group (gid 0, the kernel's default exemption, so mount options don't show it)
  stays exempt, which covers root daemons that dropped CAP_SYS_PTRACE, such as
  systemd-logind and NetworkManager. The line in /etc/fstab makes it survive a
  reboot: systemd-remount-fs applies fstab's options to /proc.
- systemd hands any caller a unit's processes with their full command lines
  (`GetUnitProcesses`, `GetProcesses`), reading /proc as root. A D-Bus policy denies those
  calls to agentbox only.
- On a laptop, the exemption is a group of its own, `crewbox-ps`, instead: the member
  and the services that look up their callers in /proc without CAP_SYS_PTRACE (systemd-logind,
  polkitd, NetworkManager), through `SupplementaryGroups=` drop-ins. Setup first tries it on a
  /proc instance of its own, mounted in a private mount namespace (never /proc itself), and
  falls back to root's group if the member wouldn't see every process or agentbox would see
  others'. /proc isn't remounted: the line in /etc/fstab, the group and the drop-ins all take
  effect at WSL's next start, which the laptop's setup needs anyway.
- `check`'s "Processes" row confirms both as agentbox, and also looks through every other
  account's command line agentbox can still see for secret-looking options, by option
  name and by shape (kept as a second layer). It prints the
  option's name only, never its value.
- The same row looks where hidepid doesn't reach: systemd unit files
  agentbox can read, the same settings of every loaded unit through `systemctl show`
  (transient units included), and the `EnvironmentFile`s they name. A command line or an
  `Environment=` written into a unit is readable by every account, whatever /proc shows.
"""

from __future__ import annotations

import glob
import grp
import json
import os
import pwd
import re
import stat
import subprocess
import time

from . import AGENT_USER, rootfile
from .agentbox import SYSTEM_PATH, _root_owned, system_program
from .ui import CrewboxError, changed, checked, done, listed, note, passed, plan, raw_text, shown, their_json, theirs, warn

ROW = "Processes"
FSTAB = "/etc/fstab"
MOUNTINFO = "/proc/self/mountinfo"
FSTAB_COMMENT = ("# crewbox: other accounts' processes are hidden from agentbox; "
                 "root's group (gid 0) stays exempt")
PROC_OPTIONS = "rw,nosuid,nodev,noexec,relatime,hidepid=invisible,gid=0"
FSTAB_LINE = f"proc /proc proc {PROC_OPTIONS} 0 0"
DBUS_POLICY = "/etc/dbus-1/system.d/crewbox-agentbox.conf"
# Laptops: who stays exempt from hidepid besides root. hostinfo.PRIVILEGED_GROUPS names it too.
EXEMPT_GROUP = "crewbox-ps"
FSTAB_COMMENT_GROUP = (f"# crewbox: other accounts' processes are hidden from agentbox; the {EXEMPT_GROUP} "
                       "group (the member, and services that need it) stays exempt")
# Services that look up their callers in /proc without CAP_SYS_PTRACE: systemd-logind (root, with
# that capability dropped) and polkitd (its own account), measured on the laptop, and
# NetworkManager (root without it), named here. A drop-in is written only for
# those installed; each reads it when it next starts.
EXEMPT_SERVICES = ("systemd-logind.service", "polkit.service", "NetworkManager.service")
UNIT_DIR = "/etc/systemd/system"
DROPIN = "crewbox-hidepid.conf"
# A /proc line crewbox wrote: server setup's (gid=0) or a laptop's (its group's gid).
CREWBOX_PROC = re.compile(r"rw,nosuid,nodev,noexec,relatime,hidepid=invisible,gid=(\d+)")
# Since Linux 5.8 every mount of procfs is an instance with its own options (the kernel's
# Documentation/filesystems/proc.rst); before, a second mount would change /proc's own.
PROC_INSTANCES = (5, 8)
# systemd's methods that return processes with their command lines (systemd 249's introspection).
UNIT_INTERFACES = ("Service", "Scope", "Slice", "Socket", "Mount", "Swap")
# What `check` tries as agentbox: each denied method, on a unit of its own kind that every
# systemd host has (no swap is certain, so Swap's is tried on the root mount's object: with the
# policy, dbus-daemon denies it before systemd sees it; without, systemd answers "unknown").
UNIT_PATH = "/org/freedesktop/systemd1/unit/"
DBUS_TRIES = {
    "Manager.GetUnitProcesses": ["/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
                                 "GetUnitProcesses", "s", "init.scope"],
    "Service.GetProcesses": [UNIT_PATH + "dbus_2eservice", "org.freedesktop.systemd1.Service", "GetProcesses"],
    "Scope.GetProcesses": [UNIT_PATH + "init_2escope", "org.freedesktop.systemd1.Scope", "GetProcesses"],
    "Slice.GetProcesses": [UNIT_PATH + "system_2eslice", "org.freedesktop.systemd1.Slice", "GetProcesses"],
    "Socket.GetProcesses": [UNIT_PATH + "dbus_2esocket", "org.freedesktop.systemd1.Socket", "GetProcesses"],
    "Mount.GetProcesses": [UNIT_PATH + "_2d_2emount", "org.freedesktop.systemd1.Mount", "GetProcesses"],
    "Swap.GetProcesses": [UNIT_PATH + "_2d_2emount", "org.freedesktop.systemd1.Swap", "GetProcesses"],
}


def hides(options: str) -> bool:
    return any(o in ("hidepid=invisible", "hidepid=2") for o in options.split(","))


def fstab_proc(text: str) -> list[str] | None:
    """The fields of fstab's line for /proc, or None."""
    for line in text.splitlines():
        fields = line.split()
        if fields and not fields[0].startswith("#") and len(fields) >= 4 and fields[1] == "/proc":
            return fields
    return None


def proc_line(gid: int) -> str:
    return f"proc /proc proc rw,nosuid,nodev,noexec,relatime,hidepid=invisible,gid={gid} 0 0"


def exempt_gid(options: str) -> int:
    """The group hidepid exempts, from mount options (root's, 0, when none is shown)."""
    for option in options.split(","):
        if option.startswith("gid=") and option[4:].isdigit():
            return int(option[4:])
    return 0


def proc_options(mountinfo: str) -> str | None:
    """/proc's options from /proc/self/mountinfo: the mount's own and its superblock's (where hidepid is)."""
    for line in mountinfo.splitlines():
        fields = line.split()
        if len(fields) > 6 and fields[4] == "/proc":
            sep = fields.index("-")
            return ",".join([fields[5], *fields[sep + 3:]])
    return None


def render_dbus_policy(user: str = AGENT_USER) -> str:
    rules = ['    <deny send_destination="org.freedesktop.systemd1" send_path="/org/freedesktop/systemd1" '
             'send_member="GetUnitProcesses"/>',
             '    <deny send_destination="org.freedesktop.systemd1" send_interface="org.freedesktop.systemd1.Manager" '
             'send_member="GetUnitProcesses"/>']
    rules += [f'    <deny send_destination="org.freedesktop.systemd1" '
              f'send_interface="org.freedesktop.systemd1.{kind}" send_member="GetProcesses"/>'
              for kind in UNIT_INTERFACES]
    return f"""<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<!-- crewbox: {user} may not ask systemd for other processes' command lines, which would get
     around hidepid (PID 1 reads /proc as root). dbus-daemon wants an interface or a path with each
     member. Written by `crewbox server setup`. -->
<busconfig>
  <policy user="{user}">
{chr(10).join(rules)}
  </policy>
</busconfig>
"""


def _system(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run([system_program(argv[0]), *argv[1:]], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, env={"PATH": SYSTEM_PATH + ":/usr/sbin:/sbin", "LANG": "C.UTF-8"})


def _read(path: str) -> str | None:
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def _write_root_file(path: str, text: str) -> None:
    """Root's alone (644), replaced in one step; any folder made for it is 755 whatever the umask."""
    rootfile.write(path, text)


def backup_fstab() -> str:
    """A copy of fstab only root can read: fstab may hold a password that's later moved out."""
    path = f"{FSTAB}.crewbox-{time.strftime('%Y%m%d-%H%M%S')}.bak"
    with open(FSTAB, "rb") as src:
        data = src.read()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(path, 0o600)  # whatever the umask
    return path


def close_backups() -> None:
    """crewbox's earlier fstab copies (the first ones were 644) closed to root."""
    for path in sorted(glob.glob(f"{glob.escape(FSTAB)}.crewbox-*.bak")):
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) & 0o077:
            os.chmod(path, 0o600)
            changed(f"{path} (crewbox's copy of {FSTAB}) is root's alone now (600)")


def setup(user: str = AGENT_USER) -> bool:
    """The hidepid root step: fstab's /proc line, /proc remounted, and the D-Bus policy. True if it changed anything."""
    did = False
    close_backups()
    fstab = _read(FSTAB) or ""
    line = fstab_proc(fstab)
    if line and hides(line[3]):
        done(f"{FSTAB} mounts /proc with hidepid ({line[3]})")
    elif line:
        raise CrewboxError(
            f"{FSTAB} already has a line for /proc without hidepid ({' '.join(line)}). crewbox doesn't change "
            f"someone else's line: add hidepid=invisible to its options (root's group stays exempt), then run "
            f"setup again.")
    else:
        plan(f"add a /proc line to {FSTAB} (hidepid=invisible), so other accounts' processes stay hidden from "
             f"{user} after a reboot; the old file is kept as {FSTAB}.crewbox-<date>.bak (600)")
        backup_fstab()
        with open(FSTAB, "a") as f:
            f.write(("" if fstab.endswith("\n") or not fstab else "\n") + FSTAB_COMMENT + "\n" + FSTAB_LINE + "\n")
        changed(f"{FSTAB} mounts /proc with hidepid")
        did = True
    if hides(proc_options(_read(MOUNTINFO) or "") or ""):
        done("/proc is mounted with hidepid now")
    else:
        plan("remount /proc with the options in /etc/fstab (hidepid=invisible)")
        result = _system(["mount", "-o", "remount", "/proc"])
        if result.returncode != 0 or not hides(proc_options(_read(MOUNTINFO) or "") or ""):
            raise CrewboxError(f"Remounting /proc with hidepid didn't take: {result.stderr.strip()[:300]}. "
                               f"Undo with `sudo mount -o remount,hidepid=0 /proc`.")
        changed(f"/proc is mounted with hidepid: {user} sees only its own processes")
        did = True
    return setup_dbus_policy(user) or did


def setup_dbus_policy(user: str = AGENT_USER) -> bool:
    """The D-Bus policy that denies agentbox systemd's process lists. True if it changed it."""
    policy = render_dbus_policy(user)
    if _read(DBUS_POLICY) == policy:
        done(f"{user} may not ask systemd for other processes' command lines ({DBUS_POLICY})")
        return False
    plan(f"write {DBUS_POLICY}: {user} may not call systemd's GetUnitProcesses or GetProcesses, which hand "
         f"out other accounts' command lines past hidepid; then reload D-Bus's settings")
    _write_root_file(DBUS_POLICY, policy)
    result = _system(["systemctl", "reload", "dbus.service"])
    if result.returncode != 0:
        raise CrewboxError(f"`systemctl reload dbus.service` failed: {result.stderr.strip()[:300]}")
    changed(f"{user} may no longer ask systemd for other processes' command lines")
    return True


# --- laptops: the exemption group -----------------------------------------------------

def dropin_path(unit: str) -> str:
    return os.path.join(UNIT_DIR, f"{unit}.d", DROPIN)


def render_dropin(unit: str, group: str = EXEMPT_GROUP) -> str:
    return (f"# crewbox: /proc hides other accounts' processes (hidepid); {unit} looks up its callers\n"
            f"# there without CAP_SYS_PTRACE, so it joins {group}, which stays exempt. Written by\n"
            f"# `crewbox laptop setup`; read when the service next starts.\n"
            f"[Service]\nSupplementaryGroups={group}\n")


def installed(unit: str) -> bool:
    return _system(["systemctl", "show", "-p", "LoadState", "--value", unit]).stdout.strip() == "loaded"


def ensure_group(member: str, user: str = AGENT_USER) -> int:
    """Root: the exemption group, with the member in it and never agentbox. Returns its gid."""
    try:
        group = grp.getgrnam(EXEMPT_GROUP)
    except KeyError:
        plan(f"create the group {EXEMPT_GROUP}: who sees every account's processes despite hidepid (you, and the "
             "services that need to)")
        result = _system(["groupadd", "--system", EXEMPT_GROUP])
        if result.returncode != 0:
            raise CrewboxError(f"`groupadd --system {EXEMPT_GROUP}` failed: {result.stderr.strip()[:300]}")
        group = grp.getgrnam(EXEMPT_GROUP)
        changed(f"the group {EXEMPT_GROUP} exists (gid {group.gr_gid})")
    if user in group.gr_mem or pwd.getpwnam(user).pw_gid == group.gr_gid:
        raise CrewboxError(f"{user} is in {EXEMPT_GROUP}, which sees every account's processes. Take it out "
                           f"(`sudo gpasswd -d {user} {EXEMPT_GROUP}`), then run setup again.")
    if member in group.gr_mem:
        done(f"{member} is in {EXEMPT_GROUP}")
    else:
        plan(f"add {member} to {EXEMPT_GROUP}, so your own `ps` and `top` keep showing every process")
        result = _system(["gpasswd", "-a", member, EXEMPT_GROUP])
        if result.returncode != 0:
            raise CrewboxError(f"`gpasswd -a {member} {EXEMPT_GROUP}` failed: {result.stderr.strip()[:300]}")
        group = grp.getgrnam(EXEMPT_GROUP)
        changed(f"{member} is in {EXEMPT_GROUP} (from your next WSL window)")
    # An account whose primary group this is belongs to it too, though gr_mem doesn't list it.
    primary = [pw.pw_name for pw in pwd.getpwall() if pw.pw_gid == group.gr_gid and pw.pw_name not in group.gr_mem]
    others = [m for m in [*group.gr_mem, *primary] if m != member]
    if others:
        warn(f"{EXEMPT_GROUP} also has {', '.join(others)}: they see every account's processes, {user}'s too")
    return group.gr_gid


# Run as root in a private mount namespace (`unshare --mount --propagation private`): mount a
# /proc instance of its own with hidepid and the group, and list it as root, as agentbox, as the
# member with their groups, and as the member with only their own group. Prints, per look, how
# many processes it saw of each uid; never a name or a command line.
TRIAL = r"""
import json, os, subprocess, sys, tempfile
cfg = json.loads(sys.argv[1])
out = {}
d = tempfile.mkdtemp(prefix="crewbox-proc-", dir=cfg["parent"])
out["dir"] = d


def scan():
    seen = {}
    for name in os.listdir(d):
        if name.isdigit():
            try:
                uid = os.stat(os.path.join(d, name)).st_uid
            except OSError:
                continue
            seen[str(uid)] = seen.get(str(uid), 0) + 1
    return seen


try:
    os.chmod(d, 0o755)
    r = subprocess.run([cfg["mount"], "-t", "proc", "-o", "hidepid=invisible,gid=%d" % cfg["gid"], "proc", d],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if r.returncode != 0:
        out["error"] = "mount: " + (r.stderr.strip() or "exit %d" % r.returncode)[:200]
    else:
        out["root_before"] = scan()
        for label, uid, gid, groups in cfg["who"]:
            rd, wr = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(rd)
                try:
                    os.setgroups(groups)
                    os.setresgid(gid, gid, gid)
                    os.setresuid(uid, uid, uid)
                    data = {"seen": scan(), "groups": os.getgroups()}
                except Exception as e:
                    data = {"error": str(e)[:200]}
                os.write(wr, json.dumps(data).encode())
                os._exit(0)
            os.close(wr)
            chunks = []
            while True:
                chunk = os.read(rd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            os.close(rd)
            os.waitpid(pid, 0)
            try:
                out[label] = json.loads(b"".join(chunks) or b"{}")
            except ValueError:
                out[label] = {"error": "no answer"}
        out["root_after"] = scan()
        subprocess.run([cfg["umount"], d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
finally:
    try:
        os.rmdir(d)
    except OSError:
        pass
print(json.dumps(out))
"""


def kernel_has_instances(release: str | None = None) -> bool:
    numbers = re.match(r"(\d+)\.(\d+)", release or os.uname().release)
    return bool(numbers) and (int(numbers.group(1)), int(numbers.group(2))) >= PROC_INSTANCES


def trial(gid: int, member: str, user: str = AGENT_USER) -> dict:
    """Root: hidepid with the group, tried on a /proc instance of its own in a private mount namespace."""
    if not kernel_has_instances():
        return {"error": f"kernel {os.uname().release} predates per-mount /proc options (5.8): not tried"}
    member_pw, agent_pw = pwd.getpwnam(member), pwd.getpwnam(user)
    who = [["agentbox", agent_pw.pw_uid, agent_pw.pw_gid, os.getgrouplist(user, agent_pw.pw_gid)],
           ["member", member_pw.pw_uid, member_pw.pw_gid, os.getgrouplist(member, member_pw.pw_gid)],
           ["member_alone", member_pw.pw_uid, member_pw.pw_gid, [member_pw.pw_gid]]]
    cfg = {"gid": gid, "who": who, "mount": system_program("mount"), "umount": system_program("umount"),
           "parent": "/run"}
    before = proc_options(_read(MOUNTINFO) or "")
    try:
        result = subprocess.run([system_program("unshare"), "--mount", "--propagation", "private", "--",
                                 system_program("python3"), "-I", "-c", TRIAL, json.dumps(cfg)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60,
                                env={"PATH": SYSTEM_PATH + ":/usr/sbin:/sbin", "LANG": "C.UTF-8"})
    except (OSError, CrewboxError, subprocess.TimeoutExpired) as exc:
        return {"error": f"the trial didn't run: {exc}"[:300]}
    after = proc_options(_read(MOUNTINFO) or "")
    if after != before:  # never expected: the trial's mount is private to its namespace
        raise CrewboxError(f"/proc's own options changed during the trial ({before} → {after}). Undo with "
                           f"`sudo mount -o remount,hidepid=0 /proc`, and tell crewbox's maintainers.")
    try:
        out = their_json(result.stdout)  # Its looks ran as agentbox, so what they saw is agentbox's
        if not isinstance(out, dict):
            raise ValueError("not an object")
    except ValueError:
        last = (result.stderr or "").strip().splitlines()[-1:] or [f"exit {result.returncode}"]
        return {"error": f"the trial failed: {theirs(last[0], cap=200)}"}
    folder = checked(out.get("dir", ""), r"/run/crewbox-proc-[A-Za-z0-9_]{1,64}")
    if folder:
        try:
            os.rmdir(folder)  # empty once its namespace is gone
        except OSError:
            pass
    return out


def judge_trial(out: dict, member_uid: int, agent_uid: int) -> tuple[str | None, str]:
    """(why the group doesn't work, or None; what each look saw)."""
    if "error" in out:
        return out["error"], ""
    looks = {}
    for label in ("agentbox", "member", "member_alone"):
        look = out.get(label) or {"error": "no answer"}
        if "error" in look:
            return f"the look as {label} failed ({look['error']})", ""
        looks[label] = {_number(uid): n for uid, n in look["seen"].items()}
    before = {_number(uid): n for uid, n in out["root_before"].items()}
    after = {_number(uid): n for uid, n in out["root_after"].items()}
    lasting = set(before) & set(after)  # accounts with processes at both ends of the trial
    agent, member, alone = looks["agentbox"], looks["member"], looks["member_alone"]
    seen = (f"agentbox saw {sum(agent.values())} processes (its own), you with the group {sum(member.values())}, "
            f"you without it {sum(alone.values())} (your own); root saw {sum(before.values())}, of {len(before)} "
            "accounts")
    foreign = sorted(uid for uid in agent if uid != agent_uid)
    if foreign:
        return f"agentbox saw processes of uid {', '.join(map(str, foreign))}", seen
    missing = sorted(lasting - set(member))
    if missing:
        return f"you, in {EXEMPT_GROUP}, didn't see processes of uid {', '.join(map(str, missing))}", seen
    if [uid for uid in alone if uid != member_uid]:
        return "you saw other accounts' processes without the group too: hidepid didn't hide them", seen
    return None, seen


def setup_wsl(member: str, user: str = AGENT_USER) -> bool:
    """The laptop's hidepid root step: the group, its trial, the drop-ins, fstab, the D-Bus policy.

    /proc isn't remounted: the services read their drop-ins only when they start, so a live
    remount would cut logind and polkitd off from their callers until then. Returns True if
    WSL must restart for /proc's options or the services' groups.
    """
    close_backups()
    pw = pwd.getpwnam(member)
    gid = ensure_group(member, user)
    why, saw = judge_trial(trial(gid, member, user), pw.pw_uid, pwd.getpwnam(user).pw_uid)
    # The trial's looks ran as agentbox too: what they said is shown on one line.
    reason, seen = shown(why) if why else None, shown(saw)
    if reason:
        warn(f"hidepid with {EXEMPT_GROUP} didn't work in the trial ({reason}). Falling back to root's group "
             f"(gid 0, as on a server): your own `ps` will show only your processes; `sudo ps` shows them all")
        gid = 0
    else:
        passed(f"hidepid with {EXEMPT_GROUP} works, tried on a /proc of its own: {seen}")
    restart = False
    if gid:
        written = []
        for unit in EXEMPT_SERVICES:
            if not installed(unit):
                continue
            path, text = dropin_path(unit), render_dropin(unit)
            if _read(path) == text and _root_owned(path):
                done(f"{unit} joins {EXEMPT_GROUP} when it starts ({path})")
                continue
            plan(f"write {path}: {unit} joins {EXEMPT_GROUP} when it next starts, so it still sees its callers")
            _write_root_file(path, text)
            written.append(unit)
        if written:
            _system(["systemctl", "daemon-reload"])
            changed(f"{', '.join(written)} join {EXEMPT_GROUP} at WSL's next start")
            restart = True
    restart = setup_fstab(gid) or restart
    live = proc_options(_read(MOUNTINFO) or "") or ""
    if hides(live) and exempt_gid(live) == gid:
        done(f"/proc is mounted with hidepid now ({live})")
    else:
        note(f"/proc gets hidepid at WSL's next start, from {FSTAB}; it isn't remounted now, so nothing running "
             f"changes until then")
        restart = True
    setup_dbus_policy(user)
    return restart


def setup_fstab(gid: int) -> bool:
    """fstab's /proc line with hidepid and `gid`: added, or crewbox's own line changed. True if changed."""
    fstab = _read(FSTAB) or ""
    line = fstab_proc(fstab)
    wanted = proc_line(gid)
    comment = FSTAB_COMMENT_GROUP if gid else FSTAB_COMMENT
    if line and hides(line[3]) and exempt_gid(line[3]) == gid:
        done(f"{FSTAB} mounts /proc with hidepid ({line[3]})")
        return False
    if line and not hides(line[3]):
        raise CrewboxError(
            f"{FSTAB} already has a line for /proc without hidepid ({' '.join(line)}). crewbox doesn't change "
            f"someone else's line: add hidepid=invisible,gid={gid} to its options, then run setup again.")
    if line and not CREWBOX_PROC.fullmatch(line[3]):
        warn(f"{FSTAB}'s /proc line isn't crewbox's ({' '.join(line)}): left as it is, with its own exemption "
             f"(gid {exempt_gid(line[3])})")
        return False
    if line:
        plan(f"change crewbox's /proc line in {FSTAB} to exempt gid {gid}; the old file is kept as "
             f"{FSTAB}.crewbox-<date>.bak (600)")
        kept = [l for l in fstab.splitlines() if l.split()[:4] != line[:4]
                and l not in (FSTAB_COMMENT, FSTAB_COMMENT_GROUP)]
        text = "".join(l + "\n" for l in kept)
    else:
        plan(f"add a /proc line to {FSTAB} (hidepid=invisible, gid {gid} exempt), read at WSL's next start; the "
             f"old file is kept as {FSTAB}.crewbox-<date>.bak (600)")
        text = fstab + ("" if fstab.endswith("\n") or not fstab else "\n")
    backup_fstab()
    _write_root_file(FSTAB, text + comment + "\n" + wanted + "\n")
    changed(f"{FSTAB} mounts /proc with hidepid, gid {gid} exempt")
    return True


# --- check: what agentbox sees -------------------------------------------------------------

# Secret-looking options in a command line, by name and by shape. Shared with the program
# below, which runs as agentbox, so values never leave its process: only option names do.
SECRETS = r'''
import re as _re
_SECRET_WORDS = {"token", "password", "passwd", "pass", "secret", "key", "apikey", "auth", "credential",
                 "credentials", "bearer", "cookie", "privatekey", "accesskey", "passphrase", "jwt"}
_PLAIN = {"true", "false", "none", "null", "yes", "no", "on", "off", "0", "1", "-"}
_KNOWN = _re.compile(r"^(sk-|sk_live_|ghp_|gho_|ghs_|ghu_|github_pat_|glpat-|xox[abpr]-|AKIA|ASIA|eyJ|ya29\.|AIza)")
_TOKENISH = _re.compile(r"^[A-Za-z0-9_\-+/=.~]{20,}$")


def _name_words(name):
    parts = [p for p in _re.split(r"[^A-Za-z0-9]+", name) if p]
    words = []
    for p in parts:
        words += [w.lower() for w in _re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", p)] or [p.lower()]
    return words


def _secret_name(name):
    words = _name_words(name)
    joined = "".join(words)
    return any(w in _SECRET_WORDS for w in words) or any(s in joined for s in ("apikey", "accesskey", "privatekey"))


_UNIT = [False]  # in a unit, `%x` and `$X` are filled in by systemd: not a value written there


def _secret_value(value):
    """A value worth flagging under a secret-looking name: not empty, a plain word, or a path to a file."""
    if _UNIT[0] and value.startswith(("%", "$")):
        return False
    return bool(value) and value.lower() not in _PLAIN and not value.startswith(("/", "./", "../", "~/", "@"))


def _shape(value):
    if _KNOWN.match(value):
        return True
    if not _TOKENISH.match(value) or value.count("/") > 1:
        return False
    classes = sum(bool(_re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]"))
    return classes >= 3 or (len(value) >= 32 and _re.fullmatch(r"[0-9a-f]+", value) is not None)


def _secret_pair(name, value):
    return (_secret_name(name) and _secret_value(value)) or _shape(value)


def _split(value):
    import shlex
    try:
        return shlex.split(value)
    except ValueError:
        return value.split()


EXEC_KEYS = ("ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost", "ExecReload",
             "ExecCondition")


def unit_settings(text):
    """Names of secret-looking settings in a unit file (never values), and the EnvironmentFiles it names."""
    _UNIT[0] = True
    try:
        return _unit_settings(text)
    finally:
        _UNIT[0] = False


def _unit_settings(text):
    found, env_files = [], []
    lines, joined = text.splitlines(), []
    for raw in lines:  # a line ending in a backslash goes on to the next
        if joined and joined[-1].endswith("\\"):
            joined[-1] = joined[-1][:-1] + " " + raw.strip()
        else:
            joined.append(raw.strip())
    for line in joined:
        if not line or line.startswith(("#", ";")) or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if key in ("SetCredential", "SetCredentialEncrypted") and value:
            found.append(f"{key}= (a credential written into the unit)")
        elif key == "Environment":
            for pair in _split(value):
                name, _, val = pair.partition("=")
                if _secret_pair(name, val):
                    found.append(f"Environment={name}")
        elif key in EXEC_KEYS:
            argv = _split(value.lstrip("-@:+!|"))
            found += [f"{key}= {option}" for option in secret_options(argv)]
        elif key == "EnvironmentFile" and value:
            env_files.append(value.lstrip("-"))
    return found, env_files


def env_file_settings(text):
    """Names of secret-looking variables in an EnvironmentFile's text (never values)."""
    found = []
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("export "):
            line = line[7:].strip()
        if not line or line.startswith(("#", ";")) or "=" not in line:
            continue
        name, value = line.split("=", 1)
        value = value.strip().strip("'\"")
        if _re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name.strip()) and _secret_pair(name.strip(), value):
            found.append(name.strip() + "=")
    return found


def secret_options(argv):
    """Names of secret-looking options in argv (never their values): `--x=v`, `--x v`, `X=v`, or a bare value."""
    found = []
    for i, arg in enumerate(argv[1:], start=1):
        if arg.startswith("-") and "=" in arg:
            name, value = arg.split("=", 1)
            if (_secret_name(name) and _secret_value(value)) or _shape(value):
                found.append(name)
        elif arg.startswith("-") and len(arg) > 1:
            nxt = argv[i + 1] if i + 1 < len(argv) else ""
            if not nxt.startswith("-") and _secret_name(arg) and _secret_value(nxt):
                found.append(arg)
        elif "=" in arg and _re.match(r"^[A-Za-z_][A-Za-z0-9_.]*=", arg):
            name, value = arg.split("=", 1)
            if (_secret_name(name) and _secret_value(value)) or _shape(value):
                found.append(name + "=")
        elif _shape(arg) and not (i > 0 and argv[i - 1].startswith("-")):
            found.append(f"argument {i} (a token-like value)")
    return found
'''
exec(SECRETS)  # defines secret_options() here too, for crewbox's own tests

# Run as agentbox: what /proc and systemd's D-Bus show it of other accounts, and its own
# processes' status (for "Privileged groups"). Prints counts, uids, process names and the
# names of secret-looking options; never a command line.
PROBE = SECRETS + r'''
import json, os, subprocess, sys
me = os.getuid()
out = {"others": 0, "other_uids": {}, "cmdlines": 0, "pid1": "", "own": [], "flagged": [], "dbus": {}}
for name in os.listdir("/proc"):
    if not name.isdigit():
        continue
    try:
        uid = os.stat(f"/proc/{name}").st_uid
    except OSError:
        continue
    if uid == me:
        try:
            with open(f"/proc/{name}/status") as f:
                out["own"].append([int(name), f.read()])
        except OSError:
            pass
        continue
    out["others"] += 1
    out["other_uids"][str(uid)] = out["other_uids"].get(str(uid), 0) + 1
    try:
        with open(f"/proc/{name}/cmdline", "rb") as f:
            argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
    except OSError:
        continue
    out["cmdlines"] += 1
    try:
        with open(f"/proc/{name}/comm") as f:
            comm = f.read().strip()
    except OSError:
        comm = "?"
    for option in secret_options(argv):
        out["flagged"].append(f"pid {name} ({comm}, uid {uid}): {option}")
try:
    with open("/proc/1/cmdline", "rb") as f:
        f.read(1)
    out["pid1"] = "readable"
except OSError as e:
    out["pid1"] = e.strerror
busctl = sys.argv[1]
calls = json.loads(sys.argv[2]) if busctl else {}
if not busctl:
    out["dbus"]["busctl"] = "not installed"
for label, call in calls.items():
    r = subprocess.run([busctl, "--system", "--json=short", "call", "org.freedesktop.systemd1", *call],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    out["dbus"][label] = "allowed" if r.returncode == 0 else (r.stderr.strip().splitlines() or ["failed"])[-1][:120]
if out["dbus"].get("Manager.GetUnitProcesses") == "allowed":
    for unit in ("user.slice", "system.slice"):
        r = subprocess.run([busctl, "--system", "--json=short", "call", "org.freedesktop.systemd1",
                            "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "GetUnitProcesses",
                            "s", unit], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
        try:
            for cgroup, pid, cmdline in json.loads(r.stdout)["data"][0]:
                out["cmdlines"] += 1
                for option in secret_options(cmdline.split()):
                    out["flagged"].append(f"pid {pid} ({cgroup.rsplit('/', 1)[-1]}, through systemd): {option}")
        except (ValueError, KeyError, IndexError, TypeError):
            pass
# Where hidepid doesn't reach: unit files, loaded units through systemd, and their
# EnvironmentFiles. Only names of settings leave this process.
cfg = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {"unitDirs": [], "systemctl": ""}
import stat as _stat
seen, env_files = set(), set()
out["unitFiles"], out["units"], out["envFiles"] = 0, 0, 0
for top in cfg["unitDirs"]:
    for folder, dirs, files in os.walk(top):
        for name in files:
            path = os.path.join(folder, name)
            try:
                real = os.path.realpath(path)
                if real in seen:
                    continue
                seen.add(real)
                fd = os.open(real, os.O_RDONLY | os.O_NONBLOCK)
                try:
                    if not _stat.S_ISREG(os.fstat(fd).st_mode):
                        continue
                    text = os.read(fd, 1 << 18).decode("utf-8", "replace")
                finally:
                    os.close(fd)
            except OSError:
                continue
            out["unitFiles"] += 1
            settings, named = unit_settings(text)
            env_files.update(named)
            out["flagged"] += [f"unit file {path}: {s}" for s in settings]
if cfg.get("systemctl"):
    props = ["Id", "Environment", "EnvironmentFiles", *EXEC_KEYS]
    try:
        r = subprocess.run([cfg["systemctl"], "show", "--no-pager", *[a for p in props for a in ("-p", p)], "*"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
        lines = r.stdout.splitlines() if r.returncode == 0 else []
        if r.returncode != 0:
            out["unitsError"] = (r.stderr.strip().splitlines() or ["failed"])[-1][:120]
    except (OSError, subprocess.TimeoutExpired) as e:
        lines, out["unitsError"] = [], str(e)[:120]
    unit = "?"
    for line in lines:
        key, _, value = line.partition("=")
        if key == "Id":
            unit, out["units"] = value, out["units"] + 1
        elif key == "Environment" and value:
            settings, _ = unit_settings("Environment=" + value)
            out["flagged"] += [f"{unit} (through systemd): {s}" for s in settings]
        elif key == "EnvironmentFiles" and value:
            env_files.add(value.rsplit(" (", 1)[0])
        elif key in EXEC_KEYS:
            for argv in _re.findall(r"argv\[\]=(.*?) ;", value):
                settings, _ = unit_settings(f"{key}={argv}")
                out["flagged"] += [f"{unit} (through systemd): {s}" for s in settings]
for path in sorted(env_files):
    if "%" in path:
        continue  # a specifier, filled in per unit instance
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            if not _stat.S_ISREG(os.fstat(fd).st_mode):
                continue
            text = os.read(fd, 1 << 18).decode("utf-8", "replace")
        finally:
            os.close(fd)
    except OSError:
        continue
    out["envFiles"] += 1
    out["flagged"] += [f"environment file {path}: {s}" for s in env_file_settings(text)]
print(json.dumps(out))
'''

# Where systemd keeps unit files and drop-ins (systemd 249's search paths), system and user.
UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/run/systemd/transient", "/run/systemd/generator",
             "/run/systemd/generator.early", "/run/systemd/generator.late", "/usr/local/lib/systemd/system",
             "/lib/systemd/system", "/usr/lib/systemd/system", "/etc/systemd/user", "/usr/lib/systemd/user")


def units_config(systemctl: str) -> dict:
    return {"unitDirs": list(UNIT_DIRS), "systemctl": systemctl}


def judge_proc(live: str | None, fstab_line: list[str] | None, on_wsl: bool = False) -> tuple[str, str]:
    from .launcher import setup_sudo
    fix = setup_sudo()
    kept = fstab_line is not None and hides(fstab_line[3])
    if not live or not hides(live):
        if on_wsl and kept:
            return "FAIL", (f"/proc is mounted without hidepid ({live or '?'}); {FSTAB} has it, read at WSL's next "
                            "start: restart WSL (`wsl --shutdown` in PowerShell)")
        return "FAIL", f"/proc is mounted without hidepid ({live or '?'}): run `{fix}`"
    if not kept:
        return "FAIL", f"/proc has hidepid now, but {FSTAB} doesn't, so a reboot drops it: run `{fix}`"
    if exempt_gid(live) != exempt_gid(fstab_line[3]):
        return "WARN", (f"/proc exempts gid {exempt_gid(live)}, but {FSTAB} says gid {exempt_gid(fstab_line[3])}: "
                        "the next " + ("WSL start" if on_wsl else "boot") + " changes it")
    return "PASS", f"mounted with hidepid=invisible, and {FSTAB} keeps it after a " + ("restart" if on_wsl else "reboot")


def judge_exempt(live: str | None, group: tuple[str, int, list[str]] | None, member: str, user: str,
                 user_gid: int, dropins: dict[str, tuple[str | None, bool]], service_groups: dict[str, list[int] | None],
                 session_groups: list[int] | None, sees_pid1: bool) -> tuple[str, str]:
    """A laptop's hidepid exemption: the group /proc exempts, who is in it, and the services that need it.

    `group` is (name, gid, members) for /proc's gid; `dropins` maps each installed service to its
    drop-in's text and whether it is root's; `service_groups` to its running process's groups. `session_groups`
    is None when `check` runs as root (the check at the end of setup): its groups aren't the window's.
    """
    gid = exempt_gid(live or "")
    if not live or not hides(live):
        return "SKIP", "/proc has no hidepid yet"
    if gid == 0:
        return "PASS", ("root's group only (gid 0, as on a server): your own `ps` shows only your processes; "
                        "`sudo ps` shows them all")
    if group is None:
        return "FAIL", f"/proc exempts gid {gid}, which no group has: anyone given that gid later sees every process"
    name, _, members = group
    if user in members or user_gid == gid:
        return "FAIL", f"{user} is in {name}, which /proc exempts: it sees every account's processes"
    problems = []
    if name != EXEMPT_GROUP:
        problems.append(f"/proc exempts {name}, not crewbox's {EXEMPT_GROUP}")
    others = [m for m in members if m != member]
    if others:
        problems.append(f"{name} also has {', '.join(others)}, who see every account's processes")
    if member not in members:
        problems.append(f"you aren't in {name}: run `sudo crewbox laptop setup` again")
    elif session_groups is not None and (gid not in session_groups or not sees_pid1):
        problems.append(f"this WSL window doesn't have {name} yet: open a new one")
    for unit, (text, owned) in sorted(dropins.items()):
        if text != render_dropin(unit) or not owned:
            problems.append(f"{dropin_path(unit)} is " + ("missing" if text is None else "not crewbox's")
                            + f": {unit} may not see its callers")
        elif service_groups.get(unit) is not None and gid not in service_groups[unit]:
            problems.append(f"{unit} started before its drop-in: it joins {name} when it next starts")
    if problems:
        return "WARN", "; ".join(problems)
    services = ", ".join(sorted(dropins)) or "no service"
    return "PASS", (f"{name} (gid {gid}): you and {services} see every account's processes; {user} isn't in it")


def _number(value) -> int:
    """A uid the probe (agentbox's) gave as text, to sort by: its digits, or -1."""
    raw = raw_text(value)
    return int(raw) if isinstance(raw, str) and raw.isdigit() and raw.isascii() else -1


VISIBLE_KEYS = ("others", "other_uids", "cmdlines", "own", "pid1")


def judge_visible(probe: dict, user: str = AGENT_USER) -> tuple[str, str]:
    from .launcher import setup_sudo
    # The probe runs as agentbox, so its answer may lack a field or hold another type; then the row
    # fails, saying so, rather than stop `check` on an error crewbox didn't expect.
    missing = [k for k in VISIBLE_KEYS if not isinstance(probe, dict) or k not in probe]
    if missing or not isinstance(probe["other_uids"], dict) or not isinstance(probe["own"], (list, tuple)):
        return "FAIL", (f"the look as {user} gave an answer crewbox can't read ("
                        + (f"no {listed(missing)}" if missing else "a field of the wrong kind")
                        + f"), so crewbox can't tell whether {user} sees other accounts' processes")
    if probe["others"]:
        # The probe runs as agentbox: what it says is its text.
        uids = shown(", ".join(f"uid {u}: {n}" for u, n in sorted(probe["other_uids"].items(), key=lambda x: _number(x[0]))))
        return "FAIL", (f"{user} sees {shown(probe['others'])} processes of other accounts ({uids}) and can read "
                        f"{shown(probe['cmdlines'])} command lines: run `{setup_sudo()}`")
    return "PASS", (f"{user} sees only its own {len(probe['own'])} processes; /proc/1/cmdline: "
                    f"{shown(probe['pid1'] or '?')}")


def judge_dbus(probe: dict, user: str = AGENT_USER) -> tuple[str, str]:
    """Every method the policy denies, tried as agentbox: only "Access denied" passes."""
    from .launcher import setup_sudo
    tried = probe["dbus"]
    allowed = [label for label, result in tried.items() if result == "allowed"]
    if allowed:
        return "FAIL", (f"{user} may ask systemd for processes with their command lines ({listed(map(shown, allowed))}), "
                        f"past hidepid: run `{setup_sudo()}`")
    other = {label: result for label, result in tried.items() if "denied" not in result.lower()}
    missing = [label for label in DBUS_TRIES if label not in tried]
    if not tried or other or missing:
        answers = shown("; ".join(f"{label}: {result}" for label, result in other.items())) or "no answer"
        return "WARN", (f"couldn't tell whether systemd refuses {user} every process list ({answers}"
                        + (f"; not tried: {listed(map(shown, missing))}" if missing and tried else "") + ")")
    return "PASS", f"systemd refuses {user} all {len(tried)} process-list methods (Access denied for each)"


def judge_dbus_policy(text: str | None, owned: bool, user: str = AGENT_USER) -> tuple[str, str]:
    """The policy file is what this crewbox writes, and root's alone."""
    from .launcher import setup_sudo
    if text is None:
        return "FAIL", (f"{DBUS_POLICY} is missing: nothing stops {user} asking systemd for processes. Run "
                        f"`{setup_sudo()}`")
    if not owned:
        return "FAIL", f"{DBUS_POLICY} or its folder is not root's alone; anyone who can write it can lift the denial"
    if text != render_dbus_policy(user):
        return "FAIL", (f"{DBUS_POLICY} isn't what this crewbox writes (changed by hand, or from an older version?): "
                        f"run `{setup_sudo()}`")
    return "PASS", (f"{DBUS_POLICY}: as this crewbox writes it, root's alone (GetUnitProcesses by path and "
                    f"interface, GetProcesses on {', '.join(UNIT_INTERFACES)})")


def judge_secrets(probe: dict, user: str = AGENT_USER) -> tuple[str, str]:
    """Secret-looking options in command lines, unit files, loaded units and their EnvironmentFiles."""
    flagged = probe["flagged"]
    looked = (f"the {shown(probe['cmdlines'])} command lines of other accounts, {shown(probe.get('unitFiles', 0))} unit files, "
              f"{shown(probe.get('units', 0))} loaded units (through systemd) and {shown(probe.get('envFiles', 0))} environment "
              f"files {user} can read")
    if flagged:
        names = listed((shown(f) for f in flagged[:8]), "; ") + (f"; and {len(flagged) - 8} more" if len(flagged) > 8 else "")
        return "FAIL", (f"secret-looking settings {user} can read (names only): {names}. Move a command line's "
                        "secret to a file or the environment, or hide the process; move a unit's to "
                        "`LoadCredential=` or an EnvironmentFile only root can read (600)")
    if probe.get("unitsError"):
        return "WARN", f"none in {looked}; but `systemctl show` failed ({shown(probe['unitsError'])})"
    return "PASS", f"none in {looked}"
