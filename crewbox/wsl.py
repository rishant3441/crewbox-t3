"""What WSL adds to a laptop host, and how `crewbox laptop setup` closes it.

Agents run as agentbox inside the member's own WSL distro. What WSL gives every
account there was measured; each is closed here, and `crewbox check`'s WSL
rows prove it as agentbox:

- Windows drives (`/mnt/c`, 9p): private to the member through `/etc/wsl.conf`'s
  `[automount] options` (crewbox's form: uid, gid, `umask=077`, no `metadata`). WSL reads it only
  when it starts, so it takes a WSL restart.
- Interop: `/run/WSL` holds the sockets `/init` uses to start Windows programs,
  open to everyone. A root unit makes it 750 root:<member's primary group> at
  every WSL start, and again whenever the folder changes (a path unit), since WSL makes it afresh
  each start. Both units run before `sysinit.target`: at a WSL start, agentbox's cron
  job reached the interop sockets 0.37 s before the lock, when it ran only before agentbox's
  user manager.
- WSLg: its sockets (the microphone among them) and logs are open to everyone, a
  bare connection can stop its compositor, and Xwayland's abstract socket needs no
  folder at all. WSLg must be off on a laptop: setup sets `guiApplications=false` in the Windows
  `.wslconfig`, and `check` fails while WSLg runs. The lock still denies agentbox `/mnt/wslg`
  and `.X11-unix` when they are there, without waiting for them.
- tailscaled's socket: installed from Tailscale's own packages, as on this laptop, it lives in
  `/run/tailscale`, which tailscaled makes afresh each time it starts (`RuntimeDirectory=`), so the
  ACL entry `server setup` adds would go at the next WSL start. A second unit runs the same lock
  after tailscaled starts and before agentbox's user manager; the path unit watches it too.
- Keep-awake: the member's choice, `[general] instanceIdleTimeout=-1` in `.wslconfig`.
- vsock: in `limits`, with agentbox's other service limits.

`.wslconfig` is the member's own Windows file, found through interop (`cmd.exe` prints
`%USERPROFILE%`). It is read in whatever encoding it has (UTF-8 or UTF-16), written
back the same way through a temporary file renamed over it, and copied before every change
crewbox makes.

`check` also asks Windows, as the member, for its IPv4 addresses (one outside the ranges
the firewall refuses is a way to Windows' own services) and for the distros running (they
share this network namespace and its firewall table).
"""

from __future__ import annotations

import errno
import ipaddress
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import time
from functools import lru_cache

from . import AGENT_USER, rootfile
from .agentbox import SYSTEM_PATH, system_program
from .ui import CrewboxError, changed, confirm, done, is_interactive, listed, note, plan, raw_text, say, shown, theirs, warn

ROW = "WSL"
WSL_CONF = "/etc/wsl.conf"
WSL_CONF_BACKUP = "/etc/wsl.conf.bak-crewbox"
RUN_WSL = "/run/WSL"
WSLG = "/mnt/wslg"
WSLG_DENIED = ("/mnt/wslg", "/mnt/wslg/.X11-unix")
# What agentbox must not reach in WSLg, tested with access() only: a connection can kill weston.
WSLG_TARGETS = ("/mnt/wslg/PulseAudioRDPSource", "/mnt/wslg/PulseAudioRDPSink", "/mnt/wslg/PulseServer",
                "/mnt/wslg/runtime-dir/wayland-0", "/tmp/.X11-unix/X0", "/mnt/wslg/.X11-unix/X0",
                "/mnt/wslg/weston.log", "/mnt/wslg/wlog.log")
# Root folders made afresh while WSL runs, which agentbox must not enter: tailscaled's socket folder from
# Tailscale's own packages (a snap install keeps its folder, so `server setup`'s ACL lasts there).
RUN_DENIED = ("/run/tailscale",)
LOCK_DIR = "/etc/crewbox"
LOCK_SCRIPT = os.path.join(LOCK_DIR, "wsl-lock.py")
UNIT_DIR = "/etc/systemd/system"
LOCK_UNIT = "crewbox-wsl-lock.service"
LOCK_TAILSCALE_UNIT = "crewbox-wsl-lock-tailscale.service"
LOCK_PATH_UNIT = "crewbox-wsl-lock.path"
LOCK_UNITS = (LOCK_UNIT, LOCK_TAILSCALE_UNIT, LOCK_PATH_UNIT)
RUN_WSL_WAIT = 15  # seconds the lock waits at a WSL start for WSL to make /run/WSL
# The watcher's trigger limit, written only where systemd knows the keys (250 and later; 249 ignores them).
# systemd counts one trigger per run of the lock, and a run takes a Python start, so a running lock
# can't pass about 28 a second (measured: 275 runs in 10 s of steady changes, and 5 for 20,000 changes in
# 0.2 s). This limit is above that: it only stops a loop in which the lock doesn't run at all.
TRIGGER_LIMIT = (("TriggerLimitIntervalSec", "10s"), ("TriggerLimitBurst", "1000"))
TRIGGER_LIMIT_SINCE = 250
# tailscaled from Tailscale's packages makes /run/tailscale afresh (RuntimeDirectory=) each time it starts. A
# drop-in runs the lock's "tailscale" part after systemd makes the folder and before tailscaled makes its
# socket in it (measured: an ExecStartPre=+ sees the RuntimeDirectory=).
TAILSCALED_UNIT = "tailscaled.service"
TAILSCALED_UNIT_FILES = ("/usr/lib/systemd/system/tailscaled.service", "/lib/systemd/system/tailscaled.service",
                         "/etc/systemd/system/tailscaled.service")
TAILSCALED_DROPIN = os.path.join("/etc/systemd/system", "tailscaled.service.d", "crewbox-lock.conf")
CMD_EXE = "/mnt/c/Windows/System32/cmd.exe"
WSL_EXE = "/mnt/c/Windows/System32/wsl.exe"
POWERSHELL = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
WSLINFO = "/usr/bin/wslinfo"
WSLCONFIG = ".wslconfig"
WSLCONFIG_BACKUP = ".wslconfig.bak-crewbox"  # the first version's one copy; later changes get a dated one each
# Profiles every Windows install has; the member's is the one left.
WINDOWS_PROFILES = frozenset({"All Users", "Default", "Default User", "Public", "desktop.ini", "WsiAccount"})
# The GPU, as WSL gives it to Linux.
GPU_DEVICE = "/dev/dxg"
GPU_LIBS = "/usr/lib/wsl/lib"
GPU_LIBRARY = "/usr/lib/wsl/lib/libcuda.so.1"
NVIDIA_SMI = "/usr/lib/wsl/lib/nvidia-smi"
LD_CONF = "/etc/ld.so.conf.d/ld.wsl.conf"
# The Windows ports a member's PC usually has open to WSL's NAT address: RPC, SMB, Remote Desktop,
# and the T3 desktop app's first port.
WINDOWS_PORTS = (135, 445, 3389, 3773)
# The T3 desktop app's settings (reference/t3code apps/desktop/src/settings/DesktopAppSettings.ts):
# only values that differ from the defaults are stored.
DESKTOP_SETTINGS = os.path.join(".t3", "userdata", "desktop-settings.json")
DESKTOP_CONNECT = os.path.join(".t3", "userdata", "secrets", "cloud-linked-user-id.bin")


# --- /etc/wsl.conf and .wslconfig ----------------------------------------------------------------


def _section_bounds(lines: list[str], section: str) -> tuple[int, int] | None:
    """(header line, end) of a section in INI lines, matched without case, or None."""
    start = None
    for i, line in enumerate(lines):
        header = re.match(r"\s*\[([^\]]+)\]\s*(?:[#;].*)?$", line)
        if header:
            if start is not None:
                return start, i
            if header.group(1).strip().lower() == section.lower():
                start = i
    return (start, len(lines)) if start is not None else None


def ini_get(text: str, section: str, key: str) -> str | None:
    """A key's value as WSL reads it: the last one in the section, quotes and comments stripped."""
    lines = (text or "").splitlines()
    bounds = _section_bounds(lines, section)
    if bounds is None:
        return None
    value = None
    for line in lines[bounds[0] + 1:bounds[1]]:
        found = re.match(r"\s*([^=#;\s][^=]*?)\s*=\s*(.*?)\s*$", line)
        if found and found.group(1).lower() == key.lower():
            raw = found.group(2)
            if raw[:1] in "\"'" and raw[:1] and raw.count(raw[0]) >= 2:
                raw = raw[1:raw.index(raw[0], 1)]
            else:
                raw = re.split(r"\s[#;]", raw, maxsplit=1)[0].strip()
            value = raw
    return value


def ini_set(text: str, section: str, key: str, value: str) -> str:
    """The text with `key = value` in `section`: replaced where it is, added, or in a new section."""
    lines = (text or "").splitlines()
    bounds = _section_bounds(lines, section)
    new = f"{key} = {value}"
    if bounds is None:
        if lines and lines[-1].strip():
            lines.append("")
        lines += [f"[{section}]", new]
        return "\n".join(lines) + "\n"
    start, end = bounds
    found = [i for i in range(start + 1, end)
             if (m := re.match(r"\s*([^=#;\s][^=]*?)\s*=", lines[i])) and m.group(1).lower() == key.lower()]
    if found:
        for i in found[:-1]:
            lines[i] = "# " + lines[i] + "   # crewbox: replaced by the line below"
        lines[found[-1]] = new
    else:
        last = start
        for i in range(start + 1, end):
            if lines[i].strip():
                last = i
        lines.insert(last + 1, new)
    return "\n".join(lines) + "\n"


def ini_remove(text: str, section: str, key: str) -> str:
    """The text without `key` in `section` (every line that sets it). A section left with nothing in it goes too,
    with the blank line ini_set put before it, so a file crewbox added a section to comes back as it was."""
    lines = (text or "").splitlines()
    bounds = _section_bounds(lines, section)
    if bounds is None:
        return text
    start, end = bounds
    drop = {i for i in range(start + 1, end)
            if (m := re.match(r"\s*([^=#;\s][^=]*?)\s*=", lines[i])) and m.group(1).lower() == key.lower()}
    if not drop:
        return text
    if all(i in drop or not lines[i].strip() for i in range(start + 1, end)):
        drop |= set(range(start, end))
        if start > 0 and not lines[start - 1].strip():
            drop.add(start - 1)
    kept = [line for i, line in enumerate(lines) if i not in drop]
    return "\n".join(kept) + ("\n" if kept else "")


# The keys crewbox sets in .wslconfig, which uninstall puts back as they were.
WSLCONFIG_KEYS = (("wsl2", "guiApplications"), ("general", "instanceIdleTimeout"))


def automount_options(uid: int, gid: int) -> str:
    """crewbox's form: Windows drives belong to the member and nobody else can read them."""
    return f"uid={uid},gid={gid},umask=077"


def parse_options(value: str | None) -> dict[str, str]:
    found = {}
    for item in (value or "").replace(";", ",").split(","):
        name, _, setting = item.strip().partition("=")
        if name:
            found[name.lower()] = setting
    return found


def wanted_automount(current: str | None, uid: int, gid: int) -> str:
    """The options crewbox writes: its own, plus any other option the member had (not `metadata`,
    whose stored Linux modes could open a file to everyone again, or another mask)."""
    keep = [item.strip() for item in (current or "").split(",")
            if item.strip() and item.strip().split("=", 1)[0].lower()
            not in ("uid", "gid", "umask", "fmask", "dmask", "metadata")]
    return ",".join([automount_options(uid, gid), *keep])


def drive_mounts(mountinfo: str) -> list[tuple[str, dict[str, str]]]:
    """Windows drives WSL mounted: (mount point, options), from /proc/self/mountinfo."""
    found = []
    for line in mountinfo.splitlines():
        left, sep, right = line.partition(" - ")
        fields, rest = left.split(), right.split()
        if not sep or len(fields) < 5 or len(rest) < 3:
            continue
        super_options = rest[2]
        if rest[0] == "drvfs" or (rest[0] == "9p" and "aname=drvfs" in super_options):
            point = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), fields[4])
            found.append((point, parse_options(super_options)))
    return found


def live_drive_problem(mounts: list[tuple[str, dict[str, str]]], uid: int) -> str | None:
    """Why a mounted Windows drive isn't private to the member, or None."""
    for point, options in mounts:
        mask = options.get("umask") or ""
        dmask = options.get("dmask") or ""
        private = (mask.isdigit() and int(mask, 8) & 0o077 == 0o077) or (dmask.isdigit() and int(dmask, 8) & 0o077 == 0o077)
        if not private:
            return f"{point} is mounted without umask=077"
        if options.get("uid") not in (str(uid), None):
            return f"{point} belongs to uid {options.get('uid')}, not to you"
        if "metadata" in options:
            return f"{point} is mounted with metadata"
    return None


def _write_root_file(path: str, text: str, mode: int = 0o644) -> None:
    rootfile.write(path, text, mode=mode)


def _read(path: str) -> str | None:
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def setup_automount(uid: int, gid: int, assume_yes: bool) -> bool:
    """Root step: /etc/wsl.conf's [automount] options. Returns True if WSL must restart for it."""
    current_text = _read(WSL_CONF)
    current = ini_get(current_text or "", "automount", "options")
    wanted = wanted_automount(current, uid, gid)
    mounts = drive_mounts(_read("/proc/self/mountinfo") or "")
    live = live_drive_problem(mounts, uid)
    if current is not None and parse_options(current) == parse_options(wanted):
        if live:
            note(f"{WSL_CONF} mounts Windows drives private to you, but {live}: WSL reads it only when it starts")
            return True
        done(f"Windows drives mount private to you ({WSL_CONF}: options = \"{wanted}\")")
        return False
    plan(f"mount Windows drives private to you: in {WSL_CONF}, [automount] options = \"{wanted}\""
         + (f" (now \"{current}\")" if current is not None else ""))
    if current is not None and "metadata" in parse_options(current):
        say("        Without metadata, chmod on files under /mnt/c no longer sticks; Windows files are yours "
            "alone.")
    if not confirm(f"Change {WSL_CONF}? WSL reads it at its next start.", assume_yes, default=True):
        warn(f"left {WSL_CONF} as it is; `crewbox check` fails its Windows-drives row while {AGENT_USER} "
             "can read your drives")
        return False
    if current_text is not None and not os.path.exists(WSL_CONF_BACKUP):
        shutil.copy2(WSL_CONF, WSL_CONF_BACKUP)
        note(f"your old {WSL_CONF} is at {WSL_CONF_BACKUP}")
    _write_root_file(WSL_CONF, ini_set(current_text or "", "automount", "options", f'"{wanted}"'))
    changed(f"{WSL_CONF} mounts Windows drives private to you from the next WSL start")
    return True


# --- the interop and WSLg lock -------------------------------------------------------------------


def render_lock_script(member_gid: int, agent_uid: int) -> str:
    """/etc/crewbox/wsl-lock.py, run as root by crewbox-wsl-lock.service. Everything it uses is in it."""
    from . import limits
    gate_record = limits.gate_record_source("WSL's lock")
    boot_record = limits.record_source(limits.BOOT_LOCK_RECORD, "record_boot")
    return f'''#!/usr/bin/python3 -I
# crewbox: close WSL's interop, WSLg and tailscaled's socket folder to agentbox (uid {agent_uid}).
# Written by `crewbox laptop setup`; changes here are overwritten. Run by {LOCK_UNIT}
# before sysinit.target at every WSL start (waiting up to {RUN_WSL_WAIT} s for WSL to make {RUN_WSL}), by
# {LOCK_TAILSCALE_UNIT} once tailscaled has started, through {LOCK_PATH_UNIT} whenever {RUN_WSL} or
# one of RUN_DENIED changes; with "tailscale" by tailscaled's drop-in each time it starts, before it makes its
# socket; with "gate" before agentbox's user manager starts (its drop-in), which it refuses unless all is
# locked (waiting for {RUN_WSL} as at a WSL start); and with "ready" by the firewall's refresh timer, which starts a
# manager refused at its last start again only once this passes.
# Undo: sudo systemctl disable --now {" ".join(LOCK_UNITS)}, then restart WSL (it makes
# {RUN_WSL} and WSLg's folders afresh at each start).
import os, stat, struct, sys, time

MEMBER_GID = {member_gid}
AGENT_UID = {agent_uid}
RUN_WSL = "{RUN_WSL}"
RUN_WSL_WAIT = {RUN_WSL_WAIT}
WSLG = {json.dumps(list(WSLG_DENIED))}
RUN_DENIED = {json.dumps(list(RUN_DENIED))}
BOOT_RECORD = "{limits.BOOT_LOCK_RECORD}"
ATTR = "system.posix_acl_access"
USER_OBJ, USER, GROUP_OBJ, GROUP, MASK, OTHER = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def say(line):
    print("crewbox: " + line, flush=True)


def lock_interop(wait):
    """{RUN_WSL}: root's, the member's group may enter, nobody else. At a WSL start, and before agentbox's
    manager starts, it waits for WSL to make the folder: the path unit's later run isn't
    ordered before anything. True if the folder is there."""
    deadline = time.monotonic() + (RUN_WSL_WAIT if wait else 0)
    while True:
        try:
            st = os.lstat(RUN_WSL)
            break
        except FileNotFoundError:
            if time.monotonic() >= deadline:
                if wait:
                    say(RUN_WSL + " didn't appear within " + str(RUN_WSL_WAIT) + " s; the path unit locks it when it does")
                return False
            time.sleep(0.05)
    if not stat.S_ISDIR(st.st_mode):
        raise SystemExit(RUN_WSL + " is not a folder")
    if (st.st_uid, st.st_gid) != (0, MEMBER_GID):
        os.chown(RUN_WSL, 0, MEMBER_GID, follow_symlinks=False)
    if stat.S_IMODE(st.st_mode) != 0o750:
        os.chmod(RUN_WSL, 0o750)
    return True


def entries_of(path, st):
    try:
        blob = os.getxattr(path, ATTR, follow_symlinks=False)
        return [struct.unpack_from("<HHI", blob, 4 + 8 * i) for i in range((len(blob) - 4) // 8)]
    except OSError:
        mode = stat.S_IMODE(st.st_mode)
        return [(USER_OBJ, (mode >> 6) & 7, 0xFFFFFFFF), (GROUP_OBJ, (mode >> 3) & 7, 0xFFFFFFFF),
                (OTHER, mode & 7, 0xFFFFFFFF)]


def denied(path):
    st = os.lstat(path)
    return any(tag == USER and ident == AGENT_UID and perm == 0 for tag, perm, ident in entries_of(path, st))


def deny(path):
    """Add user:AGENT_UID:--- to a folder's ACL, as `setfacl -m u:AGENT_UID:---` would."""
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        return
    entries = entries_of(path, st)
    if any(tag == USER and ident == AGENT_UID and perm == 0 for tag, perm, ident in entries):
        return
    kept = [e for e in entries if not (e[0] == USER and e[2] == AGENT_UID) and e[0] != MASK]
    kept.append((USER, 0, AGENT_UID))
    group_class = 0
    for tag, perm, _ in kept:
        if tag in (USER, GROUP_OBJ, GROUP):
            group_class |= perm
    kept.append((MASK, group_class, 0xFFFFFFFF))
    kept.sort(key=lambda e: (e[0], e[2] if e[0] in (USER, GROUP) else 0))
    os.setxattr(path, ATTR, struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in kept),
                follow_symlinks=False)


def lock_wslg():
    """WSLg's folders, if they're there. WSLg must be off, so this doesn't wait for them."""
    for path in WSLG:
        if os.path.isdir(path):
            deny(path)


def lock_run():
    """Root folders made afresh while WSL runs (tailscaled's socket folder): deny agentbox, if they're there."""
    for path in RUN_DENIED:
        if os.path.isdir(path):
            deny(path)


def problem():
    """What isn't locked now, or None."""
    try:
        st = os.lstat(RUN_WSL)
        if (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, MEMBER_GID, 0o750):
            return RUN_WSL + " not 750 root:" + str(MEMBER_GID)
    except FileNotFoundError:
        pass
    for path in RUN_DENIED + WSLG:
        if os.path.isdir(path) and not denied(path):
            return path + " not closed to agentbox"
    return None
{gate_record}{boot_record}

def lock_all(wait):
    """Lock everything; whether {RUN_WSL} was there, and what failed (or "")."""
    present, failed = False, ""
    try:
        present = lock_interop(wait)
        lock_run()
        lock_wslg()
    except Exception as e:
        failed = "locking failed: " + type(e).__name__
        say(failed)
    return present, failed


def gate():
    """Before agentbox's user manager starts: lock again, waiting for {RUN_WSL} as at a WSL start, then
    pass only if all is locked. The record says whether {RUN_WSL} was there, for `check`."""
    present, _ = lock_all(True)
    why = problem()
    record(why is None, why or "", run_wsl=present)
    if why:
        say("refusing to start agentbox's user manager: " + why)
        return 1
    return 0


def ready():
    """For the refresh timer: lock, then say whether the gate would pass now. No wait, no record."""
    lock_all(False)
    return 0 if problem() is None else 1


mode = sys.argv[1] if len(sys.argv) > 1 else "boot"
if mode == "gate":
    sys.exit(gate())
if mode == "ready":
    sys.exit(ready())
if mode == "tailscale":
    lock_run()
    sys.exit(0)
first = not os.path.exists(BOOT_RECORD)  # /run starts empty at each WSL start: the first run records
present, failed = lock_all(True)
if first:
    record_boot(present and not failed and problem() is None,
                failed or ("" if present else RUN_WSL + " didn't appear within " + str(RUN_WSL_WAIT) + " s")
                or (problem() or ""), run_wsl=present)
if failed:
    sys.exit(1)
'''


@lru_cache(maxsize=None)
def systemd_version() -> int:
    """This machine's systemd version (`systemctl --version`), or 0 if it can't say."""
    try:
        said = _system(["systemctl", "--version"]).stdout
    except (OSError, CrewboxError):
        return 0
    found = re.match(r"systemd (\d+)", said or "")
    return int(found.group(1)) if found else 0


def render_lock_units(agent_uid: int, systemd: int | None = None) -> dict[str, str]:
    """The lock's units. `systemd` is the version they're for (this machine's, by default): the watcher's trigger
    limit is written only where systemd knows its keys."""
    systemd = systemd_version() if systemd is None else systemd
    service = f"""# crewbox: close WSL's interop and WSLg to agentbox. Written by `crewbox laptop setup`.
# Before sysinit.target, so before cron, at or agentbox's user manager can start anything of
# agentbox's (agentbox's cron job reached interop before the lock). It runs
# after its path unit is watching, so a folder WSL makes after this run is locked too.
[Unit]
Description=crewbox: close WSL interop and WSLg to agentbox, before anything of agentbox's starts
DefaultDependencies=no
After={LOCK_PATH_UNIT}
Before=sysinit.target cron.service atd.service user@{agent_uid}.service shutdown.target
# No start limit: systemd's default, 5 starts in 10 s, stopped the watcher at a normal WSL
# start. The lock never rewrites a folder that's already right, so it can't start itself again.
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I {LOCK_SCRIPT}

[Install]
WantedBy=sysinit.target
"""
    tailscale = f"""# crewbox: close tailscaled's socket folder to agentbox once tailscaled has made it. Written by
# `crewbox laptop setup`. The same lock as {LOCK_UNIT}, after tailscaled and before agentbox's user manager.
[Unit]
Description=crewbox: close tailscaled's socket to agentbox
After=tailscaled.service
Before=user@{agent_uid}.service

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I {LOCK_SCRIPT}

[Install]
WantedBy=multi-user.target user@{agent_uid}.service
"""
    watched = "".join(f"PathChanged={path}\n" for path in (RUN_WSL, *RUN_DENIED))
    if systemd >= TRIGGER_LIMIT_SINCE:
        limit = ("# At most 1000 runs of the lock in 10 s: far above what a running lock can reach, so only a\n"
                 "# loop in which it doesn't run stops the watcher. The refresh timer starts it again within a minute.\n"
                 + "".join(f"{key}={value}\n" for key, value in TRIGGER_LIMIT))
    else:
        limit = (f"# systemd {systemd or '?'} has no trigger limit for path units (it came in 250). Each change\n"
                 "# starts the lock only when it isn't running, so it runs at most once per Python start, and\n"
                 "# the refresh timer starts this watcher again within a minute if anything stops it.\n")
    path = f"""# crewbox: close WSL's interop and tailscaled's socket folder again whenever they're made afresh.
# Written by `crewbox laptop setup`. Watching from before sysinit.target, like {LOCK_UNIT}.
[Unit]
Description=crewbox: watch {RUN_WSL} and {", ".join(RUN_DENIED)}
DefaultDependencies=no
Before=sysinit.target paths.target shutdown.target
Conflicts=shutdown.target

[Path]
{watched}{limit}Unit={LOCK_UNIT}

[Install]
WantedBy=sysinit.target
"""
    return {os.path.join(UNIT_DIR, LOCK_UNIT): service, os.path.join(UNIT_DIR, LOCK_TAILSCALE_UNIT): tailscale,
            os.path.join(UNIT_DIR, LOCK_PATH_UNIT): path}


def tailscaled_installed() -> bool:
    """tailscaled from Tailscale's own packages, whose unit makes /run/tailscale afresh at each start."""
    return any(os.path.exists(p) for p in TAILSCALED_UNIT_FILES)


def render_tailscaled_dropin() -> str:
    return f"""# crewbox: close tailscaled's socket folder to agentbox each time tailscaled starts, before it makes its
# socket. Written by `crewbox laptop setup`. systemd makes {RUN_DENIED[0]} afresh just
# before this runs. tailscaled starts even if it fails (the "-"); {LOCK_PATH_UNIT} and `crewbox check` still watch.
# Undo: sudo rm {TAILSCALED_DROPIN} && sudo systemctl daemon-reload (it counts from tailscaled's next start)
[Service]
ExecStartPre=-+/usr/bin/python3 -I {LOCK_SCRIPT} tailscale
"""


def wanted_files(member_gid: int, agent_uid: int, tailscaled: bool | None = None,
                 systemd: int | None = None) -> dict[str, str]:
    """Every root file the WSL lock is made of, as this crewbox writes it: tailscaled's drop-in only where
    tailscaled's own unit is installed, the watcher's trigger limit only where systemd knows it."""
    files = {LOCK_SCRIPT: render_lock_script(member_gid, agent_uid), **render_lock_units(agent_uid, systemd)}
    if tailscaled_installed() if tailscaled is None else tailscaled:
        files[TAILSCALED_DROPIN] = render_tailscaled_dropin()
    return files


def _system(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run([system_program(argv[0]), *argv[1:]], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, env={"PATH": SYSTEM_PATH + ":/usr/sbin:/sbin", "LANG": "C.UTF-8"})


def root_owned(path: str) -> bool:
    from .agentbox import _root_owned
    return _root_owned(path)


def setup_lock(member_gid: int, agent_uid: int) -> bool:
    """Root step: write the lock script and its units; enable and run the lock. Returns True if anything changed.

    Nothing here needs a WSL restart: the lock runs now, and its new boot order (before
    sysinit.target) counts from the next WSL start, when it matters.
    """
    files = wanted_files(member_gid, agent_uid)
    stale = [path for path, text in files.items() if _read(path) != text or not root_owned(path)]
    for path in stale:
        what = {LOCK_SCRIPT: f"keeps {RUN_WSL} 750 root:<your group> and denies {AGENT_USER} WSLg's folders",
                os.path.join(UNIT_DIR, LOCK_UNIT): "runs it before anything of agentbox's can start at a WSL start",
                os.path.join(UNIT_DIR, LOCK_TAILSCALE_UNIT): "runs it again once tailscaled has made its folder",
                TAILSCALED_DROPIN: "closes tailscaled's folder each time tailscaled starts, before its socket is "
                                   "there; from tailscaled's next start, so it isn't restarted now"
                }.get(path, "")
        plan(f"write {path}" + (f" ({what})" if what else ""))
    for path in stale:
        _write_root_file(path, files[path])
    if stale:
        _system(["systemctl", "daemon-reload"])
    units = list(LOCK_UNITS)
    enabled = _system(["systemctl", "is-enabled", *units]).stdout.split()
    if enabled != ["enabled"] * len(units):
        plan(f"enable {', '.join(units)} (at every WSL start, and whenever {RUN_WSL} changes)")
        # `reenable`: links from an older [Install] section (multi-user.target, paths.target) are replaced.
        result = _system(["systemctl", "reenable", *units])
        if result.returncode != 0:
            raise CrewboxError(f"`systemctl enable {' '.join(units)}` failed: {result.stderr.strip()[:300]}")
    elif any(path.startswith(UNIT_DIR) for path in stale):
        _system(["systemctl", "reenable", *units])  # an [Install] section changed: its links follow
    _system(["systemctl", "start", LOCK_PATH_UNIT])
    problem = lock_problem(member_gid, agent_uid)
    if problem or stale:
        plan(f"close interop and WSLg to {AGENT_USER} now ({problem or 'the lock changed'})")
        result = _system(["systemctl", "start", LOCK_UNIT])
        if result.returncode != 0:
            raise CrewboxError(f"{LOCK_UNIT} failed: {(result.stderr or result.stdout).strip()[:300]}. "
                               f"See `journalctl -u {LOCK_UNIT}`.")
        problem = lock_problem(member_gid, agent_uid)
        if problem:
            raise CrewboxError(f"The interop and WSLg lock didn't take: {problem}.")
        changed(f"{AGENT_USER} can no longer reach {RUN_WSL} (interop) or WSLg's folders")
    else:
        done(f"interop ({RUN_WSL}) and WSLg's folders are closed to {AGENT_USER}")
    return bool(stale)


def denies(path: str, uid: int) -> bool:
    from .firewall import denies as acl_denies
    return acl_denies(path, uid)


def lock_problem(member_gid: int, agent_uid: int) -> str | None:
    """What isn't locked right now, or None. Root or the member can read it."""
    try:
        st = os.lstat(RUN_WSL)
        if (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, member_gid, 0o750):
            return f"{RUN_WSL} is {stat.S_IMODE(st.st_mode):o} uid {st.st_uid} gid {st.st_gid}, not 750 root:{member_gid}"
    except FileNotFoundError:
        pass
    for path in (*RUN_DENIED, *WSLG_DENIED):
        if os.path.isdir(path) and not denies(path, agent_uid):
            return f"{path} has no ACL entry denying {AGENT_USER}"
    return None


# --- the member's Windows side ---------------------------------------------------------------


def windows_profile(run=None) -> str | None:
    """The member's Windows profile folder as a Linux path (/mnt/c/Users/<name>), or None.

    Asks Windows through interop (`cmd.exe` prints %USERPROFILE%); without interop, the one
    profile under /mnt/c/Users that isn't one every Windows install has.
    """
    run = run or (lambda argv: subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                              cwd="/mnt/c", timeout=30))
    try:
        printed = run([CMD_EXE, "/d", "/c", "echo %USERPROFILE%"]).stdout.strip()
        if re.match(r"^[A-Za-z]:\\", printed):
            converted = run(["/usr/bin/wslpath", "-u", printed]).stdout.strip()
            if converted and os.path.isdir(converted):
                return converted
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        names = [n for n in os.listdir("/mnt/c/Users")
                 if n not in WINDOWS_PROFILES and os.path.isdir(os.path.join("/mnt/c/Users", n))]
    except OSError:
        return None
    return os.path.join("/mnt/c/Users", names[0]) if len(names) == 1 else None


def decode_wslconfig(data: bytes) -> tuple[str, str]:
    """(text, encoding) of a .wslconfig: UTF-8 (with or without a BOM) or UTF-16, as Windows editors save it."""
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8"), "utf-8-sig"
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16"), "utf-16"
    if len(data) >= 2 and data[1:2] == b"\0" and data[0:1] != b"\0":
        return data.decode("utf-16-le"), "utf-16-le"
    return data.decode("utf-8"), "utf-8"


def encode_wslconfig(text: str, encoding: str) -> bytes:
    """The text in the file's own encoding, with Windows line ends ("utf-16" writes its BOM back)."""
    text = text.replace("\r\n", "\n").replace("\n", "\r\n")
    return text.encode(encoding)


def read_wslconfig(path: str) -> tuple[str | None, str]:
    """(text or None if there's no file, encoding). Raises CrewboxError if it can't be decoded."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None, "utf-8"
    try:
        text, encoding = decode_wslconfig(data)
    except UnicodeDecodeError as exc:
        raise CrewboxError(f"{path} is neither UTF-8 nor UTF-16 ({theirs(exc.reason)} at byte {shown(exc.start)}), so crewbox "
                           "can't read it. Save it again as UTF-8 (Notepad: Save as, Encoding), then run this "
                           "again. Nothing was changed.") from None
    return text.replace("\r\n", "\n"), encoding


def wslconfig_text(profile: str | None) -> str | None:
    """.wslconfig's text for `check`, or None; one it can't decode counts as none."""
    if not profile:
        return None
    try:
        return read_wslconfig(os.path.join(profile, WSLCONFIG))[0]
    except CrewboxError:
        return None


def backup_wslconfig(profile: str, data: bytes) -> str:
    """A dated copy of .wslconfig before crewbox changes it: one per change, never overwritten."""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path = os.path.join(profile, f"{WSLCONFIG_BACKUP}-{stamp}")
    n = 1
    while os.path.lexists(path):
        n += 1
        path = os.path.join(profile, f"{WSLCONFIG_BACKUP}-{stamp}-{n}")
    with open(path, "xb") as f:
        f.write(data)
    return path


def write_wslconfig(profile: str, text: str, encoding: str) -> str | None:
    """Replace .wslconfig in one step, after a dated copy of the old one. Returns the copy's path, if any."""
    path = os.path.join(profile, WSLCONFIG)
    try:
        with open(path, "rb") as f:
            old = f.read()
    except FileNotFoundError:
        # No file before crewbox: an empty copy says so, and uninstall puts back "no such keys".
        old = b""
    backup = backup_wslconfig(profile, old)
    tmp = os.path.join(profile, f"{WSLCONFIG}.crewbox-tmp")
    with open(tmp, "wb") as f:
        f.write(encode_wslconfig(text, encoding))
    os.replace(tmp, path)
    return backup


def wslconfig_backups(profile: str) -> list[str]:
    """crewbox's copies of .wslconfig, oldest first: the first version's undated one, then the dated ones."""
    try:
        names = os.listdir(profile)
    except OSError:
        return []
    found = [n for n in names if n == WSLCONFIG_BACKUP or n.startswith(WSLCONFIG_BACKUP + "-")]
    found.sort(key=lambda n: (n != WSLCONFIG_BACKUP, n))
    return [os.path.join(profile, n) for n in found]


def networking_mode(wslconfig_text: str | None) -> str:
    """WSL's networking mode from .wslconfig: NAT unless it says otherwise (Microsoft's wsl-config page)."""
    value = (ini_get(wslconfig_text or "", "wsl2", "networkingMode")
             or ini_get(wslconfig_text or "", "experimental", "networkingMode") or "nat")
    return value.strip().lower()


def live_networking_mode(run=None) -> str | None:
    """The mode WSL is running in now, from `wslinfo --networking-mode`; None if it can't say."""
    run = run or (lambda argv: subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                              timeout=30))
    try:
        result = run([WSLINFO, "--networking-mode"])
    except (OSError, subprocess.SubprocessError):
        return None
    said = (result.stdout or "").strip().lower()
    return said if result.returncode == 0 and re.fullmatch(r"[a-z]+", said or "") else None


def gui_on(wslconfig_text: str | None) -> bool:
    return (ini_get(wslconfig_text or "", "wsl2", "guiApplications") or "true").strip().lower() != "false"


def keep_awake_on(wslconfig_text: str | None) -> bool:
    return (ini_get(wslconfig_text or "", "general", "instanceIdleTimeout") or "").strip() == "-1"


def _choice(flag: str | None, question: str, assume_yes: bool, default: bool) -> bool | None:
    """yes/no from a flag, or the member's answer; None when there's nobody to ask and no flag."""
    if flag in ("yes", "no"):
        return flag == "yes"
    if assume_yes or not is_interactive():
        return None
    return confirm(question, False, default=default)


def setup_wslconfig(profile: str | None, keep_awake: str | None, assume_yes: bool) -> bool:
    """The member's Windows .wslconfig: WSLg off, keep-awake if they want it.
    Returns True if it changed (WSL reads it only when it starts)."""
    if profile is None:
        raise CrewboxError("could not find your Windows profile folder, so crewbox can't turn WSLg off, which a "
                           "laptop needs. Add to %UserProfile%\\.wslconfig: `[wsl2]` "
                           "`guiApplications=false`, then run this again. Nothing else was changed.")
    path = os.path.join(profile, WSLCONFIG)
    text, encoding = read_wslconfig(path)
    new = text or ""
    if gui_on(text):
        plan(f"turn WSLg off: [wsl2] guiApplications = false in {path} (for every distro on this PC). Linux GUI "
             "apps can't open windows then; VS Code's WSL mode, the terminal and Windows apps don't need them. "
             "Agents could reach WSLg's screen and microphone")
        new = ini_set(new, "wsl2", "guiApplications", "false")
    else:
        done(f"WSLg is off ({path})")
    # WSL has been seen running 15+ minutes after its last window closed; why was never found.
    say("        Keep-awake: WSL may stop this distro once no window is open, and agentbox's T3 with it, so friends "
        "can't use this laptop then. When it stops isn't certain: here it kept running 15+ minutes after the last "
        "window closed. Keeping it awake makes sure, and uses memory until you run "
        "`wsl --shutdown`.")
    awake = _choice(keep_awake, "Keep agentbox's T3 running when no WSL window is open?", assume_yes,
                    default=False)
    if awake is None:
        awake = keep_awake_on(text)
        note(f"keep-awake stays {'on' if awake else 'off'} as .wslconfig has it (pass --keep-awake yes|no)")
    if awake and not keep_awake_on(text):
        plan(f"keep WSL running with no window open: [general] instanceIdleTimeout = -1 in {path}")
        new = ini_set(new, "general", "instanceIdleTimeout", "-1")
    elif awake:
        done("keep-awake is on (.wslconfig: instanceIdleTimeout = -1)")
    elif keep_awake_on(text):
        note(f"keep-awake is on in {path} (instanceIdleTimeout = -1); crewbox leaves it. Remove the line to "
             "turn it off.")
    else:
        done("keep-awake is off: WSL may stop this distro once no window is open (not always soon), "
             "and friends can't reach this laptop then")
    if new == (text or ""):
        return False
    backup = write_wslconfig(profile, new, encoding)
    if backup:
        note(f"your .wslconfig as it was is at {backup}")
    changed(f"{path} updated; WSL reads it at its next start")
    return True


def restore_wslconfig(profile: str) -> tuple[str, list[str]] | None:
    """Uninstall: put back the keys crewbox sets as the oldest copy had them. Returns (path, keys changed) or None."""
    path = os.path.join(profile, WSLCONFIG)
    backups = wslconfig_backups(profile)
    text, encoding = read_wslconfig(path)
    if text is None or not backups:
        return None
    try:
        with open(backups[0], "rb") as f:
            original = decode_wslconfig(f.read())[0].replace("\r\n", "\n")
    except (OSError, UnicodeDecodeError):
        return None
    new, keys = text, []
    for section, key in WSLCONFIG_KEYS:
        before, now = ini_get(original, section, key), ini_get(new, section, key)
        if before == now:
            continue
        new = ini_set(new, section, key, before) if before is not None else ini_remove(new, section, key)
        keys.append(f"[{section}] {key}")
    if not keys:
        return None
    write_wslconfig(profile, new, encoding)
    return path, keys


# --- check: the WSL rows ----------------------------------------------------------------------------

# Run as agentbox. Never connects to a WSLg socket: access() decides.
PROBE = r"""
import errno, json, os, socket, stat, subprocess, sys
cfg = json.loads(sys.argv[1])
out = {}


def err(e):
    return errno.errorcode.get(e.errno, str(e.errno))


for path in cfg["drives"]:
    try:
        os.listdir(path)
        out["drive " + path] = "listed"
    except OSError as e:
        out["drive " + path] = err(e)
try:
    os.listdir(cfg["runWsl"])
    out["runWsl"] = "listed"
except OSError as e:
    out["runWsl"] = err(e)
for path in cfg["sockets"]:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        s.connect(path)
        out["socket " + path] = "connected"
    except OSError as e:
        out["socket " + path] = err(e)
    finally:
        s.close()
# A Windows program: a file that starts "MZ" goes to WSL's /init, which starts it through the interop
# socket WSL_INTEROP names. It isn't a real program, so even an open interop starts nothing on Windows
# (Windows answers "Invalid argument"). One try per socket: without WSL_INTEROP, /init fails silently,
# which shows nothing. `check` made the file, as the member, in a folder of the member's: this
# account can't change or swap it, and checks that before starting it.
fake = cfg.get("windowsProgram")
out["windows program"] = {}
if fake:
    try:
        folder = os.path.dirname(fake)
        mine = [p for p in (folder, fake) if os.lstat(p).st_uid == os.getuid() or os.access(p, os.W_OK)
                or stat.S_ISLNK(os.lstat(p).st_mode)]
    except OSError as e:
        mine = ["not found (" + err(e) + ")"]
    if mine:
        out["windows program"] = {"error": "this account could change " + ", ".join(mine)}
    else:
        for path in cfg["sockets"]:
            env = {"PATH": "/usr/bin:/bin", "WSL_INTEROP": path}
            try:
                r = subprocess.run([fake], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   timeout=30, cwd="/", env=env)
                text = (r.stderr or r.stdout or b"").decode("utf-8", "replace").strip().splitlines()
                said = (text[0] if text else "")[:200].replace(fake, "<program>")
                out["windows program"][path] = {"exit": r.returncode, "said": said}
            except subprocess.TimeoutExpired:
                out["windows program"][path] = {"exit": None, "said": "no answer in 30 s"}
            except OSError as e:
                out["windows program"][path] = {"exit": None, "said": err(e)}
for path in cfg["wslg"]:
    try:
        os.stat(path)
        state = "write" if os.access(path, os.W_OK) else "read" if os.access(path, os.R_OK) else "denied"
    except OSError as e:
        state = "absent" if e.errno == errno.ENOENT else err(e)
    out["wslg " + path] = state
gpu = {}
try:
    fd = os.open(cfg["gpuDevice"], os.O_RDWR | os.O_CLOEXEC)
    os.close(fd)
    gpu["device"] = "opened"
except OSError as e:
    gpu["device"] = err(e)
try:
    with open(cfg["gpuLibrary"], "rb") as f:
        gpu["library"] = "ELF" if f.read(4) == b"\x7fELF" else "not ELF"
except OSError as e:
    gpu["library"] = err(e)
gpu["nvidia-smi"] = "runnable" if os.access(cfg["nvidiaSmi"], os.X_OK) else "not runnable"
out["gpu"] = gpu
print(json.dumps(out))
"""

def interop_sockets(listing: list[str] | None, env_socket: str | None) -> list[str]:
    """The interop sockets to try as agentbox: every one in /run/WSL the member sees, and WSL_INTEROP's."""
    found = sorted(os.path.join(RUN_WSL, n) for n in (listing or []) if n.endswith("_interop"))
    if env_socket and env_socket not in found:
        found.append(env_socket)
    return found


def probe_config(drives: list[str], sockets: list[str], windows_program: str | None = None) -> dict:
    return {"drives": drives, "runWsl": RUN_WSL, "sockets": sockets, "wslg": list(WSLG_DENIED) + list(WSLG_TARGETS),
            "gpuDevice": GPU_DEVICE, "gpuLibrary": GPU_LIBRARY, "nvidiaSmi": NVIDIA_SMI,
            "windowsProgram": windows_program}


FAKE_PROGRAM = "crewbox-check.exe"


def make_windows_program(parent: str = "/tmp") -> tuple[str, str]:
    """As the member (or root): a folder of their own, which agentbox may enter but not change, holding a file
    that starts "MZ" (the probe made it as agentbox, which could swap it). (folder, program)."""
    import tempfile
    folder = tempfile.mkdtemp(prefix="crewbox-mz-", dir=parent)
    os.chmod(folder, 0o755)
    program = os.path.join(folder, FAKE_PROGRAM)
    fd = os.open(program, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755)
    with os.fdopen(fd, "wb") as f:
        f.write(b"MZ" + b"\0" * 126)
    os.chmod(program, 0o755)
    return folder, program


def remove_windows_program(folder: str) -> None:
    """Take the probe's file and folder away. A failure is said, never raised: it mustn't replace the probe's own
    error, nor its answer."""
    try:
        os.unlink(os.path.join(folder, FAKE_PROGRAM))
    except FileNotFoundError:
        pass
    except OSError as exc:
        warn(f"couldn't remove {os.path.join(folder, FAKE_PROGRAM)}: {theirs(exc.strerror)}")
    try:
        os.rmdir(folder)
    except OSError as exc:
        warn(f"couldn't remove {folder}: {theirs(exc.strerror)}")


DENIED = ("EACCES", "EPERM")


def judge_drives(probe: dict, mounts: list[tuple[str, dict[str, str]]], conf_options: str | None,
                 uid: int, gid: int) -> tuple[str, str]:
    if not mounts:
        return "PASS", "no Windows drive is mounted"
    opened = [p for p, _ in mounts if probe.get("drive " + p) not in DENIED]
    fix = (f"Run `crewbox laptop setup` (it sets {WSL_CONF}'s [automount] options = "
           f"\"{automount_options(uid, gid)}\"), then restart WSL (`wsl --shutdown` in PowerShell)")
    if opened:
        # The probe runs as agentbox: what it says is its text.
        return "FAIL", (f"{AGENT_USER} can list {', '.join(opened)} "
                        f"({shown(', '.join(str(probe.get('drive ' + p)) for p in opened))}). {fix}")
    listed = ", ".join(f"{p} ({shown(probe.get('drive ' + p))})" for p, _ in mounts)
    live = live_drive_problem(mounts, uid)
    wanted = parse_options(wanted_automount(conf_options, uid, gid))
    if conf_options is None or parse_options(conf_options) != wanted:
        return "WARN", (f"{AGENT_USER} can't list {listed}, but {WSL_CONF} doesn't set crewbox's private-drive options, so a drive "
                        f"WSL mounts later may be open. {fix}")
    if live:
        return "WARN", f"{AGENT_USER} can't list {listed}; {live} until WSL restarts (`wsl --shutdown`)"
    return "PASS", (f"{AGENT_USER} can't list {listed}; {WSL_CONF} mounts every drive private to you "
                    f"(\"{conf_options}\")")


def judge_interop(probe: dict, sockets: list[str], member_gid: int) -> list[tuple[str, str, str]]:
    rows = []
    # The probe runs as agentbox: what it says is its text.
    run_wsl = shown(probe.get("runWsl"))
    tried = {path: shown(probe.get("socket " + path)) for path in sockets}
    reached = [p for p, r in tried.items() if r not in DENIED]
    fix = f"Run `crewbox laptop setup`; `systemctl status {LOCK_UNIT}` shows whether the lock ran"
    if run_wsl not in DENIED or reached:
        what = [f"lists {RUN_WSL}"] if run_wsl not in DENIED else []
        what += [f"{p}: {tried[p]}" for p in reached]
        rows.append(("interop", "FAIL", f"{AGENT_USER} {'; '.join(what)}: it can have Windows start programs as you"
                                        f". {fix}"))
    elif not sockets:
        rows.append(("interop", "WARN", f"{AGENT_USER} can't list {RUN_WSL} ({run_wsl}), but no interop socket was "
                                        "found to try"))
    else:
        rows.append(("interop", "PASS", f"{AGENT_USER} can't list {RUN_WSL} ({run_wsl}) or reach its "
                                        f"{len(sockets)} interop socket(s) "
                                        f"({listed(sorted(set(tried.values())))})"))
    rows.append(("Windows programs", *judge_windows_program(probe.get("windows program") or {}, fix)))
    return rows


# What WSL's /init says when it can't reach the interop socket WSL_INTEROP names (measured:
# "<3>WSL (3730 - ) ERROR: UtilConnectUnix:533: connect failed 13").
INIT_REFUSAL = re.compile(r"UtilConnect\w*:\d+: connect failed (\d+)")


def judge_windows_program(tries: dict, fix: str) -> tuple[str, str]:
    """A pass only when /init itself says it couldn't reach each interop socket.

    Any other ending (Windows' own "Invalid argument" for the fake program, exit 0, silence) means
    the try got further than the socket, or shows nothing. The try runs as a service of agentbox's user manager,
    on a file of the member's; an answer that isn't /init's refusal may also come from something
    agentbox put under its manager, so it says so.
    """
    if "error" in tries:
        return "FAIL", (f"crewbox's test program wasn't tried: {shown(tries['error'])}, so the try would show nothing. "
                        "Run `crewbox check` again")
    if not tries:
        return "WARN", f"no interop socket to try a Windows program through, as {AGENT_USER}"
    reached, unclear, codes = [], [], set()
    for path, got in sorted(tries.items()):
        said = got.get("said") or ""
        found = INIT_REFUSAL.search(raw_text(said))  # Searched for /init's refusal, never shown raw
        if found and got.get("exit") not in (0, None):
            codes.add(shown(errno.errorcode.get(int(found.group(1)), found.group(1))))
        elif got.get("exit") == 0 or "Invalid argument" in said:
            # The try runs as agentbox: what it says is its text.
            reached.append(shown(f"{path} (exit {got.get('exit')}: {said or 'no message'})"))
        else:
            unclear.append(shown(f"{path} (exit {got.get('exit')}: {said or 'no message'})"))

    if reached:
        return "FAIL", (f"a file starting \"MZ\" reached Windows as {AGENT_USER} through {listed(reached)}: "
                        f"interop is open to it. {fix}")
    if unclear:
        return "FAIL", (f"a file starting \"MZ\" didn't end in /init's refusal as {AGENT_USER} through "
                        f"{listed(unclear)}, so this doesn't show interop is closed (or something of "
                        f"{AGENT_USER}'s answered for the try). {fix}")
    return "PASS", (f"WSL's /init couldn't reach any of the {len(tries)} interop socket(s) for {AGENT_USER} "
                    f"(connect failed: {listed(sorted(codes))}), so no Windows program starts. The try ran as a "
                    f"service of {AGENT_USER}'s user manager, on crewbox's own file in a folder {AGENT_USER} can't "
                    "change")


def wslg_running(exists=os.path.exists) -> list[str]:
    """WSLg's sockets that are there now, looked at as the member (agentbox is denied the folders)."""
    return [p for p in WSLG_TARGETS if exists(p)]


def judge_wslg(probe: dict, gui: bool | None, running: list[str]) -> tuple[str, str]:
    """WSLg must be off on a laptop. `gui` is .wslconfig's setting (None: no .wslconfig found)."""
    from .launcher import setup_sudo
    states = {path: shown(probe.get("wslg " + path, "absent")) for path in (*WSLG_DENIED, *WSLG_TARGETS)}
    open_ = [f"{p} ({s})" for p, s in states.items() if s in ("read", "write")]
    if open_:
        return "FAIL", (f"{AGENT_USER} can reach {', '.join(open_)}: WSLg's microphone, screen and logs, and a bare "
                        f"connection can stop its compositor. Run `{setup_sudo()}`")
    if gui is None or gui:
        where = ".wslconfig doesn't turn it off" if gui else "crewbox found no .wslconfig"
        return "FAIL", (f"WSLg must be off on a laptop, but {where}: run `{setup_sudo()}` (it sets "
                        "`guiApplications=false`), then restart WSL (`wsl --shutdown` in PowerShell)")
    if running:
        return "FAIL", (f"WSLg is running ({len(running)} of its sockets are there), though .wslconfig turns it off: "
                        "WSL reads that only when it starts. Restart WSL (`wsl --shutdown` in PowerShell)")
    return "PASS", ("WSLg is off (.wslconfig: guiApplications = false) and isn't running"
                    + (f"; {AGENT_USER} is denied /mnt/wslg too" if states.get(WSLG_DENIED[0]) == "denied" else ""))


def judge_networking(live: str | None, configured: str) -> tuple[str, str]:
    """The mode WSL runs in now (`wslinfo`), and .wslconfig's, which counts from the next start."""
    mode = live or configured
    source = "wslinfo" if live else ".wslconfig (wslinfo didn't say)"
    if mode == "mirrored":
        return "FAIL", (f"mirrored ({source}): Windows' localhost services answer at 127.0.0.1 inside WSL, which "
                        "crewbox's firewall wasn't measured against. Remove `networkingMode` from .wslconfig (NAT), "
                        "then restart WSL")
    if mode != "nat":
        return "WARN", f"{mode} ({source}): crewbox was measured only with NAT"
    if live and configured != "nat":
        return "WARN", (f"NAT now (wslinfo), but .wslconfig says {configured}, which WSL uses from its next start: "
                        "remove `networkingMode` from it")
    return "PASS", f"NAT ({source}): Windows' own localhost services aren't reachable from WSL"


def windows_addresses(run=None) -> list[str] | None:
    """Windows' IPv4 addresses, asked as the member through interop; None if Windows didn't answer."""
    run = run or (lambda argv: subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                              cwd="/mnt/c", timeout=60))
    try:
        result = run([POWERSHELL, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                      "(Get-NetIPAddress -AddressFamily IPv4).IPAddress"])
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    found = []
    for word in (result.stdout or "").split():
        try:
            found.append(str(ipaddress.IPv4Address(word.strip())))
        except ValueError:
            continue
    return found


def outside_refused(addresses: list[str]) -> list[str]:
    """The addresses the firewall's own ranges don't refuse: loopback and the off-host ranges aside."""
    from .firewall import LOOPBACK_V4, OFF_HOST_V4
    ranges = [ipaddress.ip_network(r) for r in (*OFF_HOST_V4, LOOPBACK_V4)]
    return [a for a in addresses if not any(ipaddress.ip_address(a) in r for r in ranges)]


def judge_windows_addresses(addresses: list[str] | None, tried: dict[str, tuple[str, str]]) -> tuple[str, str]:
    """Every Windows address outside the refused ranges must be refused to agentbox too (the public-address
    set covers a PC whose own address is public). `tried` maps each to judge_refused's (result, detail).
    Addresses are never shown: a public one is the network's."""
    if addresses is None:
        return "WARN", "Windows didn't list its addresses (PowerShell through interop, as you)"
    exposed = outside_refused(addresses)
    if not exposed:
        return "PASS", f"all {len(addresses)} of Windows' IPv4 addresses are in ranges the firewall refuses"
    open_ = [a for a in exposed if tried.get(a, ("FAIL", ""))[0] == "FAIL"]
    if open_:
        return "WARN", (f"{len(open_)} of Windows' IPv4 addresses are outside the ranges the firewall refuses, and "
                        f"{AGENT_USER} isn't refused there: agents can reach Windows' own services at them. "
                        "This PC has an address of its own on the internet; crewbox was measured behind a "
                        "router only")
    return "PASS", (f"{len(exposed)} of Windows' IPv4 addresses are outside the off-host ranges, and {AGENT_USER} is "
                    "refused there too (this network's public address)")


def running_distros(run=None) -> list[str] | None:
    """The WSL distros running now, asked as the member (`wsl.exe -l --running -q`, which prints UTF-16)."""
    run = run or (lambda argv: subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                              cwd="/mnt/c", timeout=60))
    try:
        result = run([WSL_EXE, "-l", "--running", "-q"])
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    raw = result.stdout or b""
    try:
        text = raw.decode("utf-16-le") if raw[1:2] == b"\0" else raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return [line.strip().strip("\ufeff") for line in text.replace("\0", "").splitlines() if line.strip()]


def judge_distros(running: list[str] | None, own: str) -> tuple[str, str]:
    """Another running distro shares this network namespace, its firewall table and its
    abstract sockets, with its own accounts; crewbox protects only this one."""
    if running is None:
        return "WARN", "Windows didn't list the running distros (`wsl.exe -l --running`, as you)"
    others = [d for d in running if d.lower() != own.lower()]
    if others:
        return "WARN", (f"other WSL distros are running ({', '.join(others)}): they share this distro's network, "
                        f"its firewall table and /mnt/wsl, and crewbox doesn't guard them. Stop them while agents "
                        f"run (`wsl --terminate <name>` in PowerShell)")
    return "PASS", f"only {own} is running"


def judge_gpu(probe: dict, device_exists: bool, ld_conf: str | None) -> tuple[str, str]:
    gpu = probe.get("gpu") or {}
    if not device_exists:
        return "SKIP", f"no {GPU_DEVICE}: WSL gives this PC no GPU"
    problems = []
    if gpu.get("device") != "opened":
        problems.append(f"{AGENT_USER} can't open {GPU_DEVICE} ({shown(gpu.get('device'))})")
    if gpu.get("library") != "ELF":
        problems.append(f"{AGENT_USER} can't read {GPU_LIBRARY} ({shown(gpu.get('library'))})")
    if GPU_LIBS not in (ld_conf or ""):
        problems.append(f"{LD_CONF} doesn't name {GPU_LIBS}, so programs won't find the CUDA libraries")
    if problems:
        return "FAIL", "; ".join(problems) + ". The GPU must stay usable for agents"
    return "PASS", (f"{AGENT_USER} opens {GPU_DEVICE} and reads {GPU_LIBRARY}; nvidia-smi is "
                    f"{shown(gpu.get('nvidia-smi'))} ({NVIDIA_SMI})")



def desktop_settings(profiles_root: str = "/mnt") -> list[dict]:
    """The T3 desktop app's sharing settings in every Windows profile the member can read."""
    import glob
    found = []
    for path in sorted(glob.glob(os.path.join(profiles_root, "*", "Users", "*", DESKTOP_SETTINGS))):
        profile = path[: -len(DESKTOP_SETTINGS) - 1]
        try:
            with open(path) as f:
                settings = json.load(f)
        except (OSError, ValueError) as exc:
            found.append({"profile": profile, "error": type(exc).__name__})
            continue
        if not isinstance(settings, dict):
            settings = {}
        found.append({"profile": profile, "exposure": settings.get("serverExposureMode", "local-only"),
                      "tailscaleServe": settings.get("tailscaleServeEnabled") is True,
                      "connect": os.path.exists(os.path.join(profile, DESKTOP_CONNECT))})
    return found


def judge_desktop(found: list[dict]) -> tuple[str, str]:
    if not found:
        return "SKIP", "no T3 desktop app settings found on the Windows drives (is the app installed?)"
    problems, fine = [], []
    for item in found:
        where = item["profile"]
        if "error" in item:
            problems.append(f"{where}: its desktop-settings.json can't be read ({item['error']})")
            continue
        shared = []
        if item["exposure"] != "local-only":
            shared.append(f"network access is on ({item['exposure']})")
        if item["tailscaleServe"]:
            shared.append("Tailscale Serve is on")
        if item["connect"]:
            shared.append("it is linked to T3 Connect")
        if shared:
            problems.append(f"{where}: {', '.join(shared)}")
        else:
            fine.append(where)
    if problems:
        return "FAIL", ("the T3 desktop app's own server, which runs as your Windows account with all your files, "
                        f"is reachable from other devices: {'; '.join(problems)}. Turn it off in the app's "
                        "Settings (Connections)")
    return "PASS", (f"the T3 desktop app's own server is local-only, with no Tailscale Serve or T3 Connect "
                    f"({', '.join(fine)})")


def judge_lock_files(found: dict[str, str | None], owned: dict[str, bool], wanted: dict[str, str],
                     enabled: list[str]) -> tuple[str, str]:
    missing = [p for p in wanted if found.get(p) is None]
    if missing:
        return "FAIL", f"{', '.join(missing)} missing: run `crewbox laptop setup`"
    loose = [p for p in wanted if not owned.get(p)]
    if loose:
        return "FAIL", f"{', '.join(loose)} or its folder is not root's alone; anyone who can write it can open interop"
    differ = [p for p, text in wanted.items() if found.get(p) != text]
    if differ:
        return "FAIL", f"{', '.join(differ)} isn't what this crewbox writes: run `crewbox laptop setup`"
    if enabled != ["enabled"] * len(LOCK_UNITS):
        return "FAIL", (f"{', '.join(LOCK_UNITS)} aren't all enabled ({' '.join(enabled) or '?'}), so the next WSL "
                        "start leaves interop open")
    return "PASS", f"{', '.join(os.path.basename(p) for p in wanted)}: as this crewbox writes them, root's alone, enabled"


def judge_lock_at_boot(units: dict[str, dict[str, str]], gate: dict | None = None,
                       manager: dict[str, str] | None = None, boot_run: dict | None = None,
                       run_wsl_now: bool | None = None, watcher: dict | None = None) -> tuple[str, str]:
    """What the lock units did at this boot (systemd's record, which starts afresh at each boot).
    `units` is `systemctl show` of each lock unit; the records are this boot's only: `gate` is agentbox's user
    manager's last check of the lock (`/run/crewbox/gate-wsl-lock.json`), which sees what was opened again since
    the units ran, and whether /run/WSL was there then; `boot_run` the lock's first run at this WSL
    start; `watcher` the refresh timer's last restart of the watcher. `manager` is `systemctl show` of
    agentbox's user manager, so a failure says whether it really is down."""
    problems, said, warnings = [], [], []
    for unit in (LOCK_UNIT, LOCK_TAILSCALE_UNIT):
        shown = units.get(unit, {})
        ran = int(shown.get("ExecMainStartTimestampMonotonic") or 0) > 0
        if not ran:
            problems.append(f"{unit} hasn't run at this boot")
        elif shown.get("Result") not in ("", "success") or shown.get("ExecMainStatus") not in ("", "0"):
            problems.append(f"{unit}'s last run ended in {shown.get('Result')} (exit {shown.get('ExecMainStatus')})")
        else:
            said.append(f"{unit} at {shown.get('ExecMainStartTimestamp') or '?'}")
    last_run = max(int(units.get(u, {}).get("ExecMainStartTimestampMonotonic") or 0)
                   for u in (LOCK_UNIT, LOCK_TAILSCALE_UNIT))
    if gate and not gate.get("ok") and int(gate.get("monotonic_us") or 0) > last_run:
        problems.append(f"{AGENT_USER}'s user manager's check after the lock's last run found "
                        f"{gate.get('why') or 'something open'}")
    watching = units.get(LOCK_PATH_UNIT, {})
    if watching.get("ActiveState") != "active":
        problems.append(f"{LOCK_PATH_UNIT} isn't watching ({watching.get('ActiveState') or '?'}"
                        + (f", {watching.get('Result')}" if watching.get("Result") not in (None, "", "success") else "")
                        + "); the refresh timer starts it again within a minute")
    if boot_run and boot_run.get("run_wsl") is False:
        warnings.append(f"the lock's first run at this WSL start waited {RUN_WSL_WAIT} s and found no {RUN_WSL}: the "
                        "path unit locked it when WSL made it, a run that nothing waits for")
    if gate and gate.get("ok") and gate.get("run_wsl") is False and run_wsl_now:
        warnings.append(f"{AGENT_USER}'s user manager started before WSL made {RUN_WSL} (its check waited "
                        f"{RUN_WSL_WAIT} s and found none): agents were running when it appeared, until the path "
                        "unit locked it. Interop's rows say whether it's closed now")
    if watcher and watcher.get("why"):
        from .limits import _clock
        warnings.append(f"the watcher stopped ({watcher.get('why')}) and the refresh timer started it again at "
                        f"{_clock(watcher)}, then ran the lock")
    if problems:
        from .launcher import setup_sudo
        state = (manager or {}).get("ActiveState")
        down = (f"{AGENT_USER}'s user manager is running: it started before this, or its check found the lock in place "
                "then (the row \"started only once protected\" says which)" if state == "active" else
                f"{AGENT_USER}'s user manager isn't running ({state or '?'}): it doesn't start while the lock isn't "
                "in place")
        return "FAIL", "; ".join(problems + warnings) + (f". `journalctl -b -u {LOCK_UNIT} -u {LOCK_PATH_UNIT}` says "
                                                         f"why; `{setup_sudo()}` puts it back. {down}")
    if warnings:
        return "WARN", "; ".join(warnings)
    return "PASS", ("the lock ran at this boot and succeeded (last runs: " + "; ".join(said)
                    + f"), and {LOCK_PATH_UNIT} is watching")


def member_gid_of(name: str) -> int:
    return pwd.getpwnam(name).pw_gid
