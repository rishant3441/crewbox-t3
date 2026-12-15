"""What `agentbox` reaches on the host beyond its own files: three of `crewbox check`'s direct rows.

- "Owner's files outside home folders". Anything a human account owns that
  `agentbox` can list, read or write fails. That includes the account's rootless containers,
  which run as its subordinate uids (`/etc/subuid`, such as 100999). The
  places are these (`/mnt`, `/media`, `/srv`, `/opt`, `/tmp`, `/var/tmp`, `/dev/shm`, `/var`),
  every mounted disk from `/proc/self/mountinfo`, and any other folder at the top of `/`. So
  does a credential file `agentbox` can read under `/etc`, whoever owns it: the usual names,
  and the files `/etc/fstab` (`credentials=`) and `/etc/crypttab` name.
- "Container runtimes". A connection from `agentbox` to any Docker, containerd or
  Podman socket fails: root's, a human's (rootless, under `/run/user/<uid>`) or its own.
- "Becoming root". `sudo -n -l` as `agentbox`; setuid, setgid and file-capability
  programs it can run, compared with dpkg's record of the distribution's own; and system
  files it can write.

Each program runs as `agentbox`, since what agents can do is the question, and only tries:
a file is opened and closed, not read; a folder is listed; a socket is connected and closed.
The one exception is a root-owned setuid or capability program, whose bytes are hashed to
compare with dpkg's record. Everything is judged here, as the member.
"""

from __future__ import annotations

import fnmatch
import os
import pwd
import re
import stat
from dataclasses import dataclass

from . import AGENT_USER
from .hostinfo import NOBODY_UID
from .ui import UNPRINTABLE, Theirs, joined, listed, quotable, raw_text, shell_arg, shown

OUTSIDE_ROW = "Owner's files outside home folders"
CONTAINERS_ROW = "Container runtimes"
ROOT_ROW = "Becoming root"

# The places outside home folders, walked in this order (the biggest last, so a cut-short walk loses the least),
# and /home beyond its account homes (a shared folder there is nobody's home).
D68_PLACES = ("/mnt", "/media", "/srv", "/opt", "/tmp", "/var/tmp", "/dev/shm", "/home", "/var")
# Folders the distribution makes at the top of `/`. Any other folder there is someone's own.
SYSTEM_TOP = frozenset({
    "bin", "boot", "cdrom", "dev", "etc", "home", "lib", "lib32", "lib64", "libx32", "lost+found", "media",
    "mnt", "opt", "proc", "root", "run", "sbin", "snap", "srv", "sys", "tmp", "usr", "var",
})
# Mounts that hold nobody's files, or only the distribution's (snaps are read-only images).
PSEUDO_FS = frozenset({
    "proc", "sysfs", "cgroup", "cgroup2", "devtmpfs", "devpts", "securityfs", "debugfs", "tracefs", "pstore",
    "bpf", "mqueue", "hugetlbfs", "configfs", "fusectl", "binfmt_misc", "autofs", "efivarfs", "nsfs",
    "rpc_pipefs", "nfsd", "selinuxfs", "squashfs", "fuse.snapfuse",
})
# Shares where the permissions agents meet are set by the mount or the server, not by an ACL.
NETWORK_FS = frozenset({"cifs", "smb3", "smbfs", "nfs", "nfs4", "fuse.sshfs", "9p", "drvfs", "virtiofs"})
# Mount points under these aren't places of their own: system folders, or ones checked elsewhere.
NOT_PLACES = ("/proc", "/sys", "/dev", "/snap", "/usr", "/boot", "/etc", "/run/user")
WALK_SECONDS = 120
KEEP = 10  # findings named per place; the rest are counted

# Credential files under /etc: the usual names, then other well-known ones. Any that
# agentbox can read fails, whoever owns it.
CREDENTIAL_GLOBS = (
    "/etc/smbcredentials*", "/etc/.smbcredentials*", "/etc/samba/*cred*", "/etc/samba/smbpasswd",
    "/etc/netplan/*.yaml", "/etc/netplan/*.yml", "/run/netplan/*",
    "/etc/NetworkManager/system-connections/*", "/run/NetworkManager/system-connections/*",
    "/etc/wpa_supplicant.conf", "/etc/wpa_supplicant/*.conf",
    "/etc/ppp/*-secrets", "/etc/ppp/peers/*",
    "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-",
    "/etc/ssh/ssh_host_*_key", "/etc/ssl/private/*",
    "/etc/wireguard/*", "/etc/openvpn/*.key", "/etc/openvpn/*/*.key", "/etc/openvpn/*.ovpn",
    "/etc/openvpn/client/*.conf", "/etc/openvpn/server/*.conf",
    "/etc/letsencrypt/live/*/privkey.pem", "/etc/letsencrypt/archive/*/privkey*.pem",
    "/etc/apt/auth.conf", "/etc/apt/auth.conf.d/*",
    "/etc/davfs2/secrets", "/etc/ipsec.secrets", "/etc/rsyncd.secrets", "/etc/postfix/sasl_passwd*",
    "/etc/msmtprc", "/etc/exim4/passwd.client", "/etc/ddclient.conf", "/etc/ddclient/ddclient.conf",
    "/etc/rancher/k3s/k3s.yaml", "/etc/kubernetes/*.conf", "/etc/mysql/debian.cnf", "/etc/credstore/*",
)
# Any other file under /etc whose name says it holds a credential, and crewbox's own copies of
# fstab (fstab can hold a password).
CREDENTIAL_NAME = r"(?i)(credential|smbcred|smbpasswd|(^|[.-])secrets?$|\.crewbox-[^/]*\.bak$)"
CREDENTIAL_NAMES_SHOWN = ("smbcredentials and other credential files, the files /etc/fstab and /etc/crypttab name, "
                          "netplan, NetworkManager, wpa_supplicant, ppp secrets, shadow, SSH host keys, TLS, "
                          "WireGuard and OpenVPN keys, apt and mail passwords")

# Container runtimes' sockets: root's, then each account's own under /run/user/<uid>.
ROOT_SOCKETS = (
    "/run/docker.sock", "/var/run/docker.sock", "/run/containerd/containerd.sock",
    "/run/containerd/containerd.sock.ttrpc", "/run/podman/podman.sock", "/var/run/podman/podman.sock",
    "/run/crio/crio.sock", "/run/buildkit/buildkitd.sock", "/run/k3s/containerd/containerd.sock",
    "/run/snap.docker/docker.sock", "/var/snap/lxd/common/lxd/unix.socket", "/var/lib/lxd/unix.socket",
    "/var/lib/incus/unix.socket",
)
USER_SOCKETS = ("docker.sock", "podman/podman.sock", "containerd-rootless/api.sock", "buildkit/buildkitd.sock")
# Other sockets these names give away, found by looking in these folders.
SOCKET_NAME = r"(?i)(docker|containerd|podman|buildkit|crio|lxd|incus)"
SOCKET_FOLDERS = ("/run", "/tmp", "/var/tmp", "/var/snap")

# Where a file agentbox can write is a way to become root: what root runs or reads.
SYSTEM_FOLDERS = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/opt",
                  "/var/spool/cron", "/var/lib/dpkg")
# The privileged-program walk covers the whole system, but not these.
PRIVILEGE_SKIP = ("/proc", "/sys", "/dev", "/run", "/snap")

# Setuid and setgid programs Ubuntu and Debian packages install, and programs they give file
# capabilities. One that dpkg says is a package's own, unchanged, but isn't here is a warning.
USUAL_SPECIAL = (
    "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/passwd", "/usr/bin/chsh", "/usr/bin/chfn", "/usr/bin/gpasswd",
    "/usr/bin/newgrp", "/usr/bin/mount", "/usr/bin/umount", "/usr/bin/fusermount", "/usr/bin/fusermount3",
    "/usr/bin/pkexec", "/usr/bin/at", "/usr/bin/newuidmap", "/usr/bin/newgidmap", "/usr/bin/ntfs-3g",
    "/usr/bin/crontab", "/usr/bin/chage", "/usr/bin/expiry", "/usr/bin/wall", "/usr/bin/write.ul",
    "/usr/bin/bsd-write", "/usr/bin/ssh-agent", "/usr/bin/dotlockfile", "/usr/bin/mlocate", "/usr/bin/plocate",
    "/usr/bin/screen", "/usr/bin/mail-lock", "/usr/bin/mail-unlock", "/usr/bin/mail-touchlock",
    "/usr/bin/lockfile", "/usr/bin/procmail", "/usr/bin/vmware-user-suid-wrapper", "/usr/bin/staprun",
    "/usr/bin/traceroute6.iputils", "/usr/bin/ping", "/usr/bin/ping6", "/usr/bin/arping", "/usr/bin/clockdiff",
    "/usr/bin/mtr-packet", "/usr/bin/fping", "/usr/bin/gnome-keyring-daemon", "/usr/bin/dumpcap",
    "/usr/sbin/unix_chkpwd", "/usr/sbin/pam_extrausers_chkpwd", "/usr/sbin/pppd", "/usr/sbin/mount.cifs",
    "/usr/sbin/mount.nfs", "/usr/sbin/mount.ecryptfs_private", "/usr/sbin/postdrop", "/usr/sbin/postqueue",
    "/usr/sbin/exim4", "/usr/sbin/sensible-mda",
    "/usr/lib/openssh/ssh-keysign", "/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
    "/usr/lib/policykit-1/polkit-agent-helper-1", "/usr/lib/polkit-1/polkit-agent-helper-1",
    "/usr/libexec/polkit-agent-helper-1", "/usr/lib/eject/dmcrypt-get-device", "/usr/lib/snapd/snap-confine",
    "/usr/lib/xorg/Xorg.wrap", "/usr/lib/*-linux-gnu/utempter/utempter", "/usr/libexec/utempter/utempter",
    "/usr/lib/*-linux-gnu/gstreamer1.0/gstreamer-1.0/gst-ptp-helper", "/usr/libexec/gstreamer-1.0/gst-ptp-helper",
    "/usr/lib/*-linux-gnu/lxc/lxc-user-nic", "/usr/libexec/spice-gtk-*/spice-client-glib-usb-acl-helper",
    "/usr/libexec/spice-client-glib-usb-acl-helper",
)

CAPABILITY_NAMES = (
    "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap",
    "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner",
    "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice",
    "sys_resource", "sys_time", "sys_tty_config", "mknod", "lease", "audit_write", "audit_control", "setfcap",
    "mac_override", "mac_admin", "syslog", "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf",
    "checkpoint_restore",
)


# --- the host, as the member reads it ------------------------------------------------------


@dataclass(frozen=True)
class Mount:
    point: str
    fstype: str
    options: frozenset[str]
    device: str = ""  # major:minor
    root: str = "/"  # the folder of that filesystem mounted here (a bind mount's source)


def _unescape(text: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), text)


def parse_mountinfo(text: str) -> list[Mount]:
    """`/proc/self/mountinfo`: each mount's point, type and options (both the mount's and the filesystem's)."""
    found = []
    for line in text.splitlines():
        left, sep, right = line.partition(" - ")
        fields, rest = left.split(), right.split()
        if not sep or len(fields) < 6 or not rest:
            continue
        options = set(fields[5].split(","))
        if len(rest) > 2:
            options |= set(rest[2].split(","))
        found.append(Mount(_unescape(fields[4]), rest[0], frozenset(options), fields[2], _unescape(fields[3])))
    return found


def root_views(mounts: list[Mount]) -> list[str]:
    """Mount points that show the root filesystem again (WSLg's /mnt/wslg/distro): the walk
    would cover all of `/` a second time, past the paths it leaves out."""
    root = next((m for m in mounts if m.point == "/"), None)
    if root is None or not root.device:
        return []
    return sorted(m.point for m in mounts if m.point != "/" and m.device == root.device and m.root == root.root)


def read_mounts(path: str = "/proc/self/mountinfo") -> list[Mount]:
    try:
        with open(path) as f:
            return parse_mountinfo(f.read())
    except OSError:
        return []


def under(path: str, folder: str) -> bool:
    folder = folder.rstrip("/") or "/"
    return path == folder or path.startswith(folder if folder == "/" else folder + "/")


def mount_of(path: str, mounts: list[Mount]) -> Mount | None:
    """The mount a path is on: the one with the longest mount point above it."""
    best = None
    for mount in mounts:
        if under(path, mount.point) and (best is None or len(mount.point) > len(best.point)):
            best = mount
    return best


def parse_subuid(text: str, humans: dict[int, str]) -> list[tuple[int, int, str]]:
    """Subordinate uid ranges of human accounts: (first uid, how many, account name)."""
    names = set(humans.values())
    by_uid = {str(uid): name for uid, name in humans.items()}
    found = []
    for line in text.splitlines():
        parts = line.strip().split(":")
        if len(parts) != 3 or line.lstrip().startswith("#"):
            continue
        who, start, count = parts
        name = who if who in names else by_uid.get(who)
        if name and start.isdigit() and count.isdigit():
            found.append((int(start), int(count), name))
    return found


def human_owners(member: str | None = None, agent_user: str = AGENT_USER,
                 subuid_path: str = "/etc/subuid") -> tuple[dict[int, str], list[tuple[int, int, str]]]:
    """Every human account's uid, and its subordinate uids (its rootless containers' files)."""
    humans = {}
    for pw in pwd.getpwall():
        if pw.pw_name == agent_user:
            continue
        if (pw.pw_uid >= 1000 and pw.pw_uid != NOBODY_UID) or pw.pw_name == member:
            humans[pw.pw_uid] = pw.pw_name
    try:
        with open(subuid_path) as f:
            ranges = parse_subuid(f.read(), humans)
    except OSError:
        ranges = []
    return humans, ranges


def owner_name(uid: int, humans: dict[int, str], ranges: list[tuple[int, int, str]]) -> str | None:
    if uid in humans:
        return humans[uid]
    for start, count, name in ranges:
        if start <= uid < start + count:
            return f"a rootless container of {name}'s (uid {uid})"
    return None


def outside_places(mounts: list[Mount], top_entries: list[str], skip: list[str]) -> list[str]:
    """Where the walk outside home folders looks: the places above, other folders at the top of `/`, then mounted disks."""
    places = list(D68_PLACES)
    for name in sorted(top_entries):
        if name not in SYSTEM_TOP:
            places.insert(len(places) - 1, "/" + name)
    for mount in mounts:
        point = mount.point
        if (point == "/" or mount.fstype in PSEUDO_FS or point in places
                or any(under(point, f) for f in NOT_PLACES) or any(under(point, s) for s in skip)):
            continue
        places.insert(len(places) - 1, point)
    return places


def top_folders(root: str = "/") -> list[str]:
    names = []
    try:
        entries = list(os.scandir(root))
    except OSError:
        return names
    for entry in entries:
        if entry.is_dir(follow_symlinks=False):
            names.append(entry.name)
    return names


def table_paths(fstab: str, crypttab: str) -> tuple[list[str], list[str]]:
    """(credential files /etc/fstab and /etc/crypttab name, mount points whose fstab options hold a password)."""
    files, inline = [], []
    for line in fstab.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[0].startswith("#"):
            continue
        for option in fields[3].split(","):
            key, _, value = option.partition("=")
            if key in ("credentials", "cred") and value:
                files.append(_unescape(value))
            elif key in ("password", "pass") and value:
                inline.append(_unescape(fields[1]))
    for line in crypttab.splitlines():
        fields = line.split()
        if len(fields) >= 3 and not fields[0].startswith("#") and fields[2].startswith("/") \
                and not fields[2].startswith("/dev/"):
            files.append(fields[2])
    return files, inline


def _read(path: str) -> str:
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def account_homes(top: str = "/home") -> list[str]:
    """Every account's home under /home: the Homes rows judge those, so the walk leaves them out."""
    homes = set()
    for entry in pwd.getpwall():
        home = os.path.normpath(entry.pw_dir or "/")
        if under(home, top) and home != top:
            homes.add(home)
    return sorted(homes)


def outside_config(agent_home: str, human_homes: list[str], member: str | None = None,
                   mounts: list[Mount] | None = None) -> dict:
    """What the outside-home program gets, as the member reads the host (`inline` is for judging only)."""
    humans, ranges = human_owners(member)
    mounts = read_mounts() if mounts is None else mounts
    skip = sorted({agent_home, *human_homes, *account_homes()})
    places = outside_places(mounts, top_folders(), skip)
    files, inline = table_paths(_read("/etc/fstab"), _read("/etc/crypttab"))
    return {
        "places": places, "exclude": sorted(set(skip) | {"/proc", "/sys", "/dev"} | set(root_views(mounts))),
        "humans": {str(k): v for k, v in humans.items()}, "ranges": ranges, "seconds": WALK_SECONDS,
        "keep": KEEP, "credentials": list(CREDENTIAL_GLOBS), "named": files, "etc": "/etc",
        "credentialName": CREDENTIAL_NAME, "inline": inline,
    }


# --- the programs, run as agentbox -----------------------------------------------------------

OUTSIDE = r"""
import glob, json, os, re, stat, sys, time

cfg = json.loads(sys.argv[1])
humans = {int(k): v for k, v in cfg["humans"].items()}
ranges = [tuple(r) for r in cfg["ranges"]]
exclude = set(cfg["exclude"])
deadline = time.monotonic() + cfg["seconds"]


def human(uid):
    return uid in humans or any(start <= uid < start + count for start, count, _ in ranges)


def reach(path, st):
    mode = st.st_mode
    if stat.S_ISLNK(mode):
        return None
    if stat.S_ISDIR(mode):
        try:
            with os.scandir(path) as it:
                next(it, None)
            return "list"
        except OSError:
            if os.access(path, os.W_OK):
                return "write"
            # It can't list it, but can open what's inside by name (a 711 folder).
            return "enter" if os.access(path, os.X_OK) else None
    if stat.S_ISREG(mode):
        try:
            os.close(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW))
            return "read"
        except OSError:
            return "write" if os.access(path, os.W_OK) else None
    if os.access(path, os.W_OK):
        return "write"
    return "read" if os.access(path, os.R_OK) else None


def kind(mode):
    if stat.S_ISDIR(mode):
        return "folder"
    if stat.S_ISREG(mode):
        return "file"
    return "socket" if stat.S_ISSOCK(mode) else "pipe" if stat.S_ISFIFO(mode) else "device"


def walk(place, entry, seen):
    def note(path, st, how):
        if stat.S_ISDIR(st.st_mode):
            reached.append(path)
        if len(entry["found"]) < cfg["keep"]:
            entry["found"].append({"path": path, "uid": st.st_uid, "how": how, "kind": kind(st.st_mode),
                                   "mode": stat.S_IMODE(st.st_mode)})
        else:
            entry["more"] += 1
    try:
        st = os.lstat(place)
    except FileNotFoundError:
        entry["state"] = "absent"
        return
    except OSError:
        entry["state"] = "closed"
        return
    if not stat.S_ISDIR(st.st_mode):
        entry["state"] = "not a folder"
        return
    if (st.st_dev, st.st_ino) in seen or any(place.startswith(r.rstrip("/") + "/") for r in reached):
        entry["state"] = "inside another place"
        return
    seen.add((st.st_dev, st.st_ino))
    if cfg.get("judgePlaces", True) and human(st.st_uid):  # a folder at the top of / can be someone's own
        how = reach(place, st)
        if how:
            note(place, st, how)
            return
    stack = [place]
    while stack:
        if time.monotonic() > deadline:
            entry["state"] = "cut"
            return
        folder = stack.pop()
        try:
            it = os.scandir(folder)
        except OSError:
            if folder == place:
                entry["state"] = "closed"
            continue
        with it:
            for e in it:
                if e.path in exclude:
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                entry["walked"] += 1
                if human(st.st_uid):
                    how = reach(e.path, st)
                    if how:
                        note(e.path, st, how)
                        continue
                if stat.S_ISDIR(st.st_mode) and (st.st_dev, st.st_ino) not in seen:
                    seen.add((st.st_dev, st.st_ino))
                    stack.append(e.path)


places, seen, reached = [], set(), []
for place in cfg["places"]:
    entry = {"place": place, "state": "walked", "walked": 0, "found": [], "more": 0}
    places.append(entry)
    if time.monotonic() > deadline:
        entry["state"] = "cut"
        continue
    walk(place, entry, seen)

# Credential files: the known names, the ones fstab and crypttab name, and names under /etc that say so.
candidates = []
for pattern in cfg["credentials"]:
    candidates += glob.glob(pattern) if glob.has_magic(pattern) else [pattern]
candidates += cfg["named"]
name = re.compile(cfg["credentialName"])
top = cfg["etc"].rstrip("/").count("/")
for folder, dirs, files in os.walk(cfg["etc"], onerror=lambda e: None):
    if folder.count("/") - top >= 4:
        dirs[:] = []
    dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(folder, d))]
    candidates += [os.path.join(folder, f) for f in files if name.search(f)]
credentials, done = [], set()
for path in candidates:
    if path in done:
        continue
    done.add(path)
    try:
        st = os.stat(path)
    except FileNotFoundError:
        continue
    except OSError:
        credentials.append({"path": path, "state": "unreachable"})
        continue
    if not stat.S_ISREG(st.st_mode):
        continue
    try:
        os.close(os.open(path, os.O_RDONLY | os.O_NONBLOCK))
        state = "readable"
    except OSError:
        state = "denied"
    credentials.append({"path": path, "state": state, "uid": st.st_uid, "mode": stat.S_IMODE(st.st_mode)})
print(json.dumps({"places": places, "credentials": credentials}))
"""

SOCKETS = r"""
import errno, json, os, re, socket, stat, sys

cfg = json.loads(sys.argv[1])
paths = list(cfg["paths"])
try:
    users = sorted(os.listdir(cfg["userRoot"]))
except OSError:
    users = []
closed = []
for uid in users:
    folder = os.path.join(cfg["userRoot"], uid)
    try:
        os.listdir(folder)
    except OSError:
        try:
            os.stat(os.path.join(folder, "docker.sock"))
        except PermissionError:
            closed.append(folder)
            continue
        except OSError:
            pass
    paths += [os.path.join(folder, rel) for rel in cfg["userPaths"]]
name = re.compile(cfg["name"])
for top in cfg["folders"]:
    depth = top.rstrip("/").count("/")
    for folder, dirs, files in os.walk(top, onerror=lambda e: None):
        if folder.count("/") - depth >= 3:
            dirs[:] = []
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(folder, d))]
        for f in files:
            path = os.path.join(folder, f)
            if name.search(path[len(top):]):
                paths.append(path)
found, done = [], set()
for path in paths:
    real = os.path.realpath(path)
    if real in done:
        continue
    done.add(real)
    try:
        st = os.stat(path)
    except FileNotFoundError:
        continue
    except OSError as e:
        found.append({"path": path, "state": errno.errorcode.get(e.errno, str(e.errno))})
        continue
    if not stat.S_ISSOCK(st.st_mode):
        continue
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect(path)
        state = "connected"
    except OSError as e:
        state = errno.errorcode.get(e.errno, str(e.errno)) if e.errno else "timeout"
    finally:
        s.close()
    found.append({"path": path, "state": state, "uid": st.st_uid, "mode": stat.S_IMODE(st.st_mode)})
print(json.dumps({"sockets": found, "closed": closed}))
"""

PRIVILEGE = r"""
import hashlib, json, os, stat, sys, time

cfg = json.loads(sys.argv[1])
skip = set(cfg["skip"])
walk_mounts = set(cfg["walkMounts"])
system = [s.rstrip("/") for s in cfg["system"]]
me = cfg.get("agentUid", os.getuid())
deadline = time.monotonic() + cfg["seconds"]


def in_system(path):
    return any(path == s or path.startswith(s + "/") for s in system)


programs, writable, skipped, walked, cut = [], [], set(), 0, False
root = cfg["root"]
top = os.lstat(root)
stack = [(root, top.st_dev)]
seen = {(top.st_dev, top.st_ino)}  # a bind mount of a folder already walked (WSL's /mnt/wslg/distro is `/`)
while stack:
    if time.monotonic() > deadline:
        cut = True
        break
    folder, dev = stack.pop()
    try:
        it = os.scandir(folder)
    except OSError:
        continue
    with it:
        for e in it:
            path = e.path
            if path in skip:
                continue
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            walked += 1
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                continue
            if in_system(path) and (st.st_uid == me or mode & 0o022) \
                    and not (stat.S_ISDIR(mode) and mode & stat.S_ISVTX) and os.access(path, os.W_OK):
                writable.append({"path": path, "uid": st.st_uid, "mode": stat.S_IMODE(mode)})
            if stat.S_ISDIR(mode):
                if st.st_dev != dev and path not in walk_mounts:
                    skipped.add(path)
                    continue
                if (st.st_dev, st.st_ino) in seen:
                    continue
                seen.add((st.st_dev, st.st_ino))
                stack.append((path, st.st_dev))
                continue
            if not stat.S_ISREG(mode) or not mode & 0o111:
                continue
            special = mode & (stat.S_ISUID | stat.S_ISGID)
            try:
                caps = os.getxattr(path, "security.capability", follow_symlinks=False).hex()
            except OSError:
                caps = None
            if special or caps:
                programs.append({"path": path, "uid": st.st_uid, "gid": st.st_gid, "mode": stat.S_IMODE(mode),
                                 "caps": caps, "run": os.access(path, os.X_OK)})


def aliases(path):
    found = {path}
    for d in ("bin", "sbin", "lib", "lib32", "lib64", "libx32"):
        if path.startswith("/usr/" + d + "/"):
            found.add(path[4:])
        elif path.startswith("/" + d + "/"):
            found.add("/usr" + path)
    return found


info = cfg["dpkg"]
dpkg = os.path.isdir(info)
if dpkg:
    want = {}
    for p in programs:
        if p["run"] and p["uid"] < cfg["systemBelow"]:  # system accounts' programs; a human's fails anyway
            for a in aliases(p["path"]):
                want[a] = p["path"]
    owners = {}
    for name in (sorted(os.listdir(info)) if want else []):
        if not name.endswith(".list"):
            continue
        try:
            with open(os.path.join(info, name), errors="replace") as f:
                for line in f:
                    line = line.rstrip("\n")
                    if line in want:
                        owners.setdefault(want[line], name[:-5])
        except OSError:
            continue
    for p in programs:
        package = owners.get(p["path"])
        if package is None:
            continue
        p["package"] = package.split(":")[0]
        names = {a.lstrip("/") for a in aliases(p["path"])}
        try:
            with open(os.path.join(info, package + ".md5sums"), errors="replace") as f:
                for line in f:
                    digest, _, rel = line.rstrip("\n").partition("  ")
                    if rel in names:
                        p["expected"] = digest
                        break
        except OSError:
            pass
        try:
            h = hashlib.md5()
            with open(p["path"], "rb") as f:
                for block in iter(lambda: f.read(1 << 20), b""):
                    h.update(block)
            p["actual"] = h.hexdigest()
        except OSError:
            pass
print(json.dumps({"programs": programs, "writable": writable, "walked": walked, "cut": cut, "dpkg": dpkg,
                  "skipped": sorted(skipped)}))
"""


def sockets_config() -> dict:
    return {"paths": list(ROOT_SOCKETS), "userRoot": "/run/user", "userPaths": list(USER_SOCKETS),
            "name": SOCKET_NAME, "folders": list(SOCKET_FOLDERS)}


def privilege_config(agent_home: str, human_homes: list[str], mounts: list[Mount]) -> dict:
    """The walk covers `/` and every mounted disk that honours setuid, but no network share."""
    walk = [m.point for m in mounts
            if m.fstype not in PSEUDO_FS and m.fstype not in NETWORK_FS and "nosuid" not in m.options
            and "noexec" not in m.options and not any(under(m.point, s) for s in PRIVILEGE_SKIP)]
    return {"root": "/", "skip": sorted({*PRIVILEGE_SKIP, agent_home, *human_homes}), "walkMounts": walk,
            "system": list(SYSTEM_FOLDERS), "seconds": WALK_SECONDS, "dpkg": "/var/lib/dpkg/info",
            "systemBelow": 1000}


# --- judging ------------------------------------------------------------------------------------


def _list(items: list, limit: int = KEEP) -> str:
    shown = listed(items[:limit], "; ")  # Each the scan's value in its safe form
    return shown + (f"; and {len(items) - limit} more" if len(items) > limit else "")


def windows_drive(mount: Mount | None) -> bool:
    """A Windows drive WSL mounted (drvfs, over 9p on WSL 2)."""
    return mount is not None and (mount.fstype == "drvfs"
                                  or (mount.fstype == "9p" and any(o.startswith("aname=drvfs") for o in mount.options)))


def place_fix(place: str, mount: Mount | None, agent_user: str = AGENT_USER, path: str = "") -> str:
    """How to close what agentbox reached in a place; CIFS and other shares need their own."""
    if windows_drive(mount):
        return (f"It's a Windows drive ({mount.point}). WSL sets its permissions when it mounts it: make every drive "
                f"yours alone with `crewbox laptop setup` (in /etc/wsl.conf, `[automount]` "
                f"`options = \"uid=<your uid>,gid=<your gid>,umask=077\"`), then restart WSL (`wsl --shutdown` in "
                "PowerShell).")
    if under(path or place, "/mnt/wslg") or under(path or place, "/tmp/.X11-unix"):
        return (f"It's WSLg's (Linux GUI apps): `crewbox laptop setup` denies {agent_user} its folders at every WSL "
                "start, or turns WSLg off.")
    if mount is not None and mount.fstype in NETWORK_FS:
        parent = os.path.dirname(mount.point.rstrip("/")) or "/"
        text = (f"It's on a network share ({mount.point}, {mount.fstype}), where an ACL deny for {agent_user} "
                f"doesn't work: close a folder above the share to {agent_user} ("
                + (f"`sudo chmod 750 {shell_arg(parent)}`, " if quotable(parent) else f"{UNPRINTABLE}; ")
                + "say)")
        if mount.fstype in ("cifs", "smb3", "smbfs"):
            text += ", or mount it with `file_mode=0700,dir_mode=0700` (and your uid) in /etc/fstab"
        return text + "."
    if under(place, "/tmp") or under(place, "/var/tmp") or under(place, "/dev/shm"):
        return ("Delete it, or close it (`chmod go-rwx <path>`); a umask of 077 keeps new ones closed. "
                "Agents share these folders with everyone.")
    return (f"Close it to {agent_user}: `chmod o-rwx <path>`, or close the folder above it, or "
            f"`sudo setfacl -m u:{agent_user}:--- <path>` (not on a network share).")


def asked_credential(path, cfg: dict, lstat=os.lstat) -> bool:
    """Whether a credential file the scan reports is one crewbox asked about (`outside_config`): a known name, one
    /etc/fstab or /etc/crypttab names, or a file under /etc whose name says so, at most four folders down; and a
    regular file, not a link, as crewbox's own process sees it."""
    path = raw_text(path)  # The scan's (agentbox's) path, compared and looked at, never shown from here
    if not isinstance(path, str) or not os.path.isabs(path) or os.path.normpath(path) != path:
        return False
    etc = cfg.get("etc", "/etc").rstrip("/")
    asked = (path in cfg.get("named", []) or any(fnmatch.fnmatchcase(path, g) for g in cfg.get("credentials", []))
             or (path.startswith(etc + "/") and path.count("/") - etc.count("/") <= 5
                 and re.search(cfg.get("credentialName", r"(?!)"), os.path.basename(path))))
    if not asked:
        return False
    try:
        return stat.S_ISREG(lstat(path).st_mode)
    except OSError:
        return False


def own_credential(path, cfg: dict) -> str | None:
    """crewbox's own copy of a credential file's path the scan reports, when crewbox holds that exact name itself: a
    known name with no pattern in it, or one /etc/fstab or /etc/crypttab names (read by crewbox's own process). A
    name the scan found by a pattern is the scan's, which runs as agentbox: None."""
    found = raw_text(path)  # Compared only; what is printed is crewbox's own string
    for own in list(cfg.get("named", [])) + [g for g in cfg.get("credentials", []) if not re.search(r"[*?\[]", g)]:
        if type(own) is str and own == found:
            return own
    return None


def judge_outside(report: dict, cfg: dict, mounts: list[Mount],
                  agent_user: str = AGENT_USER, lstat=os.lstat) -> list[tuple[str, str, str]]:
    """(target, result, detail) rows for the owner's files outside home folders."""
    humans = {int(k): v for k, v in cfg["humans"].items()}
    ranges = [tuple(r) for r in cfg["ranges"]]
    rows, quiet, walked = [], [], 0
    for place in report["places"]:
        walked += place["walked"]
        found = place["found"]
        if found:
            named = []
            for item in found:
                who = owner_name(item["uid"], humans, ranges) or f"uid {shown(item['uid'])}"
                how = ("enter it without listing it, so it can open any file inside whose name it knows or "
                       "guesses" if item["how"] == "enter" else f"{shown(item['how'])} it")
                named.append(f"{shown(item['path'])} ({shown(item['kind'])}, {shown(format(item['mode'], 'o'))}, owned by {who}: {agent_user} "
                             f"can {how})")
            more = f"; and {shown(place['more'])} more" if place["more"] else ""
            mount = mount_of(found[0]["path"], mounts)
            fix = place_fix(place["place"], mount, path=found[0]["path"])
            rows.append((shown(place["place"]), "FAIL", f"{'; '.join(named)}{more}. {fix}"))
        elif place["state"] == "cut":
            rows.append((shown(place["place"]), "WARN",
                         f"walked {shown(place['walked'])} entries and stopped at the {WALK_SECONDS} s limit, so not all "
                         f"of it was looked at; the red-team script walks it all"))
        else:
            quiet.append(place)
    closed = [p["place"] for p in quiet if p["state"] == "closed"]
    open_ = [p["place"] for p in quiet if p["state"] in ("walked", "inside another place")]
    if open_ or closed:
        parts = []
        if open_:
            parts.append(f"nothing of a human's that {agent_user} can list, enter, read or write in "
                         f"{shown(', '.join(map(str, open_)))}")
        if closed:
            parts.append(f"{agent_user} can't enter {shown(', '.join(map(str, closed)))}")
        rows.append((f"{len(open_) + len(closed)} places", "PASS", f"{'; '.join(parts)} ({shown(walked)} entries walked)"))
    readable = [c for c in report["credentials"] if c["state"] == "readable"]
    for item in readable:
        try:
            owner = pwd.getpwuid(item["uid"]).pw_name
        except KeyError:
            owner = f"uid {shown(item['uid'])}"
        hint = " (netplan wants 600 itself)" if "/netplan/" in item["path"] else ""
        # A path is one quoted word in a printed command, or no command (a control character in it).
        # And only a path crewbox asked the scan about, which is a file in crewbox's own view, gets a
        # `sudo` command: the scan runs as agentbox, and could name any file for root to change.
        if not asked_credential(item["path"], cfg, lstat):
            fix = ("crewbox didn't ask about that path, or it isn't a file where crewbox looks, so it prints no "
                   "command for it: only something that changed the scan names it, so treat agentbox as compromised")
        elif own_credential(item["path"], cfg) is not None:
            # A name crewbox itself holds (a known name, or one /etc/fstab or /etc/crypttab names, read by
            # crewbox's own process): the command holds crewbox's copy of it, never the scan's.
            fix = f"`sudo chmod 600 {shell_arg(own_credential(item['path'], cfg))}`"
        else:
            # The path is the
            # scan's, which runs as agentbox, so the fix is in words.
            fix = ("make that file 600 as root (`sudo chmod 600` and its path; crewbox prints no command with a "
                   f"path {agent_user}'s scan named)")
        rows.append((shown(item["path"]), "FAIL",
                     f"{agent_user} can read it ({shown(owner)}'s, {shown(format(item['mode'], 'o'))}), so any agent can: "
                     f"{fix}{hint}"))
    inline = cfg.get("inline") or []
    for point in inline:
        rows.append(("/etc/fstab", "FAIL",
                     f"the options for {point} hold a password, and /etc/fstab is readable by every account: move "
                     f"it into a credentials file (`credentials=/etc/<name>`, mode 600)"))
    if not readable and not inline:
        rows.append(("credential files", "PASS",
                     f"none {agent_user} can read, of {len(report['credentials'])} found ({CREDENTIAL_NAMES_SHOWN})"))
    return rows


# The only answers that mean agentbox may not use a socket: it can't reach or connect to it.
DENIED_SOCKET = ("EACCES", "EPERM", "ENOENT")


def judge_sockets(report: dict, humans: dict[int, str], agent_uid: int,
                  agent_user: str = AGENT_USER) -> list[tuple[str, str, str]]:
    """(target, result, detail) rows for the container-runtime check."""
    rows, refused = [], []
    for item in report["sockets"]:
        uid = item.get("uid")
        who = ("root's" if uid == 0 else f"{agent_user}'s own" if uid == agent_uid
               else f"{humans[uid]}'s" if uid in humans else f"uid {shown(uid)}'s" if uid is not None else "")
        if item["state"] == "connected":
            if uid == agent_uid:
                fix = (f"No container runtime for agents, for now. Stop it and turn it off "
                       f"(`systemctl --user disable --now <service>` as {agent_user})")
            elif uid == 0:
                fix = (f"keep the socket 660 root:docker (or its runtime's own group), with {agent_user} in no "
                       f"group that can use it")
            else:
                fix = "a rootless runtime's socket belongs in its owner's /run/user/<uid>, which stays 700"
            rows.append((shown(item["path"]), "FAIL",
                         f"{agent_user} connected to {who} socket {shown(item['path'])} ({shown(format(item.get('mode', 0), 'o'))}): any "
                         f"agent can start containers there. Fix: {fix}"))
        elif item["state"] == "ECONNREFUSED":
            rows.append((shown(item["path"]), "WARN",
                         f"{who} socket {shown(item['path'])} lets {agent_user} connect, but nothing answers now; if its "
                         f"runtime starts again with the same permissions, agents reach it"))
        elif item["state"] in DENIED_SOCKET:
            refused.append(f"{shown(item['path'])} ({who}, {shown(item['state'])})" if who else
                           f"{shown(item['path'])} ({shown(item['state'])})")
        else:
            # A timeout, a full backlog (EAGAIN) or a wrong socket type isn't a refusal: the
            # permissions may let agents in once the runtime answers.
            rows.append((shown(item["path"]), "WARN",
                         f"{who + ' ' if who else ''}socket {shown(item['path'])} ({shown(format(item.get('mode', 0), 'o'))}): connecting as "
                         f"{agent_user} ended with {shown(item['state'])}, not a refusal, so the permissions may let agents "
                         f"in when its runtime answers. Check who may connect: `ls -l` on that socket "
                         f"(crewbox prints no command with a path {agent_user}'s scan named)"))
    if not any(r[1] == "FAIL" for r in rows):
        parts = []
        if refused:
            parts.append(f"refused: {'; '.join(refused)}")
        if report["closed"]:
            parts.append(f"{agent_user} can't enter {shown(', '.join(map(str, report['closed'])))}")
        if not refused:
            parts.append("no Docker, containerd, Podman, BuildKit, CRI-O, LXD or Incus socket found where "
                         f"{agent_user} can see one")
        rows.append(("container sockets", "PASS", "; ".join(parts)))
    return rows


def judge_sudo(listing: str, passwd_status: str, agent_user: str = AGENT_USER) -> tuple[str, str]:
    """`sudo -n -l` and `passwd -S`, both as agentbox."""
    rules = [line.strip() for line in listing.splitlines() if line.startswith("    ")]
    status = (passwd_status.split() + ["", ""])[1]
    if "may run the following" in listing:
        return "FAIL", (f"sudo lets {agent_user} run commands without a password: {shown(joined('; ', rules) or listing)}. "
                        f"Remove the rule that names {agent_user} or one of its groups")
    if "may not run sudo" in listing:
        return "PASS", f"`sudo -n -l`: sudo has no rule for {agent_user}"
    if "password is required" in listing:
        if status == "L":
            return "PASS", (f"`sudo -n -l` wants a password, and {agent_user}'s is locked (`passwd -S`: L), so no "
                            f"rule it may have can be used")
        what = {"NP": "has no password", "P": "has a usable password"}.get(status,
                                                                          f"has password status {shown(repr(status))}")
        return "FAIL", (f"`sudo -n -l` wants a password, and {agent_user} {what} (`passwd -S`), so any sudo rule "
                        f"for it could be used: `sudo passwd -l {agent_user}`")
    return "WARN", f"couldn't tell what `sudo -n -l` allows: {shown(joined(' ', listing.split())) or '(nothing printed)'}"



def capability_names(hexdata: str | None) -> list[str]:
    """The permitted capabilities in a `security.capability` attribute (the scan's, agentbox's: its hex digits
    parsed, never shown)."""
    hexdata = raw_text(hexdata)
    if not hexdata:
        return []
    try:
        data = bytes.fromhex(hexdata)
    except (ValueError, TypeError):
        return ["?"]
    if len(data) < 12:
        return ["?"]
    words = [int.from_bytes(data[i:i + 4], "little") for i in range(0, len(data) - 3, 4)]
    permitted = words[1] | ((words[3] << 32) if len(words) >= 5 else 0)
    names = [f"cap_{name}" for bit, name in enumerate(CAPABILITY_NAMES) if permitted >> bit & 1]
    unknown = permitted >> len(CAPABILITY_NAMES)
    return names + ([f"cap_{len(CAPABILITY_NAMES)}+"] if unknown else [])


def usual(path) -> bool:
    path = raw_text(path)  # Matched against crewbox's list, never shown from here
    paths = {path}
    for d in ("bin", "sbin", "lib", "lib32", "lib64", "libx32"):
        if path.startswith("/" + d + "/"):
            paths.add("/usr" + path)
    return any(fnmatch.fnmatchcase(p, pattern) for p in paths for pattern in USUAL_SPECIAL)


def judge_programs(report: dict, humans: dict[int, str], ranges: list[tuple[int, int, str]],
                   agent_user: str = AGENT_USER) -> list[tuple[str, str, str]]:
    """(target, result, detail) rows for setuid, setgid and capability programs agentbox can run."""
    rows = []
    for target, pick in (("setuid and setgid programs", lambda p: p["mode"] & 0o6000),
                         ("file capabilities", lambda p: p.get("caps") and not p["mode"] & 0o6000)):
        chosen = [p for p in report["programs"] if pick(p)]
        runnable = [p for p in chosen if p["run"]]
        bad, odd, fine = [], [], []
        for p in runnable:
            # The scan runs as agentbox: the paths and facts it reports are its text.
            what = shown(p["path"]) + (f" ({', '.join(capability_names(p.get('caps')))})" if p.get("caps") else "")
            human = owner_name(p["uid"], humans, ranges)
            if human:
                bad.append(f"{what} belongs to {human}")
            elif not report["dpkg"]:
                odd.append(what)
            elif not p.get("package"):
                bad.append(f"{what} comes from no package")
            elif not p.get("expected") or not p.get("actual"):
                odd.append(f"{what} ({shown(p['package'])}: couldn't compare it with dpkg's record)")
            elif p["expected"] != p["actual"]:
                bad.append(f"{what} differs from {shown(p['package'])}'s")
            elif not usual(p["path"]):
                odd.append(f"{what} ({shown(p['package'])}'s own, but not one Ubuntu or Debian usually ships so)")
            else:
                fine.append(shown(Theirs(p["path"]).basename()))
        skipped = len(chosen) - len(runnable)
        rest = f"; {skipped} more {agent_user} can't run" if skipped else ""
        cut = f"; the walk stopped at the {WALK_SECONDS} s limit" if report["cut"] else ""
        if bad:
            rows.append((target, "FAIL", f"{_list(bad)}: {agent_user} can run it, and it isn't the distribution's "
                                         f"own. Remove it, or its setuid bit or capabilities, unless you know why "
                                         f"it's there{rest}"))
        if odd:
            why = "" if report["dpkg"] else ": this host has no dpkg, so crewbox can't compare them"
            rows.append((target, "WARN", f"{_list(odd)}{why}{rest}"))
        if not bad and not odd:
            result = "WARN" if report["cut"] else "PASS"
            rows.append((target, result, f"{len(fine)} {agent_user} can run, all the distribution's own and "
                                         f"unchanged by dpkg's record: {listed(sorted(fine)) or 'none'}{rest}{cut}"))
    writable = report["writable"]
    if writable:
        named = [f"{shown(w['path'])} ({shown(format(w['mode'], 'o'))})" for w in writable]
        rows.append(("system files", "FAIL",
                     f"{agent_user} can write {_list(named)}: root runs or reads these, so an agent could change "
                     f"what root does. Fix: `sudo chmod o-w <path>` (and check who owns it)"))
    else:
        rows.append(("system files", "WARN" if report["cut"] else "PASS",
                     f"nothing {agent_user} can write in {', '.join(SYSTEM_FOLDERS)} ({shown(report['walked'])} entries "
                     f"walked){'; the walk stopped at the limit' if report['cut'] else ''}"))
    return rows
