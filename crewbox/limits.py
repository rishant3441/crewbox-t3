"""What systemd forbids agentbox's services, and what must be in place before they start: one drop-in on
agentbox's user manager.

Everything agentbox's user manager starts inherits it: T3, every agent, and every command crewbox runs as
agentbox that runs a program agents can write (`agentbox.Agentbox.run`). Both tiers get the same:

- `NoNewPrivileges=yes`: no setuid, setgid or file-capability program gains anything, so no program an
  agent runs can act as root, whose sockets the uid firewall doesn't judge. Agents lose `crontab`, `fusermount3`,
  `su`, and `ping`'s capability.
- `RestrictAddressFamilies=~AF_VSOCK`: no vsock socket. On a laptop that is WSL's channel to Windows, which every
  account can open; on a server, any local vsock listener. crewbox leaves
  the vsock modules alone: a friend's server may run VMs.
- `SystemCallArchitectures=native`: the seccomp filter behind the vsock block judges only 64-bit
  system calls, and agentbox opened vsock through the 32-bit ones (`int 0x80`). With only native
  calls allowed, a 32-bit call kills the process.
- No io_uring: `io_uring_setup`, `io_uring_enter` and `io_uring_register` fail with EPERM, as they would
  with the kernel's own switch, so programs fall back to ordinary calls. io_uring's socket operation makes the
  socket in the kernel, past the vsock block.
- Fail closed at boot: `Wants=` and `After=` the firewall unit, and an `ExecStartPre=+` that refuses to
  start the manager unless the firewall is loaded (and on a laptop, WSL's lock is in place). If it fails, T3 and
  every agent stay down, and `check` says so. `Requires=`, `Requisite=` and `BindsTo=` were measured to stop or
  restart the manager, and every agent with it, whenever the firewall unit restarts; `Wants=`
  doesn't, and the check runs only when the manager starts.

A drop-in takes effect when agentbox's user manager next starts, so setup restarts it (T3 with it) under the
restart rule. An older version's `crewbox-no-vsock.conf` is replaced by this file.
"""

from __future__ import annotations

import os
import re
import stat

from . import AGENT_USER, rootfile
from .ui import changed, done, plan, shown

ROW = "agentbox's services"
UNIT_DIR = "/etc/systemd/system"
DROPIN_NAME = "crewbox-agentbox.conf"
OLD_DROPINS = ("crewbox-no-vsock.conf",)  # an older version's, laptops only
PYTHON = "/usr/bin/python3"

# The limits, in the drop-in's order. crewbox's own runs under the manager carry them too, as properties of their
# transient units, so they hold even before setup has restarted the manager with this drop-in.
LIMITS = (
    ("NoNewPrivileges", "yes"),
    ("RestrictAddressFamilies", "~AF_VSOCK"),
    ("SystemCallArchitectures", "native"),
    ("SystemCallFilter", "~io_uring_setup io_uring_enter io_uring_register"),
    ("SystemCallErrorNumber", "EPERM"),
)
WHAT = "no setuid programs, no vsock sockets, only 64-bit system calls and no io_uring"


def unit_properties() -> list[str]:
    """`systemd-run -p` arguments for the same limits."""
    out: list[str] = []
    for name, value in LIMITS:
        out += ["-p", f"{name}={value}"]
    return out


def dropin_dir(uid: int) -> str:
    return os.path.join(UNIT_DIR, f"user@{uid}.service.d")


def dropin_path(uid: int) -> str:
    return os.path.join(dropin_dir(uid), DROPIN_NAME)


def old_dropins(uid: int) -> list[str]:
    return [os.path.join(dropin_dir(uid), name) for name in OLD_DROPINS]


_DROPIN_DIR = re.compile(r"user@([0-9]{1,10})\.service\.d")
OWN_FIRST_LINE = "# crewbox: "  # every drop-in crewbox wrote for agentbox's manager starts so, and names its services


def own_dropins() -> list[str]:
    """crewbox's drop-ins for agentbox's user manager, found without agentbox's uid (once the account and
    the firewall's rules are gone, nothing else gives it). Only files with crewbox's own names, directly in a
    `user@<uid>.service.d` folder, that are plain files and start with crewbox's first line about agentbox's
    services: nobody else's file is ever listed."""
    found = []
    try:
        folders = sorted(os.listdir(UNIT_DIR))
    except OSError:
        return []
    for folder in folders:
        if not _DROPIN_DIR.fullmatch(folder):
            continue
        for name in (DROPIN_NAME, *OLD_DROPINS):
            path = os.path.join(UNIT_DIR, folder, name)
            try:
                if not stat.S_ISREG(os.lstat(path).st_mode):
                    continue
            except OSError:
                continue
            first = (rootfile.read(path) or "").split("\n", 1)[0]
            if first.startswith(OWN_FIRST_LINE) and f"{AGENT_USER}'s services" in first:
                found.append(path)
    return found


def dropin_uid(path: str) -> int | None:
    """The uid in the name of the folder a drop-in is in."""
    match = _DROPIN_DIR.fullmatch(os.path.basename(os.path.dirname(path)))
    return int(match.group(1)) if match else None


def gates(wsl: bool) -> list[tuple[str, list[str]]]:
    """(what it checks, ExecStartPre command) for each check run before agentbox's manager starts."""
    from . import firewall, wsl as wsl_
    out = [("the firewall", [PYTHON, "-I", firewall.REFRESH_SCRIPT, "gate"])]
    if wsl:
        out.append(("WSL's lock", [PYTHON, "-I", wsl_.LOCK_SCRIPT, "gate"]))
    return out


def after_units(wsl: bool) -> list[str]:
    from . import firewall, wsl as wsl_
    return [firewall.UNIT] + ([wsl_.LOCK_UNIT, wsl_.LOCK_TAILSCALE_UNIT] if wsl else [])


def render(wsl: bool) -> str:
    from . import firewall
    setup = "laptop setup" if wsl else "server setup"
    lock = ("# and WSL's lock is in place (interop and tailscaled's folder closed).\n" if wsl else
            "# (crewbox's table, with agentbox's rules).\n")
    text = (f"# crewbox: what systemd forbids agentbox's services, and what must be in place before they start\n"
            f"# Written by `crewbox {setup}`; changes here are overwritten. Everything\n"
            "# agentbox's user manager starts inherits it: T3, every agent, and the commands crewbox runs as agentbox.\n"
            "[Unit]\n"
            "# Fail closed: the manager starts after the firewall, and only if the firewall is loaded\n"
            + lock +
            "# If not, T3 and every agent stay down and `crewbox check` says so. Wants= and After= never stop or\n"
            "# restart the manager when those units restart; Requires= would, and every agent with it.\n"
            f"Wants={firewall.UNIT}\n"
            f"After={' '.join(after_units(wsl))}\n"
            "\n"
            "[Service]\n")
    for _, argv in gates(wsl):
        text += "ExecStartPre=+" + " ".join(argv) + "\n"
    text += ("# No setuid, setgid or file-capability program gains anything: nothing an agent runs acts as root.\n"
             "NoNewPrivileges=yes\n"
             + ("# No vsock sockets, WSL's channel to Windows, and only 64-bit system calls: the\n"
                if wsl else
                "# No vsock sockets, so no local vsock listener, and only 64-bit system calls: the\n")
             + "# vsock block judges 64-bit calls alone, and a 32-bit `int 0x80` call got past it.\n"
             "RestrictAddressFamilies=~AF_VSOCK\n"
             "SystemCallArchitectures=native\n"
             "# No io_uring: its socket operation opens vsock past the block above. EPERM, as\n"
             "# the kernel's own switch gives, so programs fall back to ordinary system calls.\n"
             "SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register\n"
             "SystemCallErrorNumber=EPERM\n")
    return text


def wanted_files(uid: int, wsl: bool) -> dict[str, str]:
    return {dropin_path(uid): render(wsl)}


def setup(uid: int, wsl: bool, read=rootfile.read, root_owned=None, system=None) -> bool:
    """The root step: write the drop-in, remove an older version's. True if agentbox's user manager must restart."""
    from .agentbox import _root_owned
    root_owned = root_owned or _root_owned
    path, text = dropin_path(uid), render(wsl)
    stale = read(path) != text or not root_owned(path)
    old = [p for p in old_dropins(uid) if os.path.lexists(p)]
    what = WHAT + ", and they start only once the firewall" + (" and WSL's lock are" if wsl else " is") + " in place"
    if not stale and not old:
        done(f"{AGENT_USER}'s services run with {what} ({path})")
        return False
    if stale:
        plan(f"write {path}: {AGENT_USER}'s services run with {what}")
        rootfile.write(path, text)
    for p in old:
        plan(f"remove {p} (an older version's vsock block, now in {DROPIN_NAME})")
        rootfile.remove(p)
    if system is not None:
        system(["systemctl", "daemon-reload"])
    changed(f"{path} written; it takes effect when {AGENT_USER}'s services restart")
    return True


def running_without(status_text: str | None, wsl: bool) -> list[str]:
    """What the running user manager lacks, from its /proc/<pid>/status (read as root); [] if it has it all or
    isn't running. A drop-in written while it ran counts only once it restarts."""
    if not status_text:
        return []
    values = {name: value.strip() for name, _, value in (line.partition(":") for line in status_text.splitlines())}
    missing = [] if values.get("NoNewPrivs") == "1" else ["no new privileges"]
    if values.get("Seccomp") != "2":
        missing.append("its system call filter")
    return missing


# Run as agentbox under its own user manager, where T3 and every agent run, and again the way crewbox runs its
# own commands there. Prints JSON: no_new_privs and seccomp from /proc/self/status, its cgroup, and
# io_uring. With "wsl" it also tries vsock: a socket by the 64-bit call, io_uring's socket operation, and the
# 32-bit call (`int 0x80`) in a child process, since a filter that allows only native calls kills the process.
# On a server it makes no vsock socket at all: one would load the vsock modules for every account.
PROBE = r"""
import ctypes, errno, json, mmap, os, signal, socket, struct, sys
wsl = sys.argv[1:] == ["wsl"]
out = {}
with open("/proc/self/status") as f:
    for line in f:
        name, _, value = line.partition(":")
        if name in ("NoNewPrivs", "Seccomp"):
            out[name] = value.strip()
with open("/proc/self/cgroup") as f:
    out["cgroup"] = f.read().strip().rpartition(":")[2]


def name(n):
    return errno.errorcode.get(n, str(n))


def io_uring(vsock):
    # io_uring_setup (425); on a laptop, then one IORING_OP_SOCKET (opcode 45) for AF_VSOCK (40) through
    # io_uring_enter (426), which the kernel makes past seccomp.
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    off = [(n, ctypes.c_uint32) for n in ("head", "tail", "ring_mask", "ring_entries", "a", "b", "c", "resv1")]

    class Off(ctypes.Structure):
        _fields_ = off + [("user_addr", ctypes.c_uint64)]

    class Params(ctypes.Structure):
        _fields_ = [(n, ctypes.c_uint32) for n in ("sq_entries", "cq_entries", "flags", "sq_thread_cpu",
                    "sq_thread_idle", "features", "wq_fd")] + [("resv", ctypes.c_uint32 * 3), ("sq", Off), ("cq", Off)]
    p = Params()
    ring = libc.syscall(425, 4, ctypes.byref(p))
    if ring < 0:
        return name(ctypes.get_errno())
    maps = []
    try:
        if not vsock:
            return "opened"
        sq_array, cq_cqes = p.sq.c, p.cq.b
        sq_size, cq_size = sq_array + p.sq_entries * 4, cq_cqes + p.cq_entries * 16
        single = p.features & 1
        if single:
            sq_size = cq_size = max(sq_size, cq_size)
        rw = mmap.PROT_READ | mmap.PROT_WRITE
        sq = mmap.mmap(ring, sq_size, mmap.MAP_SHARED, rw, offset=0)
        maps.append(sq)
        cq = sq if single else mmap.mmap(ring, cq_size, mmap.MAP_SHARED, rw, offset=0x8000000)
        if not single:
            maps.append(cq)
        sqes = mmap.mmap(ring, p.sq_entries * 64, mmap.MAP_SHARED, rw, offset=0x10000000)
        maps.append(sqes)
        sqe = bytearray(64)
        struct.pack_into("<BBHiQQIIQ", sqe, 0, 45, 0, 0, 40, socket.SOCK_STREAM, 0, 0, 0, 1)
        sqes[0:64] = bytes(sqe)
        tail = struct.unpack_from("<I", sq, p.sq.tail)[0]
        mask = struct.unpack_from("<I", sq, p.sq.ring_mask)[0]
        struct.pack_into("<I", sq, sq_array + (tail & mask) * 4, 0)
        struct.pack_into("<I", sq, p.sq.tail, tail + 1)
        if libc.syscall(426, ring, 1, 1, 1, None, 0) < 0:
            return "opened, io_uring_enter " + name(ctypes.get_errno())
        head = struct.unpack_from("<I", cq, p.cq.head)[0]
        cmask = struct.unpack_from("<I", cq, p.cq.ring_mask)[0]
        res = struct.unpack_from("<QiI", cq, cq_cqes + (head & cmask) * 16)[1]
        struct.pack_into("<I", cq, p.cq.head, head + 1)
        if res >= 0:
            os.close(res)
            return "opened, vsock opened"
        return "opened, vsock " + name(-res)
    finally:
        for m in maps:
            m.close()
        os.close(ring)


try:
    out["io_uring"] = io_uring(wsl)
except Exception as e:
    out["io_uring"] = "not tried (" + type(e).__name__ + ")"
if wsl:
    try:
        socket.socket(getattr(socket, "AF_VSOCK", 40), socket.SOCK_STREAM).close()
        out["vsock"] = "opened"
    except OSError as e:
        out["vsock"] = name(e.errno)
    if os.uname().machine != "x86_64":
        out["vsock32"] = "not tried (" + os.uname().machine + ")"
    else:
        # socket(AF_VSOCK=40, SOCK_STREAM=1, 0) through i386's socketcall-free number 359, then return:
        # push ebx; mov eax,359; mov ebx,40; mov ecx,1; xor edx,edx; int 0x80; pop ebx; ret
        code = bytes.fromhex("53b867010000bb28000000b90100000031d2cd805bc3")
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            try:
                buf = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
                buf.write(code)
                address = ctypes.addressof(ctypes.c_char.from_buffer(buf))
                result = ctypes.CFUNCTYPE(ctypes.c_long)(address)()
                result = ctypes.c_int32(result).value
                os.write(w, (("opened" if result >= 0 else name(-result))).encode())
            except Exception as e:
                os.write(w, ("error " + type(e).__name__).encode())
            os._exit(0)
        os.close(w)
        said = os.read(r, 200).decode()
        _, status = os.waitpid(pid, 0)
        if os.WIFSIGNALED(status):
            sig = os.WTERMSIG(status)
            said = "killed by " + (signal.Signals(sig).name if sig in signal.Signals._value2member_map_ else str(sig))
        out["vsock32"] = said or "no answer"
print(json.dumps(out))
"""

BLOCKED = ("EAFNOSUPPORT", "EPERM", "EACCES")
# io_uring_setup refused by the drop-in's filter (EPERM), or a kernel without io_uring.
IO_URING_REFUSED = ("EPERM", "ENOSYS")


def probe_args(wsl: bool) -> list[str]:
    return ["wsl" if wsl else "server"]


def parse_probe(stdout) -> dict | None:
    """The probe's last line: it runs as agentbox, so every string in it is agentbox's."""
    from .ui import their_json
    try:
        found = their_json((stdout or "").strip().splitlines()[-1])
    except (ValueError, IndexError, TypeError):
        return None
    return found if isinstance(found, dict) else None


def _fix() -> str:
    from .launcher import setup_sudo
    return f"Run `{setup_sudo()}`; it restarts {AGENT_USER}'s services so they pick it up"


def judge(probe: dict | None, wsl: bool, listeners: list[str] | None = None,
          newer_dropin: str | None = None, manager: dict[str, str] | None = None) -> list[tuple[str, str, str]]:
    """(target, result, detail) rows from the probe run under agentbox's user manager as a plain service.

    `listeners` (servers): the vsock listeners `ss` lists, or None when the vsock module isn't loaded.
    `newer_dropin`: why the running manager may predate the drop-in (`dropin_written_after`), or None.
    `manager`: `systemctl show` of agentbox's manager, whose RestrictAddressFamilies the server's vsock row reads."""
    fix = _fix()
    if not probe:
        return [("no new privileges", "FAIL", f"the try under {AGENT_USER}'s user manager gave no answer")]
    rows = []
    # The probe runs as agentbox: what it says is its text.
    nnp = shown(probe.get("NoNewPrivs"))
    if nnp == "1":
        rows.append(("no new privileges", "PASS", f"{AGENT_USER}'s services run with no_new_privs: no setuid or "
                                                  "file-capability program gains anything for an agent"))
    else:
        rows.append(("no new privileges", "FAIL", f"{AGENT_USER}'s services run without no_new_privs "
                                                  f"(NoNewPrivs: {nnp}), so a setuid program can act as root, past "
                                                  f"the firewall. {fix}"))
    rows.append(judge_io_uring(probe.get("io_uring"), f"{AGENT_USER}'s services"))
    if not wsl:
        rows.append(judge_server_vsock(shown(probe.get("Seccomp")), listeners, newer_dropin, manager))
        return rows
    vsock, vsock32 = shown(probe.get("vsock")), shown(probe.get("vsock32"))
    if vsock in BLOCKED:
        rows.append(("vsock", "PASS", f"{AGENT_USER}'s services can't open a vsock socket ({vsock}), WSL's "
                                      "channel to Windows"))
    elif vsock == "opened":
        rows.append(("vsock", "FAIL", f"{AGENT_USER}'s services can open vsock sockets, which reach Windows' side "
                                      f"of WSL. {fix}"))
    else:
        rows.append(("vsock", "WARN", f"the try under {AGENT_USER}'s user manager ended in {vsock or 'no result'}"))
    if vsock32 == "killed by SIGSYS" or vsock32 in BLOCKED:
        rows.append(("vsock by 32-bit calls", "PASS", f"a 32-bit system call can't open one either "
                                                      f"({vsock32}): only 64-bit calls are allowed"))
    elif vsock32 == "opened":
        rows.append(("vsock by 32-bit calls", "FAIL", f"{AGENT_USER}'s services open a vsock socket through a 32-bit "
                                                      f"system call (`int 0x80`), past the 64-bit filter"
                                                      f". {fix}"))
    elif (vsock32 or "").startswith("not tried"):
        rows.append(("vsock by 32-bit calls", "SKIP", f"{vsock32}: this machine has no 32-bit x86 calls to try"))
    else:
        rows.append(("vsock by 32-bit calls", "WARN", f"the 32-bit try ended in {vsock32 or 'no result'}"))
    return rows


def judge_io_uring(result: str | None, who: str) -> tuple[str, str, str]:
    if result in IO_URING_REFUSED:
        why = "refused" if result == "EPERM" else "not in this kernel"
        return ("io_uring", "PASS", f"{who} can't set up io_uring ({shown(result)}: {why}), whose socket operation would "
                                    "open vsock past the block")
    if (result or "").startswith("opened"):
        how = shown(result.partition(", ")[2])  # the probe's, agentbox's text
        return ("io_uring", "FAIL", f"{who} can set up io_uring" + (f" ({how})" if how else "")
                + f"; its socket operation opens vsock past seccomp. {_fix()}")
    return ("io_uring", "WARN", f"the io_uring try ended in {shown(result or 'no result')}")



PTRACE_SCOPE = "/proc/sys/kernel/yama/ptrace_scope"
PTRACE_CONF = "/etc/sysctl.d/10-ptrace.conf"
PTRACE_LINE = "kernel.yama.ptrace_scope = 1"


def judge_ptrace(value: str | None, present: bool = False) -> tuple[str, str, str]:
    """With Yama's ptrace_scope at 0, or no Yama, a process of agentbox's can attach to any
    other of agentbox's, crewbox's helpers among them: those run as agentbox outside its manager, without its
    NoNewPrivileges or filter, so an agent could take one over and open vsock or io_uring through it. `check` only:
    setup doesn't change it; the member chooses. `value` is the file's text, None if it couldn't be read; `present`
    says whether the file is there."""
    target = "ptrace_scope"
    fix = (f"Set it now with `sudo sysctl -w kernel.yama.ptrace_scope=1`, and at every boot with the line "
           f"`{PTRACE_LINE}` in a file in /etc/sysctl.d/ ({PTRACE_CONF} is Ubuntu's own). A debugger then attaches "
           "only to programs it starts (`gdb ./prog`); attaching to a running one (`gdb -p`) needs sudo")
    why = (f"so agents aren't confined: an agent can take over a helper crewbox runs as {AGENT_USER} outside its user "
           "manager, which has none of its limits")
    if value is None and present:
        return target, "FAIL", f"couldn't read {PTRACE_SCOPE}, so crewbox can't tell whether agents are confined"
    if value is None:
        return target, "FAIL", (f"this kernel has no Yama ({PTRACE_SCOPE} is missing): any process of {AGENT_USER}'s "
                                f"can attach to (ptrace) any other of {AGENT_USER}'s, {why}. A kernel with Yama "
                                "(Ubuntu's, WSL's) is needed; crewbox can't set it")
    scope = value.strip()
    if scope == "0":
        return target, "FAIL", (f"kernel.yama.ptrace_scope is 0: any process of {AGENT_USER}'s can attach to (ptrace) "
                                f"any other of {AGENT_USER}'s, {why}. {fix}")
    meaning = {"1": "only to its own descendants", "2": "only with CAP_SYS_PTRACE, which agents don't have",
               "3": "to nothing at all"}.get(scope)
    if meaning is None:
        return target, "FAIL", f"kernel.yama.ptrace_scope reads {scope[:20]!r}, which Yama doesn't define. {fix}"
    return target, "PASS", (f"kernel.yama.ptrace_scope is {scope}: a process of {AGENT_USER}'s can attach {meaning}, "
                            "so no agent can take over a helper crewbox runs outside its user manager")


def refuses_vsock(families: str | None) -> bool:
    """Whether systemd's RestrictAddressFamilies= (as `systemctl show` prints it) refuses AF_VSOCK."""
    words = (families or "").split()
    if not words:
        return False  # no restriction
    if words[0].startswith("~"):
        return "AF_VSOCK" in [w.lstrip("~") for w in words]
    return "AF_VSOCK" not in words  # a list of the families allowed


def judge_server_vsock(seccomp: str | None, listeners: list[str] | None,
                       newer_dropin: str | None = None, manager: dict[str, str] | None = None) -> tuple[str, str, str]:
    """Servers: no vsock socket is made to test it. systemd's own settings for the manager stand
    for it (a filter alone could be io_uring's, with a later drop-in emptying RestrictAddressFamilies=),
    and the listeners an agent would reach without them are listed. `newer_dropin` says why the running manager
    may not have the drop-in's settings: then they're only a warning."""
    if listeners is None:
        heard = "the vsock module isn't loaded, so nothing listens"
    elif not listeners:
        heard = "no vsock listeners"
    else:
        heard = f"{len(listeners)} vsock listener(s): " + "; ".join(listeners[:5])
    if manager is not None:
        families, arches = manager.get("RestrictAddressFamilies", ""), manager.get("SystemCallArchitectures", "")
        if seccomp == "2" and not (refuses_vsock(families) and arches.split() == ["native"]):
            return ("vsock", "FAIL", f"{AGENT_USER}'s services run under a system call filter, but systemd's settings "
                                     f"for its manager don't refuse vsock and 32-bit calls (RestrictAddressFamilies="
                                     f"{families or 'none'}, SystemCallArchitectures={arches or 'any'}): another "
                                     f"drop-in may undo crewbox's; {heard}. {_fix()}")
        shown = f" (systemd: RestrictAddressFamilies={families}, SystemCallArchitectures={arches})"
    else:
        shown = ""
    if seccomp == "2" and newer_dropin:
        return ("vsock", "WARN", f"{AGENT_USER}'s services run under a system call filter, but {newer_dropin}, so "
                                 f"the filter may not be the one that refuses AF_VSOCK; {heard}. {_fix()}")
    if seccomp == "2":
        return ("vsock", "PASS", f"{AGENT_USER}'s services run under a system call filter, and systemd refuses them "
                                 f"AF_VSOCK and 32-bit calls{shown}; {heard}. crewbox makes no vsock socket "
                                 "to try it: one would load the vsock modules for everyone")
    return ("vsock", "FAIL", f"{AGENT_USER}'s services run without a system call filter (Seccomp: {seccomp}), so "
                             f"agents can open vsock sockets; {heard}. {_fix()}")


def judge_user_dropins(found: list[str]) -> tuple[str, str]:
    """Drop-ins in agentbox's own unit folders for crewbox's units or systemd-run's. Accepted: one changes what `check`'s managed runs report, never what agents can do; this row names them."""
    # The same holds for the files that set every unit's environment from the manager's next start, which
    # this row doesn't look at; it names them.
    also = (f"{AGENT_USER}'s ~/.config/environment.d/*.conf and ~/.config/systemd/user.conf(.d) can do the same "
            "from its manager's next start, and this row doesn't look at them")
    if not found:
        return "PASS", (f"no drop-in in {AGENT_USER}'s own unit folders changes crewbox's units or systemd-run's; "
                        f"{AGENT_USER} could add one, which would change what this check's runs under its manager "
                        f"report, never what agents can do; {also}")
    from .ui import listed, shown
    names = listed((shown(p) for p in found[:6]), "; ") + (f" and {len(found) - 6} more" if len(found) > 6 else "")
    return "WARN", (f"{AGENT_USER}'s own unit folders hold drop-ins for crewbox's units or systemd-run's: {names}. "
                    "crewbox writes none there. One can make this check's runs under the manager report what it "
                    f"likes (never change what agents can do): look at them as {AGENT_USER}, and remove them if "
                    f"nobody on this machine added them on purpose; {also}")


def census(runs) -> tuple[dict[str, int], dict[str, int]]:
    """This run's commands as agentbox (`Agentbox.runs`): how many of each ran under the manager, and of each that
    ran outside it. Outside, the guard lets only its short list run (`agentbox.outside_refusal`), so the
    names say which."""
    managed: dict[str, int] = {}
    outside: dict[str, int] = {}
    for run in runs:
        counts = managed if run.managed else outside
        counts[run.what] = counts.get(run.what, 0) + 1
    return managed, outside


def judge_commands(probe: dict | None, uid: int, runs=()) -> tuple[str, str, str]:
    """Every command crewbox runs as agentbox that starts something agents can write (T3,
    Claude Code, Codex, their installers, git, a helper that starts a program) runs as a service of agentbox's
    manager, with the same limits as agents. The probe ran exactly the way they do; `runs` is every run this
    `check` made, each call site's included."""
    target = "commands crewbox runs"
    if not probe:
        return (target, "FAIL", f"a command run the way crewbox runs T3, Claude Code and Codex gave no answer: "
                                f"is {AGENT_USER}'s user manager running?")
    cgroup = probe.get("cgroup") or ""
    under = f"/user@{uid}.service/" in cgroup
    missing = [what for what, ok in (("no_new_privs", probe.get("NoNewPrivs") == "1"),
                                     ("a system call filter", probe.get("Seccomp") == "2"),
                                     ("the io_uring refusal", probe.get("io_uring") in IO_URING_REFUSED),
                                     (f"{AGENT_USER}'s user manager", under)) if not ok]
    if missing:
        return (target, "FAIL", f"T3, Claude Code and Codex, run by crewbox, run without {', '.join(missing)} "
                                f"(NoNewPrivs: {shown(probe.get('NoNewPrivs'))}, cgroup {shown(cgroup or 'unknown')}). "
                                f"{_fix()}")
    managed, outside = census(runs)
    ran = ", ".join(f"{what} ×{n}" for what, n in sorted(managed.items()))
    beside = ", ".join(f"{what} ×{n}" for what, n in sorted(outside.items()))
    this_run = (f"; this check ran {sum(managed.values())} command(s) as {AGENT_USER} that way ({ran}) and "

                f"{sum(outside.values())} outside it ({beside or 'none'}), each on the guard's short list of system "
                "programs and crewbox's own code that start nothing agents can write" if runs else "")
    return (target, "PASS", f"crewbox runs T3, Claude Code, Codex, their installers, git and its helpers that "
                            f"start a program as services of {AGENT_USER}'s user manager, with NoNewPrivs: 1, its "
                            f"filter and no io_uring, as agents run{this_run}. Every call site goes "
                            "through one guard, which judges each whole command line and refuses any other way")


def dropin_written_after(written_us: int, manager: dict[str, str]) -> str | None:
    """The drop-in changed after the running manager started (both on the monotonic clock), or systemd
    hasn't loaded the change. None when neither."""
    began = _int(manager.get("ExecMainStartTimestampMonotonic"))
    if manager.get("NeedDaemonReload") == "yes":
        return "systemd hasn't loaded the drop-in's last change (`sudo systemctl daemon-reload`)"
    if manager.get("ActiveState") == "active" and began and written_us > began:
        return f"the drop-in changed after {AGENT_USER}'s user manager started, and counts only from its next start"
    return None


# --- the checks before agentbox's manager starts ------------------------------------------------------
# Each check records its result in /run (gone at each boot), since systemd forgets an ExecStartPre='s result at
# every daemon-reload. `check` matches a record to the manager's own start.

GATE_DIR = "/run/crewbox"
GATE_RECORDS = {"the firewall": os.path.join(GATE_DIR, "gate-firewall.json"),
                "WSL's lock": os.path.join(GATE_DIR, "gate-wsl-lock.json")}
# The WSL lock's run at a WSL start: whether /run/WSL was there within its wait.
BOOT_LOCK_RECORD = os.path.join(GATE_DIR, "wsl-lock-boot.json")
# The refresh timer started agentbox's manager again after a refused start.
REVIVED_RECORD = os.path.join(GATE_DIR, "revived.json")
# The refresh timer held off a second try after its try was refused, and said so once.
HELD_RECORD = os.path.join(GATE_DIR, "revive-held.json")
HOLD_US = 3_600_000_000
# The refresh timer started the WSL lock's watcher again after it stopped.
WATCHER_RECORD = os.path.join(GATE_DIR, "watcher-restarted.json")


def record_source(path: str, name: str = "record") -> str:
    """Python for the root scripts: `name(ok, why, **more)` writes a result for `check` to `path` (never an
    address): when, on this boot's monotonic clock, and whether it passed. Each record replaces the last."""
    return f'''

def {name}(ok, why, **more):
    """A result for `crewbox check`, in {path}."""
    import json, time
    path = "{path}"
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            boot = f.read().strip()
        os.makedirs("{GATE_DIR}", mode=0o755, exist_ok=True)
        tmp = path + ".tmp"
        if os.path.lexists(tmp):
            os.unlink(tmp)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "w") as f:
            json.dump(dict(more, ok=ok, why=why, boot_id=boot, monotonic_us=int(time.monotonic() * 1e6),
                           time=time.time()), f)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except OSError:
        pass
'''


def gate_record_source(what: str) -> str:
    """Python for the root scripts: record(ok, why, **more) writes this check's result for `check`."""
    return record_source(GATE_RECORDS[what])


def read_record(read, path: str) -> dict | None:
    import json
    try:
        data = json.loads(read(path) or "null")
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def read_gate_records(read) -> dict[str, dict | None]:
    return {what: read_record(read, path) for what, path in GATE_RECORDS.items()}


def _int(value: str | None) -> int:
    try:
        return int(value or 0)
    except ValueError:
        return 0


# How soon after the refresh timer's start of the manager the manager's own start must follow to be that one.
REVIVED_WITHIN_US = 60_000_000


def _clock(rec: dict) -> str:
    import time
    try:
        return time.strftime("%H:%M:%S", time.localtime(float(rec.get("time"))))
    except (TypeError, ValueError):
        return "?"


def revived_start(revived: dict | None, boot_id: str, began: int) -> dict | None:
    """The refresh timer's record, if the manager's current start is the one it made."""
    if not revived or revived.get("boot_id") != boot_id or not began:
        return None
    at = _int(str(revived.get("monotonic_us")))
    return revived if at <= began <= at + REVIVED_WITHIN_US else None


LINGER_DIR = "/var/lib/systemd/linger"


def lingering(user: str = AGENT_USER) -> bool:
    """Whether lingering is on for agentbox: the refresh timer starts its manager again only then."""
    return os.path.exists(os.path.join(LINGER_DIR, user))


def gates_ignored(exec_start_pre: str, wsl: bool) -> list[str]:
    """The checks systemd's own list of the manager's ExecStartPre= lacks, or would let fail: every
    line `systemctl show` prints, as the refresh script reads them (`gates_in_unit`)."""
    out = []
    for what, argv in gates(wsl):
        line = " ".join(argv)
        if not re.search(r"argv\[\]=" + re.escape(line) + r" ; ignore_errors=no ", exec_start_pre):
            out.append(what)
    return out


def judge_manager(show: dict[str, str], records: dict[str, dict | None], boot_id: str, wsl: bool,
                  uid: int, revived: dict | None = None, linger: bool = True) -> tuple[str, str, str]:
    """agentbox's user manager runs, and its checks passed when it last started (at this boot).

    `show` is `systemctl show user@<uid>.service` (ActiveState, Result, InactiveExitTimestampMonotonic,
    ExecMainStartTimestamp, ExecStartPre); `records` the checks' records in /run; `revived` the refresh timer's
    record of its last start of the manager after a refused one; `linger` whether lingering is on,
    which the refresh timer's restart needs."""
    target = "started only once protected"
    unit = f"user@{uid}.service"
    began = _int(show.get("InactiveExitTimestampMonotonic"))
    current = {}
    for what, _ in gates(wsl):
        rec = records.get(what)
        if rec and rec.get("boot_id") == boot_id and began and _int(str(rec.get("monotonic_us"))) >= began:
            current[what] = rec
    state, result = show.get("ActiveState", ""), show.get("Result", "")
    failed = [(what, rec) for what, rec in current.items() if not rec.get("ok")]
    if state != "active":
        if failed:
            what, rec = failed[0]
            see = "crewbox-firewall.service" if what == "the firewall" else "crewbox-wsl-lock.service"
            return (target, "FAIL", f"{AGENT_USER}'s user manager isn't running: when it last tried to start, its "
                                    f"check found {rec.get('why') or what + ' not in place'}. T3 and every agent stay "
                                    f"down until {what} is in place. See `journalctl -b -u {see}` and fix it: "
                                    + (f"the refresh timer then starts the manager again within a minute, through the "
                                       f"same checks, or `sudo systemctl start {unit}` does it now" if linger else
                                       f"lingering is off, so the refresh timer won't start it again (that needs "
                                       f"lingering); `sudo systemctl start {unit}` does, through the same checks"))
        return (target, "FAIL", f"{AGENT_USER}'s user manager isn't running ({state or 'unknown'}"
                                + (f", {result}" if result and result != "success" else "")
                                + f"), so neither is T3 or any agent. No check refused it, so the refresh timer leaves "
                                  f"it stopped. `sudo systemctl start {unit}`; if it fails, "
                                  f"`journalctl -b -u {unit}` says why")
    if failed:  # Running though a check refused it: something let that check fail
        what, rec = failed[0]
        return (target, "FAIL", f"{AGENT_USER}'s user manager is running, but its check at this start found "
                                f"{rec.get('why') or what + ' not in place'}: the start went on regardless, so a "
                                f"drop-in may let that check fail (`systemctl cat {unit}`). {_setup_hint()} puts "
                                "crewbox's back")
    ignored = gates_ignored(show["ExecStartPre"], wsl) if "ExecStartPre" in show else []
    if ignored:
        return (target, "FAIL", f"systemd's list of checks before {AGENT_USER}'s user manager starts lacks "
                                f"{' and '.join(ignored)}, or lets it fail (a drop-in that re-lists it with `-`, or "
                                f"empties the list): a failed check wouldn't keep agents down. "
                                f"`systemctl cat {unit}` shows them; `{_setup_hint()}` puts crewbox's back")
    missing = [what for what, _ in gates(wsl) if what not in current]
    if missing:
        return (target, "WARN", f"{AGENT_USER}'s user manager started at {show.get('ExecMainStartTimestamp') or '?'} "
                                f"without its check of {' and '.join(missing)} (it predates the check). It runs at "
                                f"the manager's next start; `{_setup_hint()}` restarts it")
    checked = " and ".join(f"{what} {'loaded' if what == 'the firewall' else 'in place'}" for what in current)
    again = revived_start(revived, boot_id, began)
    how = (f"; the refresh timer started it again at {_clock(again)}, after a start it refused "
           f"({again.get('why') or 'a check failed'})" if again else "")
    return (target, "PASS", f"{AGENT_USER}'s user manager started at {show.get('ExecMainStartTimestamp') or '?'}, "
                            f"after its checks found {checked}{how}; a failed check keeps it, T3 and every "
                            "agent down")


def _setup_hint() -> str:
    from .launcher import setup_sudo
    return setup_sudo()
