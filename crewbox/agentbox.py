"""Run commands as the agentbox account.

Every crewbox step outside `server setup`'s four root steps runs here, through
`sudo -u agentbox` with XDG_RUNTIME_DIR set so `systemctl --user` reaches
agentbox's own systemd. crewbox never asks for more than that: when the member
runs crewbox as themselves, sudo may ask for their password the first time.

Agents can write to agentbox's own ~/.local/bin, so crewbox never lets a program
found there answer for it. Its own helpers (python3, sh, systemctl, ...)
run by absolute path from root-owned system folders, with PATH set to those
folders only. Only T3 Code, Claude Code and Codex, which live in ~/.local/bin by
design, are found through agentbox's PATH.

Those three, the vendors' installers, git (whose hooks and config agents can
write) and anything else run with agentbox's PATH run as services of agentbox's
own user manager, with the limits agents have (`limits.LIMITS`):
`systemd-run --user --wait --pipe --collect`, as a oneshot unit, so a command
killed by a signal never reads as success (both measured). They
carry the limits themselves too, so they hold before setup has restarted the
manager with its drop-in. If the manager isn't running (it refuses to start
without the firewall), they fail; crewbox never runs them outside it.
crewbox's own small helpers (`python3 -I -c` with crewbox's code, coreutils)
still run directly through sudo: nothing an agent wrote runs in them.

One rule holds that for every call site: `Agentbox.argv` refuses to build a command line
that runs a tool, or anything with agentbox's PATH, outside the manager; `system_program` takes a program only
from a path root alone can change, all the way up; and a helper of crewbox's that starts a program runs under
the manager, unless its caller names the system programs it starts (`starts=`). Each run is logged
(`Agentbox.runs`), so `check`'s "commands crewbox runs" row covers every run it made, and the commands crewbox
prints for the member to paste run agentbox's programs the same way (`managed_command`).
"""

from __future__ import annotations

import ast
import json
import os
import pwd
import re
import secrets
import shlex
import stat
import subprocess
from dataclasses import dataclass, field
from functools import lru_cache

from . import AGENT_USER, launcher, limits
from .ui import (CONTROL_MARKS, DISPLAY_MARKS, Checked, CrewboxError, Theirs, flush_typed, raw_text, say, shell_word,
                 shown, their_json, theirs)

# Root-owned folders crewbox takes its helper programs from, and the PATH those
# helpers run with. agentbox's ~/.local/bin is never on it.
SYSTEM_DIRS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
SYSTEM_PATH = "/usr/bin:/bin"
# The programs agentbox installs for itself in ~/.local/bin: found through its own PATH.
TOOL_COMMANDS = frozenset({"t3", "claude", "codex"})
# System programs that run code or settings agents can write: git's hooks, and its config's fsmonitor, ssh and
# credential commands, in a repository agents can change. They run under the manager too, like the tools.
RUNS_AGENTS_CODE = frozenset({"git"})
# The programs of crewbox's own that may have the member's terminal: `true`, so sudo can ask for the member's
# password there (never a program of agentbox's).
OWN_ON_TERMINAL = frozenset({"true"})
# The transient units crewbox's runs under agentbox's manager are named crewbox-<program>-<random>.service.
UNIT_PREFIX = "crewbox-"
# Past crewbox's own timeout, a unit's start times out by itself: a backstop if crewbox is killed meanwhile.
UNIT_GRACE = 60
NO_MANAGER = "Failed to connect to bus"
# Whether a helper's source can start a program is judged from its syntax, by a list of what
# is allowed: the modules a helper outside the manager may import, and for each the attributes it may use, none of
# which starts a program or reaches a module that does. Anything else (another module, a module passed around as a
# value, a dunder, eval, exec, getattr, help) counts as starting one. `starts_programs` applies it; a test checks
# that no listed attribute but the submodules named here is a module.
_SAFE_ATTRS: dict[str, frozenset[str]] = {name: frozenset(attrs.split()) for name, attrs in {
    "os": "O_APPEND O_CLOEXEC O_CREAT O_DIRECTORY O_EXCL O_NOFOLLOW O_NONBLOCK O_RDONLY O_RDWR O_WRONLY R_OK W_OK "
          "X_OK F_OK access chmod close environ fchmod fdopen fstat fsync getgroups getpid getppid getuid geteuid "
          "getgid getegid getxattr isatty kill listdir lstat makedirs mkdir open path read readlink replace rename "
          "rmdir remove scandir stat umask uname unlink walk write sep devnull",
    "os.path": "basename dirname exists getsize getmtime isdir isfile islink join lexists realpath normpath abspath "
               "split splitext commonpath relpath",
    "sys": "argv exit stderr stdin stdout version_info maxsize platform",
    "json": "JSONDecodeError dumps dump load loads",
    "re": "compile findall finditer fullmatch match search split sub escape IGNORECASE MULTILINE DOTALL ASCII error",
    "stat": "S_IMODE S_ISDIR S_ISFIFO S_ISGID S_ISLNK S_ISREG S_ISSOCK S_ISUID S_ISVTX S_ISCHR S_ISBLK",
    "time": "monotonic sleep strftime time gmtime localtime",
    "errno": "EACCES EAGAIN ENOENT EPERM EEXIST ENOTDIR EISDIR ELOOP errorcode",
    "base64": "b64encode b64decode urlsafe_b64decode urlsafe_b64encode",
    "binascii": "Error",
    "hashlib": "md5 sha256",
    "shutil": "copy2 rmtree",
    "glob": "glob has_magic",
    "shlex": "split quote",
    "struct": "pack pack_into unpack unpack_from calcsize error",
    "socket": "AF_INET AF_INET6 AF_UNIX AI_NUMERICHOST IPPROTO_IPV6 SOCK_DGRAM SOCK_STREAM SOL_SOCKET getaddrinfo "
              "socket timeout error gaierror IPV6_RECVERR SO_BINDTODEVICE",
    "signal": "Signals",
    "tempfile": "mkdtemp mkstemp",
    "uuid": "uuid4",
    "datetime": "datetime timezone date timedelta",
    "argparse": "ArgumentParser",
    "fcntl": "LOCK_EX LOCK_NB LOCK_UN LOCK_SH flock",
    "urllib": "error parse request",
    "urllib.error": "HTTPError URLError",
    "urllib.parse": "quote urlencode urlsplit urlparse",
    "urllib.request": "HTTPRedirectHandler Request build_opener urlopen",
}.items()}
# Builtins that run text as code, reach any attribute or start a program (`help` starts a pager).
_UNSAFE_BUILTINS = frozenset({"eval", "exec", "compile", "__import__", "getattr", "setattr", "delattr", "vars",
                              "globals", "locals", "breakpoint", "help", "__builtins__", "open_code"})


def starts_programs(source: str) -> bool:
    """Whether crewbox's helper `source` might start a program: True unless every module it imports, and
    every attribute it takes of one, is on `_SAFE_ATTRS`, a module is never used but by taking an attribute, and it
    uses no dunder and none of `_UNSAFE_BUILTINS`. Source that doesn't parse counts as starting one."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return True
    modules: dict[str, str] = {}  # a name in the source -> the module it is
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in _SAFE_ATTRS:
                    return True
                if alias.asname:
                    modules[alias.asname] = alias.name
                else:
                    modules[alias.name.split(".")[0]] = alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom):
            if node.module == "__future__" and not node.level:
                continue
            if node.level or node.module not in _SAFE_ATTRS:
                return True
            for alias in node.names:
                if alias.name not in _SAFE_ATTRS[node.module] or f"{node.module}.{alias.name}" in _SAFE_ATTRS:
                    return True  # `from os import path` would be a module used as a value
    based: set[int] = set()  # the Name nodes that are the base of a module's attribute chain, checked here
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" \
                and 2 <= len(node.args) <= 3 and not node.keywords and isinstance(node.args[0], ast.Name) \
                and node.args[0].id in modules and isinstance(node.args[1], ast.Constant):
            # `getattr(socket, "IPV6_RECVERR", 25)`: a constant a module may lack, judged as `socket.IPV6_RECVERR`
            name, module = node.args[1].value, modules[node.args[0].id]
            if not isinstance(name, str) or name not in _SAFE_ATTRS.get(module, ()) or f"{module}.{name}" in _SAFE_ATTRS:
                return True
            based.update({id(node.args[0]), id(node.func)})
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__") and node.attr != "__name__":  # `type(error).__name__` is only text
                return True
            chain, base = [], node
            while isinstance(base, ast.Attribute):
                chain.append(base.attr)
                base = base.value
            if isinstance(base, ast.Name) and base.id in modules and id(base) not in based:
                based.add(id(base))
                module = modules[base.id]
                for attr in reversed(chain):
                    if attr not in _SAFE_ATTRS.get(module, ()):
                        return True
                    if f"{module}.{attr}" not in _SAFE_ATTRS:
                        break  # a value, not a module: what follows is that value's own (no dunder: above)
                    module = f"{module}.{attr}"
                else:
                    return True  # the chain ends on a module (`p = os.path`), which is then used as a value
        elif isinstance(node, ast.Name) and id(node) not in based:
            if node.id in _UNSAFE_BUILTINS or (node.id.startswith("__") and node.id != "__name__"):
                return True
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in modules and id(node) not in based:
            return True  # a module passed, stored or rebound: what's taken of it later can't be judged
    return False
OUTSIDE = "crewbox runs it only as a service of agentbox's user manager"
# The one shell script crewbox runs as agentbox outside its manager (Agentbox.makedirs): mkdir, chmod, nothing else.
MAKEDIRS_SCRIPT = 'umask 077 && mkdir -p -- "$1" && chmod "$2" -- "$1"'
SUDO_LISTING = frozenset({"-n", "-l", "--non-interactive", "--list"})
# `systemctl --user` as agentbox only with crewbox's own verbs, on one service.
USER_SYSTEMCTL_VERBS = frozenset({"is-active", "start", "stop"})
_SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._-]{0,99}\.service")
# ... and `systemd-run --user` only as a service (never --scope, which gets none of the service limits),
# with these options alone, as `Agentbox.argv` and check's plain-service probe run it.
RUN_FLAGS = frozenset({"--user", "--wait", "--pipe", "--quiet", "--collect"})
RUN_VALUES = ("--unit=" + UNIT_PREFIX, "--description=crewbox", "--working-directory=/")
RUN_PROPERTY = re.compile(r"(Type=oneshot|TimeoutStartSec=\d{1,7})")
_PYTHON = re.compile(r"python3(\.\d+)?")


def outside_refusal(program: str, args: list[str], starts_checked: bool = False) -> str | None:
    """Whether this whole command line may run as agentbox outside its user manager. None if it is one of
    the few crewbox runs there, each a system program that runs nothing agents can write; else why not.

    It is a list of what is allowed, not of what isn't: `env`, `sh -c` with another script, `xargs`, `find -exec`,
    `timeout`, `nice`, `sudo` with a command, `runuser`, `python3` without `-I`, awk, git and agentbox's own
    programs all run something named in their arguments, so none of them runs here."""
    name = os.path.basename(program)
    if name in ("true", "atq") and not args:
        return None
    if name in ("rm", "mv", "chmod"):
        return None  # they change files; none runs a program
    if (name, args) in (("crontab", ["-l"]), ("passwd", ["-S"])):
        return None
    if name == "sudo" and args and all(a in SUDO_LISTING for a in args):
        return None  # lists agentbox's sudo rights; runs no command
    if name == "systemctl" and len(args) == 3 and args[0] == "--user" and args[1] in USER_SYSTEMCTL_VERBS \
            and _SERVICE.fullmatch(args[2]):
        return None  # asks agentbox's manager about one service, or starts or stops it there
    if name == "systemd-run" and _managed_run(args):
        return None  # what it runs is a service of agentbox's manager
    if name in ("sh", "dash") and args[:2] == ["-c", MAKEDIRS_SCRIPT]:
        return None
    if _PYTHON.fullmatch(name) and args[:2] == ["-I", "-c"] and len(args) > 2:
        if starts_programs(args[2]) and not starts_checked:
            return "crewbox's own code that starts a program, without naming what it starts (Agentbox.python)"
        return None
    # No command line in the message: its arguments may be agentbox's (raw here, as the program gets them).
    return (f"the program {shown(name)}, with those arguments, isn't one of the commands crewbox runs as agentbox "
            "outside its manager")


def _managed_run(args: list[str]) -> bool:
    """Whether `systemd-run` with these arguments runs a service of agentbox's user manager, with only the options
    crewbox's own runs use: never a scope, a terminal or a shell, another manager or account."""
    if "--" not in args or args.index("--") == len(args) - 1:
        return False
    options = args[:args.index("--")]
    if "--user" not in options:
        return False
    allowed = set(limits.unit_properties()[1::2])
    i = 0
    while i < len(options):
        option = options[i]
        if option in RUN_FLAGS or option.startswith(RUN_VALUES):
            i += 1
        elif option in ("-p", "--property") and i + 1 < len(options) and (
                RUN_PROPERTY.fullmatch(options[i + 1]) or options[i + 1] in allowed):
            i += 2
        elif option in ("-E", "--setenv") and i + 1 < len(options) and "=" in options[i + 1]:
            i += 2
        else:
            return False
    return True


def _arg(value) -> str:
    """A value of agentbox's (a path in its home, a T3 id) as an argument to a program: its raw text, which goes
    to the program, never to the screen. A string holding the display form's marks (an f-string made with a Theirs)
    would hand the program text crewbox never meant: refused."""
    if isinstance(value, Checked) and DISPLAY_MARKS.search(raw_text(value)):
        # A Checked is printable ASCII (`checked`), so marks in its text mean it was built from a display form
        # (A helper given such a path once found nothing there instead of stopping.)
        raise CrewboxError("crewbox built an argument from agentbox's text in its display form (a bug in crewbox): "
                           "nothing was run")
    if isinstance(value, (Theirs, Checked)):
        return raw_text(value)  # A Checked env value would have reached `argv`'s f"{key}={value}" marked
    if isinstance(value, str) and DISPLAY_MARKS.search(value):
        raise CrewboxError("crewbox built an argument from agentbox's text in its display form (a bug in crewbox): "
                           "nothing was run")
    return value


def _args(cmd) -> list[str]:
    return [_arg(a) for a in cmd]


def unit_name(program: str) -> str:
    base = re.sub(r"[^A-Za-z0-9]", "", os.path.basename(program))[:16] or "run"
    return f"{UNIT_PREFIX}{base}-{secrets.token_hex(4)}.service"


def unit_arg(arg: str) -> str:
    """systemd expands $NAME and ${NAME} in a service's command line (measured on systemd 249 and 255);
    $$ is a literal $. Specifiers (%) are left alone in a command line sent over D-Bus."""
    return arg.replace("$", "$$")


def _root_owned(path: str) -> bool:
    """The file and its folder belong to root and nobody else can write to them."""
    try:
        for p in (os.path.realpath(path), os.path.dirname(os.path.realpath(path))):
            st = os.stat(p)
            if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                return False
    except OSError:
        return False
    return True


def _walk(path: str, depth: int = 0) -> str | None:
    """The real path of `path` if root alone can change every step to it, else None.

    Walked as given, with lstat, from `/`: each folder on the way and the file are root's and no group or other
    account may write them, and a link on the way is root's, in such a folder, and is followed the same way. So
    a link in a folder someone else owns fails, whatever it points at (`os.path.realpath` first hid it)."""
    if not os.path.isabs(path) or depth > 40:
        return None
    current = "/"
    try:
        st = os.lstat(current)
        if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return None
        for part in path.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                current = os.path.dirname(current)
                continue
            step = os.path.join(current, part)
            st = os.lstat(step)
            if st.st_uid != 0:
                return None
            if stat.S_ISLNK(st.st_mode):
                target = os.readlink(step)
                resolved = _walk(target if os.path.isabs(target) else os.path.join(current, target), depth + 1)
                if resolved is None:
                    return None
                current = resolved
            elif st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                return None
            else:
                current = step
    except OSError:
        return None
    return current


def trusted_path(path: str) -> bool:
    """Only root can change it: the path as given, each folder on the way, the file and any link on the way belong
    to root, and no group or other account may write any of them (`_walk`). agentbox's home, a folder agentbox
    owns, /tmp, and a link to a root program in any of them all fail."""
    return _walk(path) is not None


@lru_cache(maxsize=None)
def system_program(name: str) -> str:
    """The absolute path of a system program, from root-owned folders only (never any PATH). An absolute name is
    taken only if root alone can change it, all the way along the path as given.
    The path is returned as given, so a program that reads its own name (`sh` as dash or bash) runs as named:
    only root can change where it leads."""
    if os.path.isabs(name):
        if os.path.isfile(name) and os.access(name, os.X_OK) and trusted_path(name):
            return name
        raise CrewboxError(f"crewbox runs only programs root alone can change, and {shown(name)} isn't one.")
    for folder in SYSTEM_DIRS:
        path = os.path.join(folder, name)
        if os.path.isfile(path) and os.access(path, os.X_OK) and trusted_path(path):
            return path
    raise CrewboxError(f"crewbox needs the program {shown(name)}, but it is not installed in {', '.join(SYSTEM_DIRS)}.")


# crewbox's own placeholders, readable in the README's commands (`<uid>`): only in crewbox's own words.
_PLACEHOLDER = re.compile(r"<[a-z][a-z ]*>")
_SAFE_WORD = re.compile(r"[\w@%+=:,./-]+", re.ASCII)


def _own_word(text: str) -> str:
    """One of crewbox's own words in a printed command: a <placeholder> stays readable; anything else is quoted."""
    return text if _SAFE_WORD.fullmatch(_PLACEHOLDER.sub("x", text)) else shell_word(text)


def managed_command(user: str, uid, home: str, program: str, args: list[str],
                    env: dict[str, str] | None = None) -> str:
    """A command for the member to paste that runs one of agentbox's programs as a service of agentbox's user
    manager, as crewbox runs them, never through plain sudo. The manager's own limits hold for it
    (check's "agentbox's services" rows try a plain service like this one); if the manager isn't running, it fails
    with "Failed to connect to bus" and runs nothing.

    The environment's values (a folder in agentbox's home, a homePath in its T3 settings) and the
    arguments are each one quoted word (`ui.shell_word`), so no text of agentbox's is read by the member's shell; a
    value with a control character raises `ui.Unprintable`. Only crewbox's own words keep a `<placeholder>`."""
    words = [_own_word(p) for p in ("sudo", "-u", user, f"XDG_RUNTIME_DIR=/run/user/{uid}", "systemd-run", "--user",
                                    "--wait", "--pipe", "--collect", "--quiet", f"--working-directory={home}")]
    for key, value in (env or {}).items():
        words += ["-E", shell_word(Theirs(key + "=") + value if isinstance(value, Theirs) else f"{key}={value}")]
    words += ["--", shell_word(program), *(shell_word(unit_arg(a)) for a in args)]
    return " ".join(words)


# Small programs run as agentbox with `python3 -I -c`. They read their input
# from argv (paths, never secrets) or stdin (file contents, tokens).
_READ_FILE = r"""
import sys
try:
    with open(sys.argv[1], "rb") as f:
        sys.stdout.buffer.write(f.read())
except FileNotFoundError:
    sys.exit(3)
"""

_WRITE_FILE = r"""
import os, sys, shutil, time
path, mode, backup = sys.argv[1], int(sys.argv[2], 8), sys.argv[3]
data = sys.stdin.buffer.read()
directory = os.path.dirname(path)
os.umask(0o077)
os.makedirs(directory, mode=0o700, exist_ok=True)
if backup != "-" and os.path.exists(path):
    suffix = time.strftime("%Y%m%d-%H%M%S") if backup == "stamp" else backup
    backup_path = f"{path}.crewbox-{suffix}.bak"
    shutil.copy2(path, backup_path)
    os.chmod(backup_path, 0o600)
    print(backup_path)
tmp = f"{path}.crewbox-tmp-{os.getpid()}"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
with os.fdopen(fd, "wb") as f:
    f.write(data)
os.chmod(tmp, mode)
os.replace(tmp, path)
"""

_STAT = r"""
import json, os, sys, stat
out = {}
for p in sys.argv[1:]:
    try:
        st = os.stat(p)
        out[p] = {"mode": stat.S_IMODE(st.st_mode), "dir": stat.S_ISDIR(st.st_mode), "size": st.st_size}
    except FileNotFoundError:
        out[p] = None
print(json.dumps(out))
"""


@dataclass
class Run:
    """One run crewbox made as agentbox: what it started, and whether as a service of agentbox's user manager.
    Outside the manager it is always a system program (or crewbox's own code in one): `argv` sees to that."""
    what: str
    managed: bool


@dataclass
class Agentbox:
    user: str
    uid: int
    gid: int
    home: str
    runs: list = field(default_factory=list, repr=False, compare=False)

    @classmethod
    def lookup(cls, user: str = AGENT_USER) -> "Agentbox":
        try:
            pw = pwd.getpwnam(user)
        except KeyError as exc:
            raise CrewboxError(
                f"There is no '{user}' account on this host. Run `{launcher.setup_sudo()}` first."
            ) from exc
        return cls(user=user, uid=pw.pw_uid, gid=pw.pw_gid, home=pw.pw_dir)

    @property
    def runtime_dir(self) -> str:
        return f"/run/user/{self.uid}"

    @property
    def path(self) -> str:
        return f"{self.home}/.local/bin:/usr/local/bin:/usr/bin:/bin"

    def path_in_home(self, *parts: str) -> str:
        return os.path.join(self.home, *parts)

    def managed(self, cmd: list[str], tool_path: bool | None = None) -> bool:
        """Whether crewbox runs this under agentbox's user manager by default: T3, Claude Code and Codex, git, and
        anything run with agentbox's PATH (the installers, `command -v`)."""
        return cmd[0] in TOOL_COMMANDS or os.path.basename(cmd[0]) in RUNS_AGENTS_CODE or tool_path is True

    def argv(self, cmd: list[str], env: dict[str, str] | None = None, *,
             tool_path: bool | None = None, unit: str | None = None, timeout: float | None = None,
             starts_checked: bool = False) -> list[str]:
        """The full command line: sudo to agentbox, then a clean, known environment.

        T3 Code, Claude Code and Codex are found through agentbox's PATH. Every other
        program is a crewbox helper: it runs by absolute path from a root-owned system
        folder, with PATH set to the system folders only, so nothing an agent puts in
        ~/.local/bin can stand in for it. `tool_path=True` gives a helper agentbox's
        PATH all the same (the vendors' installers, which put the tools there).

        With `unit`, the command runs as that transient service of agentbox's user manager, with the
        limits agents have, the same variables (`-E`), and $ kept literal in its arguments. Without one, a
        tool or agentbox's PATH is refused: that is the one way crewbox's code could run a program agents can
        write outside the manager. The whole command line is judged, not its first word:
        only what `outside_refusal` allows runs outside the manager.
        """
        cmd = _args(cmd)
        env = {k: _arg(v) for k, v in (env or {}).items()}
        tool = cmd[0] in TOOL_COMMANDS
        program = cmd[0] if tool else system_program(cmd[0])
        use_tool_path = tool if tool_path is None else tool_path
        if unit is None and (tool or use_tool_path or os.path.basename(program) in RUNS_AGENTS_CODE):
            raise CrewboxError(f"Running {shown(cmd[0])} as {self.user} would run a program agents can write: {OUTSIDE}.")
        if unit is None:
            why = outside_refusal(program, list(cmd[1:]), starts_checked)
            if why:
                raise CrewboxError(f"crewbox refused to run it: {shown(why)}: {OUTSIDE}.")
        assignments = [
            f"HOME={self.home}",
            f"USER={self.user}",
            f"LOGNAME={self.user}",
            f"XDG_RUNTIME_DIR={self.runtime_dir}",
            f"PATH={self.path if use_tool_path else SYSTEM_PATH}",
            "LANG=C.UTF-8",
        ]
        for key, value in (env or {}).items():
            assignments.append(f"{key}={value}")
        prefix: list[str] = []
        if os.geteuid() != self.uid:
            prefix = [system_program("sudo"), "-u", self.user, "-H", "--"]
        if unit is None:
            return prefix + [system_program("env"), "-i", "-C", self.home, *assignments, program, *cmd[1:]]
        # systemd-run finds a bare program name through its own PATH (agentbox's, for the tools) and sends the
        # unit its absolute path. The description keeps the arguments out of agentbox's journal.
        run = [system_program("systemd-run"), "--user", "--wait", "--pipe", "--collect", "--quiet",
               f"--unit={unit}", f"--description=crewbox: {os.path.basename(program)}",
               "-p", "Type=oneshot", f"--working-directory={self.home}", *limits.unit_properties()]
        if timeout:
            run += ["-p", f"TimeoutStartSec={int(timeout) + UNIT_GRACE}"]
        for assignment in assignments:
            run += ["-E", assignment]
        run += ["--", program, *(unit_arg(a) for a in cmd[1:])]
        return prefix + [system_program("env"), "-i", "-C", self.home, *assignments[:6], *run]

    def run(
        self,
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        input: str | bytes | None = None,
        capture: bool = True,
        timeout: float | None = None,
        no_stdin: bool = False,
        tool_path: bool | None = None,
        managed: bool | None = None,
        what: str | None = None,
        terminal: bool = False,
        pty: bool = False,
        mark: str | None = None,
        starts_checked: bool = False,
    ) -> subprocess.CompletedProcess:
        """Run a command as agentbox. With capture=False its output is shown as it comes, each line marked as the
        program's own (`  t3 | ...`) through `ui.theirs` (kept on one line, cleaned and cut, so no line of
        it reads as crewbox's; no escape sequence of it reaches the member's terminal). `mark` names the
        program in that mark (by default the command's name).

        pty=True runs it on a pseudo-terminal crewbox owns (`t3 up --connect` signs in there): it sees a
        terminal, nothing the member types reaches it, and its output is relayed as above. terminal=True gives the
        member's terminal itself, and is only for crewbox's own `true` (sudo asks for the member's password there):
        never for a program of agentbox's.

        Its input is /dev/null unless it is given input: a relayed run never reads the member's terminal,
        and no_stdin=True says so for any run. On a timeout or Ctrl-C its unit is stopped: signalling
        systemd-run doesn't stop it.
        """
        if terminal and (cmd[0] in TOOL_COMMANDS or tool_path or managed or capture or pty or
                         cmd[0] not in OWN_ON_TERMINAL):
            raise CrewboxError(f"crewbox gives the member's terminal to its own `true` only, never to "
                               f"{shown(cmd[0])}.")
        cmd = _args(cmd)
        if isinstance(input, Theirs):
            input = input.raw  # agentbox's text back to agentbox's program
        elif isinstance(input, str) and CONTROL_MARKS.search(input):  # (agentbox's own file may hold any character)
            raise CrewboxError("crewbox built a program's input from agentbox's text in its display form (a bug in "
                               "crewbox): nothing was run")
        text = not isinstance(input, bytes)
        if managed is None:
            managed = self.managed(cmd, tool_path)
        if pty:
            # No colours and no progress drawing: they would show as `?`.
            env = {"TERM": "dumb", "NO_COLOR": "1", **(env or {})}
        unit = unit_name(cmd[0]) if managed else None
        argv = self.argv(cmd, env, tool_path=tool_path, unit=unit, timeout=timeout, starts_checked=starts_checked)
        self.runs.append(Run(what or os.path.basename(cmd[0]), bool(managed)))
        label = mark or os.path.basename(cmd[0])
        # Whose text the output is, for the line it is shown on: the program's, or agentbox's data.
        source = mark or (label if managed or cmd[0] in TOOL_COMMANDS else "agentbox")
        if pty:
            try:
                return self._run_on_pty(argv, cmd, unit, timeout, label)
            finally:
                flush_typed()  # Keys typed while it ran answer nothing of crewbox's
        relay = not capture and not terminal
        pipe = subprocess.PIPE if capture or relay else None
        # A run whose output is relayed reads /dev/null, never the member's terminal (only `true` has it).
        quiet = no_stdin or relay or (managed and capture)
        stdin = subprocess.PIPE if input is not None else (subprocess.DEVNULL if quiet else None)
        try:
            proc = subprocess.Popen(
                argv,
                stdin=stdin,
                stdout=pipe,
                stderr=subprocess.STDOUT if relay else pipe,
                text=text,
                # Text that isn't UTF-8 can't stop crewbox; it shows as an escape.
                errors="replace" if text else None,
                cwd="/",
            )
        except FileNotFoundError as exc:
            raise CrewboxError(f"Could not start {shown(cmd[0])} as {self.user}: {theirs(exc)}") from exc
        try:
            if relay:
                stdout, stderr = self._relay(proc, timeout, label), None
            else:
                stdout, stderr = proc.communicate(input=input, timeout=timeout)
        except subprocess.TimeoutExpired:
            self._stop(proc, unit, relay)
            raise CrewboxError(f"The command {shown(' '.join(cmd[:3]))} (as {self.user}) did not finish within "
                               f"{timeout:.0f} s.")
        except KeyboardInterrupt:
            self._stop(proc, unit, relay)
            raise
        finally:
            if relay:
                flush_typed()  # Keys typed while it ran answer nothing of crewbox's
        if unit and proc.returncode < 0:
            # sudo or systemd-run ended by a signal (a Ctrl-C only they saw, say); the unit runs on without them.
            self._stop_unit(unit)
        said = stderr.decode("utf-8", "replace") if isinstance(stderr, bytes) else (stderr or "")
        # The program's own stderr shares the stream with systemd-run's, so a program of agentbox's could
        # print the words itself; the system's manager, asked as the member, says whether the manager runs.
        if managed and proc.returncode != 0 and NO_MANAGER in said and not self.manager_running():
            raise CrewboxError(f"{self.user}'s user manager isn't running, so crewbox can't run {shown(cmd[0])} "
                               f"under it (it never runs it outside). `crewbox check` says why; if the firewall or the "
                               f"lock failed, it stays down until they're in place.")
        # What agentbox's run printed is agentbox's text where crewbox reads it.
        return subprocess.CompletedProcess(argv, proc.returncode, _theirs_or_none(stdout, source),
                                           _theirs_or_none(stderr, source))

    def manager_running(self) -> bool:
        """Whether agentbox's user manager (`user@<uid>.service`) is active, asked of the system's manager with
        crewbox's own `systemctl`, as the member or root: nothing of agentbox's answers it."""
        try:
            result = subprocess.run([system_program("systemctl"), "is-active", f"user@{self.uid}.service"],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired, CrewboxError):
            return False
        return (result.stdout or "").strip() == "active"

    @staticmethod
    def _relay(proc: subprocess.Popen, timeout: float | None, label: str) -> None:
        """Show a run's output line by line, each through `ui.theirs` marked with `label` (universal newlines
        turn a lone CR into a new line), until it ends or `timeout` passes (subprocess.TimeoutExpired)."""
        import threading

        stopped = threading.Event()
        showing = threading.Lock()  # a line is checked and shown whole, or not at all, before the run returns

        def show():
            for line in proc.stdout:
                with showing:
                    if stopped.is_set():  # Nothing of it is shown once the run has returned
                        break
                    say(theirs(line.rstrip("\n"), mark=label))
        reader = threading.Thread(target=show, daemon=True)
        reader.start()
        try:
            proc.wait(timeout=timeout)
            reader.join(timeout=5)
        finally:
            with showing:
                stopped.set()
        if not reader.is_alive():
            # Read to its end, so closed here; left to the collector, Python's warning about it (shown under
            # unittest) cut a row of the hostile-output site that relays `t3 update`.
            proc.stdout.close()
        return None

    def _run_on_pty(self, argv: list[str], cmd: list[str], unit: str | None, timeout: float | None,
                    label: str) -> subprocess.CompletedProcess:
        """Run on a pseudo-terminal crewbox opens and alone holds the other end of. The command starts in a session
        of its own, so neither it nor sudo has the member's terminal (a program of agentbox's never gets
        it); its window size is the member's, so its lines wrap as they would there. Nothing is ever written to
        it: no keystroke of the member's reaches the program. Each line it prints is relayed through `ui.theirs`."""
        import fcntl
        import select
        import termios
        import time

        master, slave = os.openpty()
        try:
            size = fcntl.ioctl(1, termios.TIOCGWINSZ, b"\0" * 8)
            fcntl.ioctl(slave, termios.TIOCSWINSZ, size)
        except OSError:
            pass
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~termios.ECHO  # nothing is typed into it, and nothing is echoed back
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        try:
            proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, cwd="/", start_new_session=True)
        except FileNotFoundError as exc:
            os.close(master)
            os.close(slave)
            raise CrewboxError(f"Could not start {shown(cmd[0])} as {self.user}: {theirs(exc)}") from exc
        os.close(slave)
        relay = PtyLines(label)
        deadline = None if timeout is None else time.monotonic() + timeout
        ended_at = None
        try:
            while True:
                now = time.monotonic()
                if deadline is not None and now > deadline:
                    raise subprocess.TimeoutExpired(argv, timeout)
                if ended_at is None and proc.poll() is not None:
                    ended_at = now
                # Once the command has ended, what is already written is read, and nothing more is waited for: a
                # process of agentbox's could hold the terminal open.
                if ended_at is not None and now - ended_at > 0.5:
                    break
                ready, _, _ = select.select([master], [], [], 0.2)
                if not ready:
                    relay.idle()
                    continue
                try:
                    chunk = os.read(master, 4096)
                except OSError:  # EIO: every holder of the other end has closed it
                    chunk = b""
                if not chunk:
                    if ended_at is not None or proc.poll() is not None:
                        break
                    time.sleep(0.1)
                    continue
                relay.feed(chunk)
        except subprocess.TimeoutExpired:
            self._stop(proc, unit, True)
            raise CrewboxError(f"The command {shown(' '.join(cmd[:3]))} (as {self.user}) did not finish within "
                               f"{timeout:.0f} s.")
        except KeyboardInterrupt:
            self._stop(proc, unit, True)
            raise
        finally:
            relay.flush()
            os.close(master)
        proc.wait()
        if unit and proc.returncode < 0:
            self._stop_unit(unit)
        return subprocess.CompletedProcess(argv, proc.returncode, None, None)

    def _stop(self, proc: subprocess.Popen, unit: str | None, relay: bool = False) -> None:
        """End a run crewbox started: its unit first (by the name crewbox gave it), then the process itself.
        Only this process and this unit, both crewbox's own, are ever signalled. Each wait has a time limit:
        after SIGKILL crewbox waits for sudo alone, never for the pipes, which a process of agentbox's that
        sudo started can keep open."""
        if unit:
            self._stop_unit(unit)

        def ended(seconds: float) -> bool:
            try:
                proc.wait(timeout=seconds) if relay else proc.communicate(timeout=seconds)
                return True
            except subprocess.TimeoutExpired:
                return False
        if ended(15):
            return
        # SIGTERM next: sudo passes it on to the command, so nothing is left behind.
        proc.terminate()
        if ended(15):
            return
        proc.kill()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            pass
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if pipe:
                    pipe.close()
            except OSError:
                pass

    def _stop_unit(self, unit: str) -> None:
        try:
            subprocess.run(self.argv(["systemctl", "--user", "stop", unit]), stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60, cwd="/")
        except (OSError, subprocess.SubprocessError):
            pass

    def python(self, source: str, args: list[str] | None = None, *, input: str | bytes | None = None,
               timeout: float | None = 120, managed: bool = False,
               starts: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
        """crewbox's own code as agentbox. `managed=True` when it runs a program agents can write (Claude's
        `auth status`, the WSL probe's Windows program), or must run exactly as those do (check's limits probe).

        A helper that starts a program and runs outside the manager must name every program it starts
        (`starts`): each must be one root alone can change (the WSL probe started a file agentbox could
        swap, outside the manager)."""
        starter = starts_programs(source)
        if starter and not managed:
            if not starts:
                raise CrewboxError(f"a helper of crewbox's that starts a program would run as {self.user} outside its "
                                   f"user manager without naming what it starts: {OUTSIDE}.")
            for program in starts:
                if not (os.path.isabs(program) and trusted_path(program)):
                    raise CrewboxError(f"a helper of crewbox's would start {program} as {self.user} outside its user "
                                       f"manager, and root alone can't change it: {OUTSIDE}.")
        what = ("crewbox's code, starting a program" if starter and managed else
                "crewbox's code, starting system programs" if starter else "crewbox's code")
        return self.run(["python3", "-I", "-c", source, *(args or [])], input=input, timeout=timeout,
                        managed=managed, what=what, starts_checked=starter and not managed)

    def can_sudo(self) -> bool:
        """True when this process can act as agentbox (asks for a sudo password if needed)."""
        result = self.run(["true"], capture=False, timeout=120, terminal=True)
        return result.returncode == 0

    def require(self) -> None:
        if not self.can_sudo():
            raise CrewboxError(
                f"Could not run commands as {self.user}. crewbox uses `sudo -u {self.user}`; "
                "your account needs to be allowed to do that (members in the sudo group are)."
            )

    # --- files in agentbox's home -------------------------------------------------

    def read_file(self, path: str) -> str | None:
        result = self.python(_READ_FILE, [path])
        if result.returncode == 3:
            return None
        if result.returncode != 0:
            raise CrewboxError(f"Could not read {shown(path)} as {self.user}: {theirs(result.stderr.strip())}")
        return result.stdout

    def write_file(self, path: str, content: str, mode: int = 0o600, backup: bool | str = False) -> str | None:
        """Write a file atomically as agentbox. Returns the backup path, if one was made.

        backup=True keeps a time-stamped copy of the old file; a string names a single
        copy that is overwritten each time (`<file>.crewbox-<name>.bak`).
        """
        how = "stamp" if backup is True else (backup or "-")
        result = self.python(_WRITE_FILE, [path, oct(mode)[2:], how], input=content)
        if result.returncode != 0:
            raise CrewboxError(f"Could not write {shown(path)} as {self.user}: {theirs(result.stderr.strip())}")
        return result.stdout.strip() or None

    def stat(self, *paths: str) -> dict[str, dict | None]:
        result = self.python(_STAT, list(paths))
        if result.returncode != 0:
            raise CrewboxError(f"Could not inspect files as {self.user}: {theirs(result.stderr.strip())}")
        return their_json(result.stdout)

    def makedirs(self, path: str, mode: int = 0o700) -> bool:
        """Create a folder as agentbox. Returns True if it was created."""
        if self.stat(path)[path] is not None:
            return False
        # umask 077 so parent folders mkdir -p creates are private too, not just the last one.
        result = self.run(["sh", "-c", MAKEDIRS_SCRIPT, "sh", path, oct(mode)[2:]])
        if result.returncode != 0:
            raise CrewboxError(f"Could not create {shown(path)}: {theirs(result.stderr.strip())}")

        return True

    # --- programs agentbox runs -----------------------------------------------------

    def has_command(self, name: str) -> bool:
        """Whether agentbox's PATH finds `name` (T3, Claude Code, Codex). The name is passed as $1."""
        result = self.run(["sh", "-c", 'command -v "$1"', "sh", name], tool_path=True)
        return result.returncode == 0

    def t3(self, *args: str, input: str | None = None, timeout: float | None = 120,
           capture: bool = True) -> subprocess.CompletedProcess:
        return self.run(["t3", *args], input=input, timeout=timeout, capture=capture)


def _theirs_or_none(value, source: str):
    return Theirs(value, source) if isinstance(value, (str, bytes)) else value


class PtyLines:
    """Lines read from a pseudo-terminal, each shown through `ui.theirs` with the program's mark. A line ends at a
    newline or a carriage return; a partial line (a prompt) is shown once nothing more has come for a moment."""

    def __init__(self, label: str) -> None:
        import codecs
        self.label = label
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.partial = ""
        self.quiet = 0

    def feed(self, chunk: bytes) -> None:
        self.quiet = 0
        text = self.partial + self.decoder.decode(chunk)
        parts = re.split(r"\r\n|\r|\n", text)
        self.partial = parts.pop()
        for line in parts:
            self._show(line)

    def idle(self) -> None:
        self.quiet += 1
        if self.partial and self.quiet >= 3:
            self._show(self.partial)
            self.partial = ""

    def flush(self) -> None:
        self.partial += self.decoder.decode(b"", final=True)
        if self.partial:
            self._show(self.partial)
            self.partial = ""

    def _show(self, line: str) -> None:
        if line.strip():
            say(theirs(line, mark=self.label))
