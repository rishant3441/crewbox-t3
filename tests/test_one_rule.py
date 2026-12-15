"""The one rule: nothing agentbox can write runs outside agentbox's user manager.

A static sweep of crewbox's own code, the scripts it writes for root, and every command it prints for the member
to paste (fix texts, undo texts, the README and SPEC.md). It fails when:

- a helper of crewbox's that starts a program runs as agentbox outside the manager without naming the system
  programs it starts (`Agentbox.python(..., starts=)`);
- crewbox's code starts a program by any other way than a system program root alone can change, an Agentbox run
  (whose guard refuses the tools, git and agentbox's PATH outside the manager), or one of the reviewed wrappers;
- a script crewbox writes for root starts anything but an absolute path in root's own folders;
- a command crewbox prints runs, as agentbox, anything but a system program or `systemd-run --user`, or runs, as
  root, a program from agentbox's home or one agents can write.

It also catches starters reached by another name (`import subprocess as sp`, `from os import system`,
getattr, import_module), `os.popen`, `subprocess.getoutput` and asyncio's subprocesses; a system program that runs
another named in its arguments (`env`, `sudo`, `sh -c`, `xargs`, `timeout`, `nice`, `python3` without `-I`);
every `Agentbox.run` call site, judged as the guard judges it (`agentbox.outside_refusal`); and printed commands
read whole, as shell words, so `sudo -iu agentbox`, `runuser` and wrappers are seen. And an
f-string's value inside a printed command is quoted (`ui.shell_word`) or crewbox's own (`test_hostile_names.py`
tries the builders with hostile values).

The runtime guard (`Agentbox.argv`, `system_program`, `Agentbox.python`) refuses the same at the call; this sweep
catches a call site no test runs. A new call site that fits none of these fails here until it is reviewed.
"""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import ast
import glob
import os
import re
import shlex
import unittest
from unittest import mock

from crewbox import agentbox, changes, firewall, wsl

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES = sorted(p for p in glob.glob(os.path.join(ROOT, "crewbox", "*.py")) if not p.endswith("__main__.py"))
STARTERS = {("subprocess", n) for n in ("run", "Popen", "call", "check_call", "check_output", "getoutput",
                                        "getstatusoutput")} | \
           {("os", n) for n in ("system", "popen", "execv", "execve", "execvp", "execvpe", "execl", "execle",
                                "execlp", "execlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe", "spawnl", "spawnle",
                                "posix_spawn", "posix_spawnp")} | {("pty", "spawn")} | \
           {("asyncio", n) for n in ("create_subprocess_exec", "create_subprocess_shell")}  # The last four kinds
STARTER_MODULES = {m for m, _ in STARTERS}
# Starters that take one shell string: crewbox never passes one.
SHELL_STRING = {("os", "system"), ("os", "popen"), ("subprocess", "getoutput"), ("subprocess", "getstatusoutput"),
                ("asyncio", "create_subprocess_shell")}
# Programs that run another program named in their arguments: judged past, or refused.
RUNS_ITS_ARGUMENTS = {"env", "sudo", "sh", "bash", "dash", "zsh", "xargs", "timeout", "nice", "nohup", "stdbuf", "setsid",
                      "ionice", "chrt", "taskset", "flock", "runuser", "su", "doas", "pkexec", "find", "awk", "gawk",
                      "mawk", "perl", "ruby", "script", "watch", "busybox", "git", "python", "python3"}
# Programs agentbox can write or that run what agents write: never outside the manager.
AGENTS_PROGRAMS = set(agentbox.TOOL_COMMANDS) | set(agentbox.RUNS_AGENTS_CODE) | {"npm", "npx", "node", "bun", "uv",
                                                                                   "pip", "pip3"}
# What a printed command may run as agentbox outside the manager: system programs that run nothing of agentbox's.
AS_AGENT_OUTSIDE = {"crontab", "rm", "ps", "test", "ls", "stat", "cat", "true", "id"}
# Marks of agentbox's home in a printed path: its folder, the placeholders crewbox fills it from, its PATH folder.
# Programs that run a file given in their arguments: root must never be given one of agentbox's.
INTERPRETERS = re.compile(r"(python[\d.]*|bash|sh|dash|zsh|ksh|fish|perl|ruby|node|nodejs|bun|deno|php[\d.]*|lua[\d.]*|"
                          r"tclsh|Rscript|osascript|source|\.)")
AGENT_HOME = re.compile(r"/home/agentbox|\{[^}]*home[^}]*\}|~agentbox|\.local/bin")
AGENT_NAMES = re.compile(r"^(agentbox|\{(AGENT_USER|user|agent\.user|self\.user|self\.agent\.user)\})$")
# The launcher placeholders: crewbox itself, from the member's clone (the member's, never agentbox's).
LAUNCHER = re.compile(r"^\{(launcher\.)?(path|sudo|setup_sudo|_setup_sudo)\(.*\)\}$")


def aliases(tree):
    """The names one module binds to a starter's module (`import subprocess as sp`) and to a starter itself
    (`from subprocess import run as r`), so the sweep sees aliased calls."""
    modules, functions = {m: m for m in STARTER_MODULES}, {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for name in node.names:
                if name.name.split(".")[0] in STARTER_MODULES and name.asname:
                    modules[name.asname] = name.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] in STARTER_MODULES:
            root = node.module.split(".")[0]
            for name in node.names:
                if name.name == "*" or (root, name.name) in STARTERS:
                    functions[name.asname or name.name] = (root, name.name)
    return modules, functions


def starter_of(node, modules, functions):
    """(module, function) if the expression names a function that starts a program."""
    if isinstance(node, ast.Name) and node.id in functions:
        return functions[node.id]
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in modules:
        key = (modules[node.value.id], node.attr)
        return key if key in STARTERS else None
    return None


def trees():
    for path in SOURCES:
        with open(path, encoding="utf-8") as f:
            text = f.read()
        yield os.path.basename(path), ast.parse(text), text


def enclosing(tree):
    """node -> the name of the function it is in."""
    out = {}

    def walk(node, name):
        for child in ast.iter_child_nodes(node):
            inner = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else name
            out[child] = inner
            walk(child, inner)
    walk(tree, "<module>")
    return out


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        inner = dotted(node.value)
        return f"{inner}.{node.attr}" if inner else None
    return None


def module_strings(module):
    return {k: v for k, v in vars(module).items() if isinstance(v, str)}


def text_of(node):
    """A string constant, or an f-string with each {expression} kept as its source."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = []
        for value in node.values:
            if isinstance(value, ast.Constant):
                parts.append(str(value.value))
            else:
                parts.append("{" + ast.unparse(value.value) + "}")
        return "".join(parts)
    return None


def fstring(node):
    """A string constant or f-string as text, each {expression} a placeholder `{E<n>}` (one shell word), and the
    expressions' sources: so a command's words can be read with shlex though an expression holds quotes."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, []
    if isinstance(node, ast.JoinedStr):
        parts, exprs = [], []
        for value in node.values:
            if isinstance(value, ast.Constant):
                parts.append(str(value.value))
            else:
                parts.append("{E%d}" % len(exprs))
                exprs.append(ast.unparse(value.value))
        return "".join(parts), exprs
    return None, []


SEPARATORS = {";", "&&", "||", "|", "&", ">", ">>", "<", "<<", "(", ")", "|&", ";;", "&>"}


def words(line):
    """A command line's words, up to the first shell separator (the whole command, quotes and all)."""
    lex = shlex.shlex(line, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = ""  # `-u#1001` is one word to the shell; a `#` comment is judged as words, which is safe
    out = []
    try:
        for token in lex:
            if token in SEPARATORS or set(token) <= set(";&|<>()"):
                break
            out.append(token)
    except ValueError:  # an unclosed quote: prose ("doesn't"), so its plain words
        out = []
        for token in line.split():
            if set(token) & set(";&|<>"):
                break
            out.append(token.strip("'\""))
    return out


def printed_commands(text):
    """Each `sudo ...` command in a text, as words, up to the end of its line or backtick and its first separator."""
    for match in re.finditer(r"(?<![\w-])sudo\s+([^`\n]*)", text):
        yield words(match.group(1))


# Ways to run as agentbox, outside its manager, that aren't `sudo -u agentbox`: never printed.
AS_AGENT_ELSEWHERE = re.compile(r"\brunuser\b[^`\n]*-u\s*agentbox|\bsu\s+(-\s+|-l\s+|--login\s+)?agentbox\b|"
                                r"\bmachinectl\s+shell\s+agentbox|\bwsl(\.exe)?\b[^`\n]*\s-u\s+agentbox|"
                                r"--uid=agentbox|-p\s+User=agentbox")
# What root may be given a path in agentbox's home with: programs that change or show the file and run
# nothing it names. Anything else (crontab, systemctl link, make, tar, dpkg, cp, install, ln, an editor, an
# interpreter) could run or install agentbox's file as root.
ROOT_ON_AGENTS_FILES = {"rm", "chmod", "setfacl", "getfacl", "ls", "stat", "test"}
# systemd-run's options that take a value as the next word.
SYSTEMD_RUN_VALUES = {"-p", "--property", "-u", "--unit", "-E", "--setenv", "-d", "--working-directory", "--uid",
                      "--gid", "--nice", "--slice", "-M", "--machine", "-H", "--host", "--description",
                      "--on-active", "--on-boot", "--on-startup", "--on-unit-active", "--on-unit-inactive",
                      "--on-calendar", "--timer-property", "--path-property", "--socket-property", "--expand-environment"}
# sudo's options that take a value.
SUDO_VALUES = {"-u", "--user", "-g", "--group", "-C", "--close-from", "-D", "--chdir", "-h", "--host", "-p",
               "--prompt", "-r", "--role", "-t", "--type", "-T", "--command-timeout", "-U", "--other-user"}


def judge_printed(tokens, exprs=()):
    """None if the printed command (the words after `sudo`) keeps the rule; else why not. `{E<n>}` words are the
    f-string's expressions (`exprs`)."""
    if isinstance(tokens, str):
        tokens = words(tokens)

    def show(token):
        return re.sub(r"\{E(\d+)\}", lambda m: "{" + exprs[int(m.group(1))] + "}", token)
    tokens = [show(t) for t in tokens]
    user, login, i = None, False, 0
    while i < len(tokens) and tokens[i].startswith("-") and tokens[i] != "--":
        token = tokens[i]
        if token.startswith("--"):
            key, eq, value = token.partition("=")
            if key in ("--login", "--shell"):
                login = True
            if key == "--user":
                user = value if eq else (tokens[i + 1] if i + 1 < len(tokens) else None)
                i += 1 if eq else 2
                continue
            i += 2 if key in SUDO_VALUES and not eq else 1
            continue
        flags = token[1:]
        for j, flag in enumerate(flags):  # combined short options: -iu agentbox, -Hu agentbox, -uagentbox
            if flag in "is":
                login = True
            if "-" + flag in SUDO_VALUES:
                value = flags[j + 1:] or (tokens[i + 1] if i + 1 < len(tokens) else None)
                if flag == "u":
                    user = value
                i += 0 if flags[j + 1:] else 1
                break
        i += 1
    if i < len(tokens) and tokens[i] == "--":
        i += 1
    as_agent = bool(user and AGENT_NAMES.match(user))
    if user and user.lstrip("'\"").startswith("#") and user.strip("'\"") != "#0":
        return "sudo -u by uid: crewbox names agentbox by name, so a uid can't be judged"
    if as_agent and login:
        return "a login or interactive shell as agentbox (sudo -i or -s) reads agentbox's dotfiles outside its manager"
    assignments = []  # `X=value` words before the program, sudo's or env's (PYTHONPATH=, LD_PRELOAD=)
    while i < len(tokens):
        while i < len(tokens) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[i]):
            assignments.append(tokens[i])
            i += 1
        if i >= len(tokens):
            return None  # "sudo" in prose, or `sudo -u agentbox` alone
        name = os.path.basename(tokens[i])
        if name == "env":
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                if tokens[i] in ("-S", "--split-string") or tokens[i].startswith("--split-string="):
                    return "env -S splits a string into a command crewbox can't judge"
                i += 2 if tokens[i] in ("-C", "-u", "--chdir", "--unset") else 1
            continue
        if name in ("nice", "timeout", "nohup", "stdbuf", "setsid", "ionice", "chrt", "taskset", "flock"):
            if as_agent:
                return f"{name} runs another program as agentbox outside its user manager"
            i += 1
            while i < len(tokens) and (tokens[i].startswith("-") or re.fullmatch(r"[\d.]+[smhd]?", tokens[i])):
                i += 1
            continue
        if name in ("runuser", "su"):
            rest = tokens[i + 1:]
            target = next((rest[k + 1] for k, t in enumerate(rest[:-1]) if t in ("-u", "--user")), None) \
                or next((t for t in rest if not t.startswith("-")), None)
            if target and AGENT_NAMES.match(target):
                return f"{name} to agentbox runs outside its user manager"
            return None
        if name in ("sh", "bash", "dash", "zsh") and tokens[i + 1:i + 2] == ["-c"]:
            if as_agent:
                return f"{name} -c as agentbox runs its text outside agentbox's user manager"
            inner = tokens[i + 2] if i + 2 < len(tokens) else ""
            return judge_printed(["--", *words(inner)]) if inner else None
        if name in ("xargs", "find", "awk", "gawk", "mawk", "perl", "doas", "pkexec", "machinectl", "setpriv",
                    "capsh", "chroot", "unshare", "nsenter", "start-stop-daemon"):
            return f"{name} runs what its arguments name, so crewbox can't judge the command"
        break
    if i >= len(tokens):
        return None
    program, rest = tokens[i], tokens[i + 1:]
    name = os.path.basename(program)
    if name == "systemd-run":
        if as_agent and "--user" not in rest:
            return "systemd-run as agentbox without --user"
        k, options, properties = 0, [], []
        while k < len(rest) and rest[k].startswith("-") and rest[k] != "--":
            option = rest[k]
            key, eq, value = option.partition("=")
            if option in SYSTEMD_RUN_VALUES and k + 1 < len(rest):
                value, k = rest[k + 1], k + 2
            elif option.startswith("-p") and not option.startswith("--"):
                key, value, k = "-p", option[2:], k + 1  # -pUser=agentbox
            else:
                k += 1
            options.append(key)
            if key in ("-p", "--property"):
                properties.append(value)
        if k < len(rest) and rest[k] == "--":
            k += 1
        if any(o in ("--scope", "--shell", "-S", "--pty", "-t", "--pty-late", "-M", "--machine", "--uid", "--gid")
               for o in options):
            return "systemd-run as a scope, a terminal or a shell, or as another account, gets none of the service " \
                   "limits"
        if any(re.match(r"(User|Group|DynamicUser)=", p or "") for p in properties):
            return "systemd-run with User= runs as another account outside its user manager"
        if "--user" in options or as_agent:
            return None  # a service of agentbox's own manager: what it runs gets the limits
        # Root's systemd-run runs what follows as a root service: judged as root running it.
        return judge_printed(["--", *rest[k:]]) if k < len(rest) else None
    if LAUNCHER.match(program) or program.startswith("{") and "launcher" in program:
        return None
    if as_agent:
        if name in AS_AGENT_OUTSIDE:
            return None
        return f"runs {program} as agentbox outside its user manager"
    if AGENT_HOME.search(program) or name in AGENTS_PROGRAMS:
        return f"runs {program}, which agents can write, as root"
    if INTERPRETERS.fullmatch(name) and any(AGENT_HOME.search(a) for a in rest):
        return f"root runs {name} on a file of agentbox's"
    if any(AGENT_HOME.search(a) for a in rest) and name not in ROOT_ON_AGENTS_FILES:
        return f"root runs {name} with a file of agentbox's, and {name} isn't one that only changes or shows it " \
               ""
    if any(AGENT_HOME.search(a) for a in assignments):
        return "root runs a program with an environment variable naming agentbox's files"
    if program.startswith("{"):
        return f"runs {program} as root: crewbox can't tell what that is"
    return None


class HelpersThatStartPrograms(unittest.TestCase):
    def resolve(self, file, node, calls_of):
        """The source a `.python(...)` call runs: a list of candidate texts, or None if it can't be told."""
        import importlib
        module = importlib.import_module("crewbox." + file[:-3])
        first = node.args[0] if node.args else None
        if isinstance(first, ast.Name) and isinstance(module_strings(module).get(first.id), str):
            return [getattr(module, first.id)]
        if isinstance(first, ast.Attribute) and isinstance(first.value, ast.Name):
            owner = getattr(module, first.value.id, None)
            value = getattr(owner, first.attr, None)
            if isinstance(value, str):
                return [value]
        if isinstance(first, ast.Call) and dotted(first.func) == "helper_source":
            return [module.helper_source()]
        if isinstance(first, ast.Name) and first.id == "source" and file == "check.py":
            # check's helper(row, source, args): every caller passes one of check's own helpers.
            names = [a.args[1].id for a in calls_of("helper") if isinstance(a.args[1], ast.Name)]
            self.assertTrue(names)
            self.assertEqual(len(names), len(calls_of("helper")))
            return [getattr(module, n) for n in names]
        if isinstance(first, ast.Name) and first.id == "program" and file == "check.py":
            # check's _scan(row, program, cfg): every caller passes one of hostscan's programs.
            from crewbox import hostscan
            names = [a.args[1].attr for a in calls_of("_scan") if isinstance(a.args[1], ast.Attribute)]
            self.assertTrue(names)
            return [getattr(hostscan, n) for n in names]
        return None

    def test_every_helper_that_starts_a_program_runs_managed_or_names_what_it_starts(self):
        seen = 0
        for file, tree, _ in trees():
            calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]

            def calls_of(name):
                return [c for c in calls if isinstance(c.func, (ast.Name, ast.Attribute))
                        and (dotted(c.func) or "").split(".")[-1] == name and len(c.args) > 1]
            for node in calls:
                if not (isinstance(node.func, ast.Attribute) and node.func.attr == "python"):
                    continue
                if file == "agentbox.py" and dotted(node.func) == "self.python" and node.args \
                        and isinstance(node.args[0], ast.Name) and node.args[0].id.startswith("_"):
                    pass
                sources = self.resolve(file, node, calls_of)
                where = f"{file}:{node.lineno}"
                self.assertIsNotNone(sources, f"{where}: crewbox can't tell which helper runs here")
                keywords = {k.arg: k.value for k in node.keywords}
                managed = isinstance(keywords.get("managed"), ast.Constant) and keywords["managed"].value is True
                for source in sources:
                    seen += 1
                    if agentbox.starts_programs(source):
                        self.assertTrue(managed or "starts" in keywords,
                                        f"{where}: a helper that starts a program runs as agentbox outside its "
                                        "manager without naming what it starts")
        self.assertGreater(seen, 20)

    def test_no_call_turns_the_manager_off(self):
        for file, tree, _ in trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.keyword) and node.arg == "managed" and \
                        isinstance(node.value, ast.Constant) and node.value.value is False:
                    self.fail(f"{file}:{node.value.lineno}: managed=False")

    def test_the_tools_and_git_are_run_only_through_agentbox(self):
        # Their names appear as a program only in Agentbox runs, whose guard refuses them outside the manager.
        for file, tree, _ in trees():
            modules, functions = aliases(tree)
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and starter_of(node.func, modules, functions)) or not node.args:
                    continue
                first = node.args[0]
                if isinstance(first, ast.List) and first.elts:
                    head = first.elts[0]
                    if isinstance(head, ast.Call) and dotted(head.func) == "system_program" and head.args:
                        head = head.args[0]  # System_program("git") as the member or root, too
                    if isinstance(head, ast.Constant):
                        self.assertNotIn(os.path.basename(str(head.value)), AGENTS_PROGRAMS, f"{file}:{node.lineno}")


class C2Leftovers(unittest.TestCase):
    """Each kind a review found could get past the guard or the tests, planted once."""

    PROBE = ["--user", "--wait", "--pipe", "--quiet", "--collect", "-p", "Type=oneshot",
             "--description=crewbox check: limits", "--", "/usr/bin/python3", "-I", "-c", "pass"]

    def test_the_guard_allows_systemd_run_only_as_crewbox_runs_it(self):
        self.assertIsNone(agentbox.outside_refusal("/usr/bin/systemd-run", self.PROBE))
        managed = ["--user", "--wait", "--pipe", "--collect", "--quiet", "--unit=crewbox-t3-0a1b2c3d.service",
                   "--description=crewbox: t3", "-p", "Type=oneshot", "--working-directory=/home/agentbox",
                   *agentbox.limits.unit_properties(), "-p", "TimeoutStartSec=120", "-E", "HOME=/home/agentbox",
                   "--", "t3", "--version"]
        self.assertIsNone(agentbox.outside_refusal("/usr/bin/systemd-run", managed))
        for planted in (["--user", "--scope", "--", "/home/agentbox/.local/bin/t3"],  # No limits
                        ["--user", "--pty", "--", "/usr/bin/true"], ["--user", "--shell"],
                        ["--user", "-p", "NoNewPrivileges=no", "--", "/usr/bin/true"],
                        ["--user", "--uid=0", "--", "/usr/bin/true"], ["--user", "-M", "x", "--", "/usr/bin/true"],
                        ["--user", "--slice=x.slice", "--", "/usr/bin/true"], ["--user", "--"], ["--", "t3"],
                        ["--user", "--unit=other.service", "--", "/usr/bin/true"]):
            self.assertIsNotNone(agentbox.outside_refusal("/usr/bin/systemd-run", planted), planted)

    def test_the_guard_allows_systemctl_user_only_with_crewboxs_verbs(self):
        for allowed in (["--user", "is-active", "t3code.service"], ["--user", "start", "t3code.service"],
                        ["--user", "stop", "crewbox-t3-0a1b2c3d.service"]):
            self.assertIsNone(agentbox.outside_refusal("/usr/bin/systemctl", allowed), allowed)
        for planted in (["--user", "edit", "--full", "t3code.service"],  # An editor, outside the manager
                        ["--user", "set-environment", "X=1"], ["--user", "daemon-reload"],
                        ["--user", "start", "t3code.service", "--now"], ["--user", "start", "x;y"],
                        ["--user", "enable", "t3code.service"], ["--user", "show-environment"],
                        ["--user", "import-environment"], ["is-active", "--user", "t3code.service"]):
            self.assertIsNotNone(agentbox.outside_refusal("/usr/bin/systemctl", planted), planted)

    def test_starts_programs_sees_each_way_to_start_one(self):
        # The 18 helper sources a regex let through (an import check).
        for planted in ("from os import execv", "from  os  import  system", "__import__('subpro' + 'cess')",
                        "import importlib", "eval(text)", "exec(code)", "import os\nos.popen('t3')",
                        "from posix import execv", "from pty import spawn", "import subprocess",
                        "import os\nos.posix_spawn(p, [], {})",
                        "import os as o; o.execv('/home/agentbox/.local/bin/claude', ['claude'])",
                        "import posix; posix.execv('/x', ['x'])", "import ctypes; ctypes.CDLL(None).system(b'x')",
                        "import os; getattr(os, 'exe' + 'cv')('/x', ['x'])", "import os; os.__dict__['system']('x')",
                        "import os; vars(os)['system']('x')", "import sys; sys.modules['os'].system('x')",
                        "import pty; pty.fork()", "import runpy; runpy.run_path('/home/agentbox/x.py')",
                        "import pickle; pickle.loads(open('/home/agentbox/x', 'rb').read())",
                        "import sys; sys.path.insert(0, '/home/agentbox/x'); import x",
                        "import os; m = os; m.system('x')", "import os; p = os.path; p.os.system('x')",
                        "import shutil; shutil.os.system('x')", "import json; json.decoder.scanstring",
                        "import tempfile; tempfile._os.system('x')", "import os\ndef f(os): os.system('x')",
                        "import os; os.fork()", "import multiprocessing", "import sqlite3",
                        "import os; f = os.stat; f.__globals__['system']('x')", "().__class__.__base__",
                        "help('modules')", "breakpoint()", "compile('x', 'f', 'exec')", "import os; del os",
                        "from os import path", "import os; getattr(os, 'system')('x')", "def (:", "\0"):
            self.assertTrue(agentbox.starts_programs(planted), planted)
            why = agentbox.outside_refusal("/usr/bin/python3", ["-I", "-c", planted])
            self.assertIsNotNone(why, planted)
        for fine in ("import json, os, sys", "x.exec(y)", "executable = 1", "import re\nre.escape(s)",
                     "evaluate(x)", "import os\nos.path.join(a, b)", "import sys\nsys.stdout.buffer.write(b'')",
                     "import os\nos.stat(p).st_mode", "import urllib.request\nurllib.request.urlopen(r)",
                     "import socket\ngetattr(socket, 'IPV6_RECVERR', 25)",
                     "from __future__ import annotations\nimport json\njson.loads('1')",
                     "try:\n    pass\nexcept OSError as e:\n    print(type(e).__name__)",
                     "if __name__ == '__main__':\n    pass", "import os\nos.kill(1, 0)"):
            self.assertFalse(agentbox.starts_programs(fine), fine)

    def test_the_safe_list_names_no_module_but_its_own(self):
        # Every attribute `starts_programs` allows is a value, or a submodule it lists with its own attributes.
        import importlib
        import inspect
        for module, attrs in agentbox._SAFE_ATTRS.items():
            loaded = importlib.import_module(module)
            for attr in attrs:
                if not hasattr(loaded, attr):
                    continue  # a constant this Python lacks (socket.SO_BINDTODEVICE off Linux)
                value = getattr(loaded, attr)
                if inspect.ismodule(value):
                    self.assertIn(f"{module}.{attr}", agentbox._SAFE_ATTRS, f"{module}.{attr} is a module")

    def test_a_planted_helper_is_caught(self):
        from crewbox import connect
        test = HelpersThatStartPrograms("test_every_helper_that_starts_a_program_runs_managed_or_names_what_it_starts")
        for planted in ("from os import execv\n", "__import__('subprocess')\n"):
            with mock.patch.object(connect, "_TRACE_HOSTS", connect._TRACE_HOSTS + planted):
                with self.assertRaises(AssertionError):
                    test.test_every_helper_that_starts_a_program_runs_managed_or_names_what_it_starts()


class NoHiddenWayToStartAProgram(unittest.TestCase):
    """A starter reached by another name, passed around, or looked up at run time is caught too."""

    def problems(self, tree, file="x.py"):
        modules, functions = aliases(tree)
        called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
        annotations = set()  # `proc: subprocess.Popen` names a type, it doesn't pass the starter around
        for n in ast.walk(tree):
            for part in ([n.annotation] if isinstance(n, (ast.arg, ast.AnnAssign)) and n.annotation else []) + \
                    ([n.returns] if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.returns else []):
                annotations |= {id(x) for x in ast.walk(part)}
        found = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(getattr(node, "ctx", None), ast.Load) \
                    and starter_of(node, modules, functions) and id(node) not in called | annotations:
                found.append(f"{file}:{node.lineno}: {ast.unparse(node)} passed around, not called")
            if isinstance(node, ast.Call):
                name = dotted(node.func) or ""
                if name == "getattr" and node.args and isinstance(node.args[0], ast.Name) and \
                        node.args[0].id in modules:
                    found.append(f"{file}:{node.lineno}: getattr on {node.args[0].id}")
                if name in ("importlib.import_module", "__import__", "import_module"):
                    named = text_of(node.args[0]) if node.args else None
                    if not (file == "cli.py" and named and named.startswith("crewbox.")):  # crewbox's own commands
                        found.append(f"{file}:{node.lineno}: {name}(...)")
                key = starter_of(node.func, modules, functions)
                if key in SHELL_STRING:
                    found.append(f"{file}:{node.lineno}: {key[0]}.{key[1]} runs a shell string")
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [a.name for a in node.names] + ([node.module] if isinstance(node, ast.ImportFrom) else [])
                for name in names:
                    if (name or "").split(".")[0] in ("multiprocessing", "ctypes", "concurrent"):
                        found.append(f"{file}:{node.lineno}: imports {name}")
                    if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names) and \
                            (node.module or "").split(".")[0] in STARTER_MODULES:
                        found.append(f"{file}:{node.lineno}: from {node.module} import *")
        return found

    def test_crewboxs_code(self):
        problems = []
        for file, tree, _ in trees():
            problems += self.problems(tree, file)
        self.assertEqual(problems, [])

    def test_the_sweep_sees_each_kind(self):
        kinds = {"os.popen": "import os\nos.popen('t3 --version')",
                 "getoutput": "import subprocess\nsubprocess.getoutput('t3')",
                 "asyncio": "import asyncio\nasyncio.create_subprocess_shell('t3')",
                 "import as": "import subprocess as sp\nf = sp.run",
                 "from import": "from os import system as s\nrunner = s",
                 "getattr": "import subprocess\ngetattr(subprocess, 'run')(['t3'])",
                 "import_module": "import importlib\nimportlib.import_module('subprocess')",
                 "multiprocessing": "import multiprocessing"}
        for kind, source in kinds.items():
            with self.subTest(kind):
                self.assertTrue(self.problems(ast.parse(source)), kind)


class EveryWayCrewboxStartsAProgram(unittest.TestCase):
    # Reviewed wrappers: their argv comes from their callers, checked below or by the reason given.
    WRAPPERS = {
        ("check.py", "run_as_member"): "callers pass system_program(...) or a name bound to it (test below)",
        ("wsl.py", "windows_profile"): "CMD_EXE and /usr/bin/wslpath: Windows' and root's (agentbox has no /mnt/c)",
        ("wsl.py", "live_networking_mode"): "WSLINFO, /usr/bin/wslinfo",
        ("wsl.py", "windows_addresses"): "POWERSHELL, in Windows' System32",
        ("wsl.py", "running_distros"): "WSL_EXE, in Windows' System32",
        ("agentbox.py", "run"): "Agentbox.argv: the guard",
        ("agentbox.py", "_run_on_pty"): "only `run` calls it, with the argv Agentbox.argv built (the guard)",
        ("check.py", "member_umasks"): "system_program(sudo), then the member's own shell by system_program, as them",
        ("agentbox.py", "managed_command"): "prints, runs nothing",
    }

    def first_program(self, node, func_locals, module_consts):
        """'ok' if the call's program is a system program root alone can change, and not one that runs another
        program from its arguments; else a description."""
        first = node.args[0] if node.args else None
        if isinstance(first, ast.Call) and dotted(first.func) in ("self.argv",):
            return "ok"
        if isinstance(first, ast.List) and first.elts:
            head = first.elts[0]
            if isinstance(head, ast.Call) and dotted(head.func) == "system_program":
                named = head.args[0] if head.args else None
                if isinstance(named, ast.Constant) and os.path.basename(str(named.value)) in RUNS_ITS_ARGUMENTS:
                    rest = [ast.unparse(e) for e in first.elts[1:3]]
                    if not (os.path.basename(str(named.value)).startswith("python") and rest[:1] == ["'-I'"]):
                        return f"system_program({named.value!r}), which runs what its arguments name"
                return "ok"
            if isinstance(head, ast.Name):
                if func_locals.get(head.id) == "system_program":
                    return "ok"
                value = module_consts.get(head.id)
                if isinstance(value, str) and value.startswith(("/usr/", "/bin/", "/sbin/")):
                    return "ok"
            if isinstance(head, ast.Constant) and str(head.value).startswith(("/usr/", "/bin/", "/sbin/")):
                return "ok"
            return ast.unparse(head)
        return ast.unparse(first) if first is not None else "?"

    def test_each_start_is_a_system_program_or_a_reviewed_wrapper(self):
        import importlib
        problems = []
        for file, tree, _ in trees():
            module = importlib.import_module("crewbox." + file[:-3])
            consts = module_strings(module)
            where_is = enclosing(tree)
            locals_by_func = {}
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and \
                        dotted(node.value.func) == "system_program":
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            locals_by_func.setdefault(where_is.get(node), {})[target.id] = "system_program"
            modules, functions = aliases(tree)
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and starter_of(node.func, modules, functions)):
                    continue
                func = where_is.get(node, "<module>")
                verdict = self.first_program(node, locals_by_func.get(func, {}), consts)
                if verdict != "ok" and (file, func) not in self.WRAPPERS:
                    problems.append(f"{file}:{node.lineno} in {func}: starts {verdict}")
        self.assertEqual(problems, [])

    def test_run_as_member_gets_system_programs(self):
        for file, tree, _ in trees():
            where_is = enclosing(tree)
            bound = {}
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and \
                        dotted(node.value.func) == "system_program":
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            bound.setdefault(where_is.get(node), set()).add(target.id)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and dotted(node.func) == "run_as_member" and node.args:
                    head = node.args[0].elts[0] if isinstance(node.args[0], ast.List) and node.args[0].elts else None
                    ok = (isinstance(head, ast.Call) and dotted(head.func) == "system_program") or \
                         (isinstance(head, ast.Name) and head.id in bound.get(where_is.get(node), set()))
                    self.assertTrue(ok, f"{file}:{node.lineno}: run_as_member({ast.unparse(node.args[0])[:60]})")


class AgentboxRuns(unittest.TestCase):
    """Every `Agentbox.run` call site, read from the code: managed, or on the guard's list of what may run
    outside the manager (`agentbox.outside_refusal`), or a reviewed site whose command comes from a variable."""

    RECEIVERS = {"agent", "self.agent"}
    # Sites whose command isn't a literal, each with what it runs.
    REVIEWED = {
        ("check.py", "check_jobs"): "jobs.TRIES, [/usr/bin/crontab, -l] and [/usr/bin/atq], each only when root alone "
                                    "can change it: on the guard's list",
        ("logout.py", "sign_out"): "LOGOUT_ARGV: `claude auth logout` or `codex logout`, tools, so managed",
        ("update.py", "update_tool"): "[t3|claude|codex, update]: tools, so managed",
        ("update.py", "version"): "[t3|claude|codex, --version]: tools, so managed",
        ("server_setup.py", "install_tools"): "[claude|codex|t3, --version]: tools, so managed",
        ("server_setup.py", "remote_access"): "[t3, up, --connect, --headless, --yes]: a tool, so managed",
    }

    def head(self, node, consts, local):
        """The program a literal command names, or None if it can't be read."""
        first = node.args[0] if node.args else None
        if not (isinstance(first, ast.List) and first.elts):
            return None, None
        head = first.elts[0]
        if isinstance(head, ast.Call) and dotted(head.func) == "system_program" and head.args:
            head = head.args[0]
        name = head.value if isinstance(head, ast.Constant) else consts.get(getattr(head, "id", None)) \
            or local.get(getattr(head, "id", None))
        args = []
        for elt in first.elts[1:]:
            value = elt.value if isinstance(elt, ast.Constant) else consts.get(getattr(elt, "id", None))
            args.append(value if isinstance(value, str) else "X")
        return name, args

    def test_every_run_is_managed_or_allowed_outside(self):
        import importlib
        problems, seen, reviewed = [], 0, set()
        for file, tree, _ in trees():
            module = importlib.import_module("crewbox." + file[:-3])
            consts = dict(module_strings(module), **module_strings(agentbox))
            where_is = enclosing(tree)
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr == "run" and node.args):
                    continue
                receiver = dotted(node.func.value)
                if receiver not in self.RECEIVERS and not (file == "agentbox.py" and receiver == "self"):
                    continue
                seen += 1
                func = where_is.get(node, "<module>")
                keywords = {k.arg: k.value for k in node.keywords}
                if any(isinstance(keywords.get(k), ast.Constant) and keywords[k].value is True
                       for k in ("managed", "tool_path")):
                    continue
                name, args = self.head(node, consts, {})
                if name is None:
                    if (file, func) not in self.REVIEWED:
                        problems.append(f"{file}:{node.lineno} in {func}: crewbox can't tell what runs here")
                    reviewed.add((file, func))
                    continue
                if name in agentbox.TOOL_COMMANDS or os.path.basename(name) in agentbox.RUNS_AGENTS_CODE:
                    continue  # the guard runs these under the manager
                why = agentbox.outside_refusal(name, args, starts_checked=func == "python")
                if why:
                    problems.append(f"{file}:{node.lineno} in {func}: {why}")
        self.assertEqual(problems, [])
        self.assertGreater(seen, 30)
        self.assertEqual(reviewed, set(self.REVIEWED))  # no stale review


class RootScripts(unittest.TestCase):
    """The scripts crewbox writes to /etc/crewbox run as root: each program they start is root's."""

    def starts(self, source):
        tree = ast.parse(source)
        consts = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and \
                    isinstance(node.value.value, str):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        consts[target.id] = node.value.value
        found = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    (dotted(node.func.value), node.func.attr) in STARTERS:
                first = node.args[0]
                self.assertIsInstance(first, ast.List, ast.unparse(node))
                for elt in first.elts[:3]:  # the program, and a script it runs ([PYTHON, "-I", LOCK_SCRIPT])
                    if isinstance(elt, ast.Name) and consts.get(elt.id, "").startswith("/"):
                        found.append(consts[elt.id])
                head = first.elts[0]
                self.assertTrue(isinstance(head, ast.Name) and head.id in consts, ast.unparse(node))
        return found

    def test_the_refresh_and_lock_scripts(self):
        for on_wsl in (False, True):
            paths = self.starts(firewall.render_refresh_script(1001, on_wsl))
            paths += self.starts(wsl.render_lock_script(1000, 1001))
            self.assertTrue(paths)
            for path in paths:
                self.assertTrue(path.startswith(("/usr/bin/", "/usr/sbin/", "/etc/crewbox/")), path)
                if os.path.exists(path):
                    self.assertTrue(agentbox.trusted_path(path), path)


class PrintedCommands(unittest.TestCase):
    """Fix and undo texts, `changes`, the README and SPEC.md: what the member pastes keeps the rule."""

    def test_the_judge_itself(self):
        good = ["sudo -u agentbox crontab -l", "sudo -u agentbox rm -- /home/agentbox/.ssh/authorized_keys",
                "sudo -u agentbox XDG_RUNTIME_DIR=/run/user/1001 systemd-run --user --wait -- "
                "/home/agentbox/.local/bin/codex logout", "sudo systemctl restart user@1001.service",
                "sudo ps -u agentbox", "sudo {launcher.path()} laptop setup", "sudo rm -f /etc/crewbox/x",
                "sudo -u '#0' true", "sudo python3 -I /usr/lib/x.py", "sudo rm -rf -- /home/agentbox/x",
                "sudo chmod 700 /home/agentbox", "sudo setfacl -m u:1000:--- /home/agentbox/.t3",
                "sudo ls -la /home/agentbox", "sudo stat /home/agentbox/x", "sudo true # a comment",
                "sudo -u agentbox XDG_RUNTIME_DIR=/run/user/1001 systemd-run --user -p TimeoutStartSec=5 -- t3",
                "sudo systemd-run --wait -p ProtectHome=yes -- /usr/bin/true"]
        bad = ["sudo -u agentbox -H env -C /home/agentbox CODEX_HOME=/x /home/agentbox/.local/bin/codex logout",
               "sudo -u agentbox claude auth logout", "sudo -u {agent.user} git -C /x status",
               "sudo /home/agentbox/.local/bin/t3 --version", "sudo -u agentbox systemd-run --wait grep x",
               "sudo {program} --help", "sudo git -C /home/agentbox/projects/x pull",
               # A login or interactive shell, and the wrappers, judged past their first word.
               "sudo -iu agentbox", "sudo -u agentbox -i", "sudo -u agentbox -s", "sudo -Hiu agentbox",
               "sudo --login --user=agentbox", "sudo -u agentbox --shell",
               "sudo runuser -u agentbox -- /home/agentbox/.local/bin/t3", "sudo su - agentbox",
               "sudo nice ~agentbox/.local/bin/t3", "sudo timeout 5 /home/agentbox/.local/bin/codex",
               "sudo env PATH=/x /home/agentbox/.local/bin/t3", "sudo env -S 't3 x'",
               "sudo -u agentbox env -i /usr/bin/nice /home/agentbox/.local/bin/t3",
               "sudo sh -c '/home/agentbox/.local/bin/t3 --version'", "sudo -u agentbox sh -c 'true'",
               "sudo -u agentbox xargs rm", "sudo find /home/agentbox -exec t3 {} ;",
               "sudo -u agentbox 'XDG_RUNTIME_DIR=/run/user/1001' systemd-run --wait -- t3",
               # each planted once here.
               "sudo -u agentbox XDG_RUNTIME_DIR=/run/user/1001 systemd-run --user --scope -- "
               "/home/agentbox/.local/bin/t3", "sudo setpriv --reuid=agentbox --regid=agentbox --init-groups "
               "/home/agentbox/.local/bin/t3", "sudo -u '#1001' /usr/bin/python3 /home/agentbox/fix.py",
               "sudo -u '#1001' rm -f /x", "sudo /usr/bin/python3 /home/agentbox/fix.py", "sudo bash /home/agentbox/fix.sh",
               "sudo python3 -I ~agentbox/x.py", "sudo sh {agent.home}/x.sh",
               # Each one the judge let through, planted once here.
               "sudo -u#1001 python3 x", "sudo --user=#1001 /usr/bin/true", "sudo -u #1001 claude doctor",
               "sudo systemd-run --wait -- /home/agentbox/.local/bin/x",
               "sudo systemd-run /home/agentbox/.local/bin/x", "sudo systemd-run --wait /usr/bin/python3 ~agentbox/x",
               "sudo systemd-run --property=User=agentbox -- /usr/bin/python3 -I x",
               "sudo systemd-run -pUser=agentbox -- /usr/bin/true", "sudo systemd-run -p User=agentbox /usr/bin/true",
               "sudo systemd-run --property User=agentbox /usr/bin/true",
               "sudo systemd-run -p DynamicUser=yes /usr/bin/true",
               "sudo crontab /home/agentbox/rt.cron", "sudo systemctl link /home/agentbox/x.service",
               "sudo make -C /home/agentbox/x", "sudo tar -xf /home/agentbox/x.tar -C /",
               "sudo dpkg -i /home/agentbox/x.deb", "sudo cp /home/agentbox/x /etc/cron.d/x",
               "sudo install /home/agentbox/x /usr/local/bin/x", "sudo ln -s /home/agentbox/x /usr/local/bin/x",
               "sudo vim /home/agentbox/x", "sudo cat /home/agentbox/x",
               "sudo PYTHONPATH=/home/agentbox/x /usr/bin/python3 -I /usr/lib/y.py",
               "sudo PYTHONSTARTUP=/home/agentbox/x python3", "sudo LD_PRELOAD=/home/agentbox/x.so /usr/bin/true",
               "sudo env LD_PRELOAD=/home/agentbox/x.so /usr/bin/true"]
        for command in good:
            self.assertIsNone(judge_printed(command.split("sudo ", 1)[1]), command)
        for command in bad:
            self.assertIsNotNone(judge_printed(command.split("sudo ", 1)[1]), command)
        for text in ("runuser -u agentbox -- t3", "su - agentbox", "wsl -d Ubuntu -u agentbox",
                     "machinectl shell agentbox@", "systemd-run --uid=agentbox t3"):
            self.assertTrue(AS_AGENT_ELSEWHERE.search(text), text)

    def test_crewboxs_own_texts(self):
        problems = []
        for file, tree, _ in trees():
            for node in ast.walk(tree):
                text, exprs = fstring(node)
                if not text:
                    continue
                if AS_AGENT_ELSEWHERE.search(text):
                    problems.append(f"{file}:{node.lineno}: {AS_AGENT_ELSEWHERE.search(text).group(0)}")
                if "sudo" not in text:
                    continue
                for command in printed_commands(text):
                    why = judge_printed(command, exprs)
                    if why:
                        problems.append(f"{file}:{getattr(node, 'lineno', '?')}: `sudo {' '.join(command)}`: {why}")
        self.assertEqual(problems, [])

    def test_the_readme_spec_and_changes(self):
        texts = {}
        for name in ("README.md", "SPEC.md"):
            with open(os.path.join(ROOT, name), encoding="utf-8") as f:
                texts[name] = f.read()
        texts["crewbox changes"] = "\n".join(changes.readme_block(tier) for tier in changes.TIERS)
        problems = []
        for name, text in texts.items():
            if AS_AGENT_ELSEWHERE.search(text):
                problems.append(f"{name}: {AS_AGENT_ELSEWHERE.search(text).group(0)}")
            for command in printed_commands(text):
                why = judge_printed(command)
                if why:
                    problems.append(f"{name}: `sudo {' '.join(command)}`: {why}")
        self.assertEqual(problems, [])

    # What an f-string may put inside a printed command (a span between backticks). A value from
    # agentbox's data must go through one of the quoting builders; constants and crewbox's own builders are fine.
    QUOTING = {"shell_word", "shell_arg", "quote", "managed_command", "claude_login_command", "login_command"}
    OWN_BUILDERS = {"sudo", "setup_sudo", "_setup_sudo", "path", "apply_command", "reload_command", "_setup_hint",
                    "setup_hint", "dropin_path", "dropin_dir", "own_slice"}
    # Names that hold crewbox's own words, never agentbox's data, each with where it comes from.
    OWN_NAMES = {
        "user": "AGENT_USER, or the member's account name from passwd", "agent_user": "AGENT_USER",
        "agent.user": "AGENT_USER", "self.user": "AGENT_USER", "self.agent.user": "AGENT_USER",
        "uid": "agentbox's uid from passwd (an int)", "unit": "user@<uid>.service or a crewbox unit name",
        "units": "crewbox's own unit names", "see": "crewbox's own unit names", "setup": "`laptop setup` or "
        "`server setup`", "tool": "cron or at", "member": "the member's account name from passwd",
    }
    # One site each, with why its value is crewbox's own or already quoted.
    REVIEWED = {
        ("changes.py", "cell(run)"): "the README's Markdown of crewbox changes' own commands",
        ("changes.py", "cell(found.group(1))"): "the README's Markdown of crewbox changes' own paths",
        ("changes.py", "ctx.tier"): "`server` or `laptop`",
        ("chatgptplan.py", "login"): "login_command's result", ("chatgptplan.py", "fix"): "login_command's result",
        ("check.py", "login"): "claude_login_command's or login_command's result",
        ("check.py", "move"): "launcher.sudo's result",
        ("check.py", "command"): "a command crewbox gives a test thread, its own constant",
        ("hidepid.py", "fix"): "setup_sudo's result",
        ("link.py", "' '.join(args)"): "an error naming crewbox's own t3 arguments",
        ("login.py", "login"): "claude_login_command's result, for an id instance_id_for made",
        ("revoke.py", "retry"): "its callers pass `crewbox logout` with shell_arg, or login_command's result",
        ("server_setup.py", "' '.join(command)"): "[t3, up, --connect, --headless, --yes]",
        ("server_setup.py", "' '.join(cmd)"): "an error naming crewbox's own root command",
        ("uninstall.py", "' '.join(cmd)"): "an error naming crewbox's own root command",
        ("update.py", "' '.join(argv)"): "[t3|claude|codex, update]",
    }

    def unsafe_values(self, node):
        """The expressions an f-string puts inside a backtick span that aren't quoted, constant or crewbox's own."""
        found, inside = [], False
        for value in node.values:
            if isinstance(value, ast.Constant):
                inside ^= str(value.value).count("`") % 2 == 1
                continue
            if not inside:
                continue
            expr = value.value
            name = dotted(expr.func) if isinstance(expr, ast.Call) else dotted(expr)
            last = (name or "").split(".")[-1]
            if isinstance(expr, ast.Call) and (last in self.QUOTING | self.OWN_BUILDERS or name == "shlex.join"):
                continue
            if name and (last.isupper() or name in self.OWN_NAMES):
                continue
            if isinstance(expr, ast.IfExp) and all(isinstance(x, ast.Constant) for x in (expr.body, expr.orelse)):
                continue  # one of two constants
            if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "join" \
                    and expr.args and isinstance(expr.args[0], (ast.GeneratorExp, ast.ListComp)) and \
                    isinstance(expr.args[0].elt, ast.Call) and \
                    (dotted(expr.args[0].elt.func) or "").split(".")[-1] in self.QUOTING:
                continue  # each word quoted
            if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "join" \
                    and isinstance(expr.func.value, ast.Constant) and expr.args and \
                    all(dotted(a) and dotted(a).split(".")[-1].isupper() or dotted(a) in self.OWN_NAMES
                        for a in (expr.args[0].elts if isinstance(expr.args[0], (ast.List, ast.Tuple)) else expr.args)):
                continue  # ' '.join of constants
            found.append(ast.unparse(expr))
        return found

    def reviewed(self, file, expr):
        return (file, expr) in self.REVIEWED

    def test_values_in_printed_commands_are_quoted(self):
        problems, used = [], set()
        for file, tree, _ in trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.JoinedStr):
                    for expr in self.unsafe_values(node):
                        if (file, expr) in self.REVIEWED:
                            used.add((file, expr))
                        else:
                            problems.append(f"{file}:{node.lineno}: {expr}")
        self.assertEqual(problems, [])
        self.assertEqual(used, set(self.REVIEWED))  # no stale review

    def test_the_fix_texts_built_at_run_time(self):
        from crewbox import check, sshd, t3settings, ui, uninstall

        class Agent:
            user, uid, home = "agentbox", 1001, "/home/agentbox"

            def path_in_home(self, *parts):
                return os.path.join(self.home, *parts)
        agent = Agent()
        claude = t3settings.Instance(id="claudeAgent_off", driver=t3settings.CLAUDE_DRIVER, display_name=None,
                                     enabled=False, home="/home/agentbox/.claude-off")
        codex = t3settings.Instance(id="codex_alex", driver=t3settings.CODEX_DRIVER, display_name=None,
                                    enabled=True, home="/home/agentbox/.codex-alex")
        texts = [check.claude_folder_fix("/home/agentbox/.claude-off", [claude], agent),
                 check.codex_folder_fix("/home/agentbox/.codex-alex", [codex], agent),
                 check.codex_folder_fix("/home/agentbox/.codex-old", [codex], agent),
                 sshd.judge_keys(["/home/agentbox/.ssh/authorized_keys"],  # As `Agentbox.stat` answers
                                 ui.their_data({"/home/agentbox/.ssh/authorized_keys": {"mode": 0o600}}))[1]]
        # uninstall's plan: each line as the member sees it ("sudo" in front of each root command).
        plan = uninstall.steps(uninstall.Found(uid=1001, home="/home/agentbox", account=True))
        texts += ["sudo " + line for _, lines in plan for line in lines if not line.startswith("sudo ")]
        texts += [line for _, lines in plan for line in lines if line.startswith("sudo ")]
        for text in texts:
            for command in printed_commands(text):
                self.assertIsNone(judge_printed(command), f"`sudo {' '.join(command)}`")
        self.assertTrue(any("systemd-run --user" in t for t in texts))


if __name__ == "__main__":
    unittest.main()


class TestsGuard(unittest.TestCase):
    """The guard in tests/__init__.py holds however a test runs."""

    def test_every_test_file_imports_the_guard_first(self):
        folder = os.path.dirname(os.path.abspath(__file__))
        for name in sorted(os.listdir(folder)):
            if not (name.startswith("test_") and name.endswith(".py")):
                continue
            with open(os.path.join(folder, name)) as f:
                tree = ast.parse(f.read())
            first = next(n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))
                         and not (isinstance(n, ast.ImportFrom) and n.module == "__future__"))
            self.assertTrue(isinstance(first, ast.Import) and first.names[0].name == "tests",
                            f"{name}: its first import must be `import tests` (the guard)")

    def test_the_guard_refuses_each_way_past_it(self):
        import pty
        import subprocess
        import tests
        with mock.patch.dict(os.environ, {"CREWBOX_LIVE": ""}):
            for command in (["sudo", "true"], ["/usr/bin/env", "sudo", "true"], ["sh", "-c", "true; sudo true"],
                            ["bash", "-c", "x && /usr/bin/sudo -n true"], "sudo true", "true|sudo true",
                            ["env", "-i", "PATH=/x", "runuser", "-u", "agentbox", "true"], ["setpriv", "true"],
                            ["systemd-run", "--user", "true"], ["systemctl", "--user", "stop", "x.service"],
                            ["busctl", "--user", "list"], ["loginctl", "enable-linger", "x"],
                            ["/usr/bin/systemd-run", "--wait", "true"]):
                with self.assertRaises(RuntimeError, msg=command):
                    subprocess.Popen(command, shell=isinstance(command, str))
            with self.assertRaises(RuntimeError):
                subprocess.Popen(["true"], executable="/usr/bin/sudo")
            for call in (lambda: os.system("sudo true"), lambda: os.execv("/usr/bin/sudo", ["sudo", "true"]),
                         lambda: os.execvp("sudo", ["sudo", "true"]),
                         lambda: os.posix_spawn("/usr/bin/sudo", ["sudo", "true"], {}), pty.fork):
                with self.assertRaises(RuntimeError):
                    call()
            # what it lets through: a shell that only reads a script, the system manager asked a question
            tests.judge(["bash", "-n", "-c", "sudo rm -- x"])
            tests.judge(["systemctl", "is-enabled", "ssh.service"])
            tests.judge(["printf", "%s", "sudo true"])
