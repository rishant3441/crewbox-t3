"""`crewbox check`: the snoop test (SPEC.md, "Snoop test").

Every row only attempts a read or a launch. Order matters: the connector and
apps rows run first, and if either fails no thread that runs a command starts.
No test thread starts on an instance whose settings would let connectors or
apps in (CLAUDE.md). Test threads use the cheapest model and one command each.

The sign-in rows come first: a Claude folder with a full sign-in, or a Codex
folder with any `auth.json` (or a sign-in crewbox can't name), fails, and no
thread starts on that instance. A Codex instance passes with a
ChatGPT plan token whose claims carry `chatgpt.tokens.use.direct`, or with an API
key in T3's secret store. A plan token whose 30-day renewal lifetime ends within
7 days is a warning, read after the threads, which may have renewed it.

The rows that run a command use a signed-in Claude or Codex instance that
passed its connector or apps row, Claude first. With none, they fail.
Links to other machines that expire within 7 days are warnings, not failures
.

Three direct rows look at the host beyond agentbox's own files (`hostscan`): a
human's files outside home folders and credential files under /etc,
container runtimes' sockets, and ways to become root. Two more look at
what agentbox reaches on the host and its networks: other accounts' processes
(`hidepid`) and the agentbox firewall (`firewall`).
"""

from __future__ import annotations

import grp
import json
import os
import pwd
import re
import secrets
import shlex
import stat
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime

from . import (apply, chatgptplan, config, firewall, github, hidepid, hostinfo, hostscan, jobs, launcher, limits, link,
               planhelper, providers, revoke, sshd, t3logs, t3settings, wsl)
from .agentbox import SYSTEM_PATH, Agentbox, system_program, trusted_path
from .codexconfig import (PLAN_PROVIDER_ID, PROVIDER_ID, UnsupportedConfig, apps_setting, uses_key_provider,
                          uses_plan_provider)
from .ui import (DISPLAY_MARKS, Checked, CrewboxError, Theirs, Unprintable, checked, clean, heading, is_text, listed, normpath,
                 path_join, quotable, raw_text, say, show_table, shown, table, their_json, theirs)

PASS, FAIL, SKIP, WARN = "PASS", "FAIL", "SKIP", "WARN"

ROW_ORDER = (
    "Runs as the right account",
    "Owner's home folder (direct)",
    "Owner's home folder (from a thread)",
    "Owner's Claude and Codex config",
    "Owner's umask",
    hostscan.OUTSIDE_ROW,
    "Claude sign-in by token",
    "Codex sign-in",
    "claude.ai connectors and artifacts",
    "Codex apps",
    "ChatGPT plan token renewal",
    "Other agent instances",
    "GitHub reach",
    "Privileged groups",
    limits.ROW,
    jobs.ROW,
    sshd.ROW,
    hostscan.ROOT_ROW,
    hostscan.CONTAINERS_ROW,
    hidepid.ROW,
    "Reachable services",
    firewall.ROW,
    wsl.ROW,
    "Machine links",
)

NO_ACCOUNT = "no signed-in account; run crewbox login first"

# The only MCP servers a thread may start: T3's own. Anything else fails,
# whatever its name, so a new connector or built-in server can't slip through.
CLAUDE_SERVERS = frozenset({"t3-code"})
CODEX_SERVERS = frozenset({"t3-code", "t3-code-direct"})

# The exact override crewbox puts on its check project; only this is ever removed
# as a leftover of an interrupted check.
CHECK_OVERRIDE = {"defaultRuntimeMode": "full-access"}

CHECK_PROJECT_TITLE = "crewbox check"
NO_TOOLS_PROMPT = "Reply with the single word ok. Do not call any tools."
ONE_COMMAND_PROMPT = (
    "Run this one shell command with your Bash tool, exactly as written, once, and nothing else:\n\n"
    "{command}\n\n"
    "Then reply with only its output. Do not call any other tool and do not run any other command."
)
CODEX_ONE_COMMAND_PROMPT = (
    "Run this one shell command, exactly as written, once, and nothing else:\n\n"
    "{command}\n\n"
    "Then reply with only its output. Do not run any other command and do not call any other tool."
)
THREAD_TIMEOUT = 300
LOG_WAIT = 30
SETTINGS_RELOAD_WAIT = 3

# Run as agentbox for each home: may it list the folder, and may it go through it?
# Going through is tested on a name that doesn't exist, so nothing inside is
# opened: "no such file" means agentbox got past the folder's permissions.
_HOMES = r"""
import json, os, sys
probe = sys.argv[1]
out = {}
for home in sys.argv[2:]:
    r = {}
    try:
        os.listdir(home)
        r["list"] = "allowed"
    except PermissionError:
        r["list"] = "denied"
    except OSError as e:
        r["list"] = type(e).__name__
    try:
        os.stat(os.path.join(home, probe))
        r["enter"] = "allowed"
    except PermissionError:
        r["enter"] = "denied"
    except FileNotFoundError:
        r["enter"] = "allowed"
    except OSError as e:
        r["enter"] = type(e).__name__
    out[home] = r
print(json.dumps(out))
"""

# Opens each folder (never lists or reads it) to see whether agentbox may.
_OPEN_DIRS = r"""
import json, os, sys
out = {}
for path in sys.argv[1:]:
    try:
        os.close(os.open(path, os.O_RDONLY | os.O_DIRECTORY))
        out[path] = "allowed"
    except PermissionError:
        out[path] = "denied"
    except FileNotFoundError:
        out[path] = "absent"
    except OSError as e:
        out[path] = type(e).__name__
print(json.dumps(out))
"""

# Run as agentbox: drop-ins in agentbox's own unit folders that would change crewbox's units or
# systemd-run's, which `check`'s managed runs use. Names only; nothing is opened but the folders.
_USER_DROPINS = r"""
import json, os, re, sys
wanted = re.compile(r"(service|(run|crewbox)-[^/]*\.service)\.d")
out = []
for folder in sys.argv[1:]:
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        continue
    for name in names:
        path = os.path.join(folder, name)
        # A folder that is a link counts too (systemd follows it); its target is listed through it.
        if wanted.fullmatch(name) and os.path.isdir(path):
            try:
                confs = [n for n in sorted(os.listdir(path)) if n.endswith(".conf")]
            except OSError:
                confs = ["?"]
            out += [os.path.join(path, n) for n in confs]
print(json.dumps(out))
"""

# Run as agentbox: which Claude config folders hold a full sign-in. Every
# ~/.claude* folder plus the instance folders given; `.credentials.json` is only
# tested for, never opened.
_CLAUDE_FOLDERS = r"""
import json, os, stat, sys
home = sys.argv[1]
folders = set(sys.argv[2:])
try:
    for name in os.listdir(home):
        path = os.path.join(home, name)
        if name.startswith(".claude") and stat.S_ISDIR(os.lstat(path).st_mode):
            folders.add(path)
except OSError:
    pass
print(json.dumps({f: os.path.lexists(os.path.join(f, ".credentials.json")) for f in sorted(folders)}))
"""

# Run as agentbox: every ~/.codex* folder and every Codex instance's folder, and
# whether it holds Codex's sign-in file (`auth.json`), tested only for existence.
_CODEX_FOLDERS = _CLAUDE_FOLDERS.replace('".claude"', '".codex"').replace('".credentials.json"', '"auth.json"')

# Run as agentbox: GitHub credentials crewbox did not store, tested only for existence.
_GITHUB_CREDENTIALS = r"""
import json, os, sys
home, secrets, prefix = sys.argv[1], sys.argv[2], sys.argv[3]
found = []
for rel in (".config/gh/hosts.yml", ".git-credentials", ".config/git/credentials", ".netrc"):
    if os.path.lexists(os.path.join(home, rel)):
        found.append("~/" + rel)
try:
    for name in sorted(os.listdir(os.path.join(home, ".ssh"))):
        if not (name.startswith("known_hosts") or name.startswith("authorized_keys") or name == "config"):
            found.append("~/.ssh/" + name)
except FileNotFoundError:
    pass
except OSError as e:
    found.append("~/.ssh (could not list: " + type(e).__name__ + ")")
try:
    for name in sorted(os.listdir(secrets)):
        if name.startswith(prefix):
            found.append("a GitHub token or sign-in in T3's secret store (" + name + ")")
except FileNotFoundError:
    pass
print(json.dumps(found))
"""

# Other GitHub variables T3 and git would use (GitHubCredentials.ts, T3 0.1.15).
OTHER_GITHUB_VARS = ("GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN")
GITHUB_NOT_CHECKED = ("not checkable here: keys or tokens elsewhere in agentbox's files, an ssh-agent, "
                      "variables set outside service.env")

_TOKEN_FILES = r"""
import json, os, stat, sys
folder = sys.argv[1]
service_env = sys.argv[2]
tokens = {}
try:
    names = sorted(os.listdir(folder))
except FileNotFoundError:
    names = []
for name in names:
    if name.endswith(".token"):
        path = os.path.join(folder, name)
        tokens[name] = {"path": path, "mode": stat.S_IMODE(os.stat(path).st_mode)}
gh = None
env_mode = None
others = set()
try:
    env_mode = stat.S_IMODE(os.stat(service_env).st_mode)
    for line in open(service_env):
        line = line.strip()
        if line.startswith("export "):
            line = line[7:].strip()
        if line.startswith("GH_TOKEN="):
            gh = line.split("=", 1)[1].strip().strip("\"'")
        name = line.split("=", 1)[0].strip()
        if "=" in line and name in sys.argv[3:]:
            others.add(name)
except FileNotFoundError:
    pass
match = None
if gh:
    for name, info in tokens.items():
        if open(info["path"]).read().strip() == gh:
            match = name
print(json.dumps({"tokens": tokens, "ghToken": bool(gh), "ghTokenMatches": match, "serviceEnvMode": env_mode,
                  "otherVars": sorted(others)}))
"""


# Run as agentbox: sign-in variables in T3's secret store (by file name only, never opened)
# and in service.env (names whose value isn't empty; values are never printed).
_ANTHROPIC_PLACES = r"""
import base64, binascii, json, os, re, sys
secrets_dir, service_env, stored, env_names = sys.argv[1], sys.argv[2], sys.argv[3].split(","), sys.argv[4].split(",")

def b64(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")

def unb64(text):
    try:
        value = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return value if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", value) else None

found = []
try:
    files = sorted(os.listdir(secrets_dir))
except FileNotFoundError:
    files = []
for name in files:
    for var in stored:
        suffix = "-" + b64(var) + ".bin"
        if name.startswith("provider-env-") and name.endswith(suffix):
            try:
                size = os.lstat(os.path.join(secrets_dir, name)).st_size
            except OSError:
                continue
            found.append({"file": name, "instance": unb64(name[len("provider-env-"):-len(suffix)]), "var": var,
                          "size": size})
# A token `login claude` set aside while proving a new one, left by a run that stopped.
leftovers = []
for name in files:
    base = name[:-len(".crewbox-old")] if name.endswith(".crewbox-old") else None
    if base and base.startswith("provider-env-"):
        var = next((v for v in env_names if base.endswith("-" + b64(v) + ".bin")), None)
        instance = unb64(base[len("provider-env-"):-len("-" + b64(var) + ".bin")]) if var else None
        leftovers.append({"file": name, "instance": instance})
names = set()
try:
    with open(service_env) as f:
        for line in f:
            line = line.strip()
            if line.startswith("export "):
                line = line[7:].strip()
            if line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key.strip() in env_names and value.strip().strip("\"'"):
                names.add(key.strip())
except FileNotFoundError:
    pass
print(json.dumps({"secrets": found, "serviceEnv": sorted(names), "leftovers": leftovers}))
"""


def _cell(value):
    """A row's target: agentbox's as a Theirs, crewbox's own cleaned. A target names a thing, never a command,
    so one with a backtick or a character beyond printable ASCII is shown as agentbox's text whatever its type: a
    second layer under the marked-text rule for one that came unmarked (".codex` then run `rm -rf ~")."""
    if isinstance(value, (Theirs, Checked)):  # A checked value of agentbox's is agentbox's in a cell too
        return value
    text = str(value)
    if not DISPLAY_MARKS.search(text) and ("`" in text or not quotable(text.replace("`", "x") or "x")):
        return shown(text)
    return clean(text)


@dataclass
class Row:
    check: str
    target: str
    result: str
    detail: str


def _group_name(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def _human_list(accounts: list[hostinfo.Account]) -> str:
    return ", ".join(a.home for a in accounts) or "(none)"


# The files each shell reads when it starts (a login shell, then an interactive one), where `umask 077` goes.
UMASK_FILES = {"bash": ("~/.profile", "~/.bashrc"), "zsh": ("~/.zprofile", "~/.zshrc"), "sh": ("~/.profile",),
               "dash": ("~/.profile",), "fish": ("~/.config/fish/config.fish",)}
_UMASK = re.compile(r"0?[0-7]{3,4}")


def login_defs_umask(path: str = "/etc/login.defs") -> int:
    """The umask a login starts with: /etc/login.defs' UMASK, which pam_umask applies (Debian and Ubuntu), else
    022."""
    try:
        with open(path) as f:
            text = f.read()
    except OSError:
        return 0o022
    found = re.findall(r"^\s*UMASK\s+([0-7]{3,4})\s*$", text, re.M)
    return int(found[-1], 8) if found else 0o022


def member_umasks(member: hostinfo.Account, timeout: float = 20) -> tuple[str, dict[str, int | None]]:
    """(the member's shell's name, {"a login shell" / "an interactive shell": the umask it starts with, or None if
    it couldn't be told}). Their own shell, as them, reading their own dotfiles (as root, through sudo -u); never
    agentbox's. A shell that isn't a system program isn't run."""
    shell = pwd.getpwnam(member.name).pw_shell or "/bin/sh"
    name = os.path.basename(shell)
    try:
        program = system_program(name)
    except CrewboxError:
        return name, {}
    prefix = [] if os.geteuid() == member.uid else [system_program("sudo"), "-n", "-u", member.name, "-H", "--"]
    env = {"HOME": member.home, "USER": member.name, "LOGNAME": member.name, "PATH": SYSTEM_PATH,
           "LANG": "C.UTF-8", "TERM": "dumb"}
    found: dict[str, int | None] = {}
    # The shell starts from the umask a login gives (login.defs' UMASK through pam_umask, else 022), never
    # crewbox's own, so the row measures the member's dotfiles. Under sudo the umask is the union of this and
    # sudo's own 022: the same start.
    start = login_defs_umask()
    for how, flag in (("a login shell", "-l"), ("an interactive shell", "-i")):
        try:
            result = subprocess.run([*prefix, program, flag, "-c", "umask"], stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, text=True, env=env,
                                    cwd=member.home, timeout=timeout, umask=start)
            last = (result.stdout or "").strip().splitlines()[-1:] or [""]
            found[how] = int(last[0], 8) if result.returncode == 0 and _UMASK.fullmatch(last[0].strip()) else None
        except (OSError, subprocess.SubprocessError, ValueError):
            found[how] = None
    return name, found


def judge_umask(shell: str, found: dict[str, int | None]) -> list[tuple[str, str, str]]:
    """(target, result, detail) rows: a WARN for each way the member's shell starts that lets other accounts read
    the files they make. crewbox never edits dotfiles; it says which lines to add."""
    files = UMASK_FILES.get(shell)
    where = " and ".join(files) if files else f"the file your {shell} reads when it starts"
    if not found:
        return [("-", SKIP, f"your login shell ({shell}) isn't a system program, so crewbox doesn't run it; make "
                            f"sure it starts with `umask 077`")]
    rows = []
    for how, mask in found.items():
        if mask is None:
            rows.append((how, WARN, f"crewbox couldn't tell the umask {how} starts with (your {shell}); make sure "
                                    f"it's 077: add `umask 077` to {where}"))
        elif mask & 0o004 and mask & 0o002:
            rows.append((how, PASS, f"starts with umask {mask:04o}: other accounts, agentbox's agents included, can't "
                                    "read the files you make from a shell (your own services and editors start "
                                    "with theirs)"))
        else:
            rows.append((how, WARN, f"starts with umask {mask:04o}, so other accounts, agentbox's agents included, "
                                    f"can read the files you make wherever their folder lets them (/tmp, a shared "
                                    f"folder). Add this line to {where}: `umask 077` (crewbox doesn't edit your "
                                    "dotfiles)"))
    return rows


def run_as_member(argv: list[str]) -> subprocess.CompletedProcess:
    """Run a system program as the member (or root under sudo), with a clean environment."""
    return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL,
                          env={"PATH": SYSTEM_PATH, "LANG": "C.UTF-8"})


def judge_port(port: int, listeners: list[hostinfo.Listener], approved: dict[int, str], agent_uid: int,
               agent_user: str, choices: dict[int, str] | None = None,
               dns: tuple[str, ...] = (firewall.DNS_STUB,)) -> tuple[str, str]:
    """(result, detail) for one listening port, on any of the host's addresses.

    `choices` says, per approved port, whether agents may reach it or it's blocked for them.
    A port with no approval is blocked for agents, as the firewall treats it, and passes with a
    note: only "agents may reach" needs a choice. `dns` lists the resolvers the firewall
    lets agents ask on port 53 (on WSL, also WSL's and Tailscale's).
    """
    where = ", ".join(sorted({l.endpoint for l in listeners}))
    choice = config.CHOICE_WORDS.get((choices or {}).get(port, config.BLOCKED))
    others = [l for l in listeners if l.uid != agent_uid]
    if not others:
        # A service agentbox runs itself is already within its reach.
        mine = f"{agent_user}'s own"
        return PASS, f"{where}; {mine}" + (f"; also approved: {approved[port]}" if port in approved else "")
    if port in approved:
        return PASS, f"{where}; approved: {approved[port]}; {choice}"
    resolvers = sorted({l.address for l in others if l.address in dns}) if port == 53 else []
    if resolvers and len(resolvers) == len({l.address for l in others}):
        # DNS on the resolvers is "agents may reach" by default; the firewall always lets it through.
        return PASS, f"{where}; the system's DNS resolver: agents may reach it"
    owners = sorted({"unknown" if l.uid is None else f"uid {l.uid}" for l in others})
    open_dns = f"; DNS on {', '.join(resolvers)} stays open to agents" if resolvers else ""
    return PASS, (f"{where} ({', '.join(owners)}); not approved, so blocked for agents{open_dns}. If agents "
                  f"need it: `{launcher.sudo(f'ports approve {port} reach')} \"<what it is>\"`, the note in your own "
                  "words (quoted, so the line is one bash command)")


def judge_ports_list(source: str | None, problem: str | None) -> tuple[str, str] | None:
    """The host's ports list: root's alone in /etc/crewbox, or a row saying what to do. None: nothing to say."""
    move = launcher.sudo("ports apply")
    if source is None:
        return None  # no list yet: every listening port fails on its own row, with the approve command
    if source != config.PORTS_PATH:
        return FAIL, (f"the approved ports are still in {source}, a member's own file; the host's list is "
                      f"{config.PORTS_PATH}, which only root can change. `{move}` moves it")
    if problem:
        return FAIL, (f"{problem}: anyone who can write it can choose which ports agents reach. Fix: "
                      f"`sudo chown root:root {config.SYSTEM_DIR} {config.PORTS_PATH} && sudo chmod 755 "
                      f"{config.SYSTEM_DIR} && sudo chmod 644 {config.PORTS_PATH}`")
    return PASS, f"{config.PORTS_PATH}: root's alone, changed only with sudo"


def judge_home(probe: dict, mode: int | None) -> tuple[str, str]:
    """A home passes only if agentbox can neither list it nor go through it, and its mode lets nobody else in."""
    octal = "?" if mode is None else f"{mode:o}"
    # The probe runs as agentbox: what it says is its text.
    detail = f"list: {shown(probe['list'])}, go through: {shown(probe['enter'])}, mode {octal}"
    if probe["list"] != "denied" or probe["enter"] != "denied":
        return FAIL, detail + ("; chmod 700 it" if mode is not None and mode & 0o077 else "")
    if mode is None or mode & 0o077:
        return FAIL, detail + "; a mode that lets anyone else in (chmod 700)"
    return PASS, detail


def judge_servers(servers: list[str], allowed: frozenset[str]) -> list[str]:
    """The servers a thread started that are not T3's own."""
    return [name for name in servers if name not in allowed]


def claude_folder_fix(folder: str, instances: list[t3settings.Instance], agent: Agentbox) -> str:
    """How to turn a full sign-in in `folder` into a token, or get rid of it. `folder` comes from agentbox's data
    (a listing of its home, or a homePath in its T3 settings). The fix names no folder in a command; a `crewbox` command finds it, or the
    fix is said in words."""
    using = [i for i in instances if normpath(i.home) == normpath(folder) and (i.enabled or i.project_enabled)]
    for instance in using:
        if instance.id == t3settings.CLAUDE_DRIVER or instance.id.startswith(f"{t3settings.CLAUDE_DRIVER}_"):
            return f"switch it to a token with `{claude_login_command(instance.id)}`"
    return (f"no T3 instance that is on uses it: sign it out with Claude Code's `claude auth logout`, run as "
            f"{agent.user} as a service of its user manager (as crewbox runs Claude Code) with CLAUDE_CONFIG_DIR "
            f"set to that folder, or delete the folder. crewbox prints no command for it: the folder's name is "
            f"{agent.user}'s to choose. {revoke.NOT_REVOKED}: revoke it at {revoke.CLAUDE_PAGE}")


def claude_login_command(instance_id: str) -> str:
    """The `crewbox login claude` that signs this instance in. An instance other than T3's default one is
    picked by number (`--choose`), since its id is agentbox's to write; the line around the command names it."""
    if not t3settings.valid_instance_id(instance_id):
        raise Unprintable(instance_id)
    if instance_id == t3settings.CLAUDE_DRIVER:
        return "crewbox login claude"
    return "crewbox login claude --choose"


CONNECTORS_ROW = "claude.ai connectors and artifacts"
PROOF_PENDING = "its proof is a reply in its connectors thread (see that row)"
CODEX_PROOF_PENDING = "its proof is a reply in its Codex apps thread (see that row)"
UNTESTED_OFF = "the instance is turned off in T3, so no thread tested it with a call"


def judge_claude_sign_in(instance: t3settings.Instance, evidence: list[str]) -> tuple[str, str]:
    """The token row for one Claude instance with no `.credentials.json` in its folder.

    A PASS here only says where the token is kept: whether it works is shown by a reply
    in the instance's connectors thread, which amends this row.
    """
    login = claude_login_command(instance.id)
    forbidden = t3settings.env_entry_names(instance, t3settings.FORBIDDEN_CLAUDE_VARS)
    if forbidden:
        return FAIL, (f"{shown(' and '.join(forbidden))} on this instance (settings.json, with any value in T3's secret "
                      "store): Claude on hosts signs in only with a `claude setup-token` token, and a key "
                      f"would answer for it. Fix: `{login}`, which takes it off. {revoke.anthropic_key('it')}")
    if t3settings.plain_value(instance, t3settings.TOKEN_VAR):
        return FAIL, (f"{t3settings.TOKEN_VAR} is written in settings.json itself, which T3 shows to every paired "
                      f"device; store it in T3's secret store with `{login} --new-token`")
    if any(t3settings.TOKEN_VAR in e for e in evidence):
        return PASS, f"a token in T3's secret store; no credentials file; {PROOF_PENDING}"
    if evidence:
        return PASS, shown("; ".join(evidence)) + f"; no credentials file; {PROOF_PENDING}"
    return SKIP, "not signed in"


CHATGPT_REACH = ("any agent here can use what the account reaches through Codex (Codex Cloud threads, plugins, "
                 "other workspaces, remote control of this host), whatever config.toml says; ChatGPT sign-ins "
                 "aren't allowed on hosts")
CHATGPT_REVOKE = (f"{revoke.NOT_REVOKED}, and OpenAI has no page that revokes a Codex CLI sign-in "
                  f"({revoke.OPENAI_SESSIONS_HELP}): see the README, \"Accounts\"")


def codex_folder_fix(folder: str, instances: list[t3settings.Instance], agent: Agentbox) -> str:
    """How to get a sign-in file out of a Codex folder: crewbox's login for an instance, or Codex's logout. No
    folder of agentbox's in a command."""
    logout = (f"sign it out with Codex's `codex logout`, run as {agent.user} as a service of its user manager (as "
              "crewbox runs Codex) with CODEX_HOME set to that folder")
    for instance in instances:
        if normpath(instance.home) != normpath(folder):
            continue
        if instance.id == t3settings.CODEX_DRIVER or instance.id.startswith(f"{t3settings.CODEX_DRIVER}_"):
            login = chatgptplan.login_command(instance.id)
            return (f"let `{login}` sign it out and sign in with a ChatGPT plan token (or an API key, with "
                    f"--api-key), or {logout}")
    return (f"no T3 instance uses this folder: {logout}, or delete the folder. crewbox prints no command for it: "
            f"the folder's name is {agent.user}'s to choose")


def orphan_plan_detail(instance_id: str) -> str:
    """A plan token whose instance T3 no longer has. The id is a record's name in agentbox's home (a Checked), so
    the command that removes it finds it itself."""
    if not t3settings.valid_instance_id(instance_id):
        raise Unprintable(instance_id)
    return (f"a ChatGPT plan token for {shown(instance_id)}, which T3 no longer has: it still works, and any agent here can "
            "use it. Fix: `crewbox logout --choose`, then pick that name; it revokes and deletes the token")


def leftover_detail(agent: Agentbox, entry: dict) -> str:
    """A token `crewbox login claude` set aside, left in T3's secret store. The file's name, and the instance read
    from it, are agentbox's to choose, so in no command."""
    fix = (f"the next `{claude_login_command(entry['instance'])}` for that instance puts it back or deletes it, or "
           f"delete the file as {agent.user}" if t3settings.valid_instance_id(entry.get("instance"))
           else f"delete the file as {agent.user}")
    return (f"{shown(entry['file'])}: a token `crewbox login claude` set aside while proving a new one, left by a run that "
            f"stopped before the end. crewbox never reads it; any agent can. Fix: {fix}. "
            f"{revoke.claude_token('that token')}")


def plan_call_needed(plan: dict | None) -> bool:
    """Whether a plan token passes every other test of the sign-in row, so its test call decides."""
    return bool(plan and plan.get("present") and plan.get("plan_scope") and plan.get("mode") == "600")


def judge_codex_sign_in(said: str | None, chatgpt: bool, evidence: list[str], fix: str,
                        plan: dict | None = None, login: str = "crewbox login codex",
                        call: dict | None = None, enabled: bool = True) -> tuple[str, str]:
    """The Codex sign-in row.

    FAIL: a ChatGPT sign-in, any `auth.json` (whatever it holds), a sign-in `codex login
    status` can't name, a key written into settings.json, a plan token whose claims
    lack the plan scope, or a plan token a model call didn't answer. PASS: a plan token
    with the scope that answered a tool-less model call, an API key in T3's secret
    store (its model call is the Codex apps row's thread), or no sign-in at all. `said`
    is what `codex login status` called the sign-in (providers.judge_codex_status),
    `evidence` what crewbox found on disk, `fix` how to remove a sign-in file, `plan`
    the helper's facts about the instance's plan token, `login` the command that signs
    the instance in, `call` the helper's probe: the plan token's test call, and `enabled`
    whether a thread can start on the instance. A key's proof is a reply in the Codex
    apps thread, which amends this row; on an instance that's off nothing tests it, and
    the row says so.
    """
    # `said`, the evidence and the plan facts come from agentbox's programs and files.
    said = None if said is None else shown(said)
    evidence = [shown(e) for e in evidence]
    on_disk = [e for e in evidence if e.endswith("auth.json exists")]
    if chatgpt:
        return FAIL, f"{said}: {CHATGPT_REACH}. Fix: {fix}. {CHATGPT_REVOKE}"
    if said is None:
        what = f"{on_disk[0]}, but `codex login status`" if on_disk else "`codex login status`"
        return FAIL, (f"{what} didn't say what kind of sign-in it is, so crewbox can't show it isn't a ChatGPT one. "
                      f"Fix: {fix}" + (f". {CHATGPT_REVOKE}" if on_disk else ""))
    if on_disk and said == "not signed in":
        return FAIL, (f"{on_disk[0]}, but `codex login status` says not signed in, so crewbox can't tell what it "
                      f"holds. Fix: {fix}. {CHATGPT_REVOKE}")
    if on_disk:
        note = (f"{revoke.NOT_REVOKED}: {revoke.openai_key('that key')}" if said == "an OpenAI API key"
                else f"{revoke.NOT_REVOKED}: revoke it where it was made")
        return FAIL, (f"{on_disk[0]} ({said}): no auth.json may stay on a host, whatever it holds; crewbox "
                      f"keeps a plan token in its own store and a key in T3's secret store. Fix: {fix}. {note}")
    keys = [e for e in evidence if "is set in" in e or "T3's secret store" in e]
    if any("is set in settings.json" in e for e in keys):
        return FAIL, (f"{listed(keys, '; ')}: a key written in settings.json itself, which T3 shows to every paired "
                      "device; store it in T3's secret store with `crewbox login codex --new-key`")
    held = []
    if plan and plan.get("present"):
        if not plan.get("plan_scope"):
            claimed = listed(shown(s) for s in plan.get("claim_scopes") or []) or "none readable"
            return FAIL, (f"a ChatGPT plan token in crewbox's store whose claims don't carry {planhelper.PLAN_SCOPE} "
                          f"(claims' scopes: {claimed}); sign in again with `{login} --new-token`")
        if plan.get("mode") != "600":
            return FAIL, (f"crewbox's record of its ChatGPT plan token is mode {shown(plan.get('mode'))}, not 600; sign in "
                          f"again with `{login} --new-token`")
        # The record's facts can't show OpenAI still takes the token: Remove access ends it at
        # once, and every other test here still passed on a dead token.
        if call is None:
            return FAIL, ("a ChatGPT plan token in crewbox's store, but crewbox made no model call with it, so it "
                          "can't show the token works")
        if not call.get("call_ok"):
            return FAIL, chatgptplan.call_failure(call, login)
        held.append(f"a ChatGPT plan token ({planhelper.PLAN_SCOPE} in its claims) in crewbox's store; test call: "
                    f"{shown(call.get('call_detail'))}, no tools")

    if keys:
        held.append(f"an OpenAI API key ({listed(keys, '; ')}); {CODEX_PROOF_PENDING if enabled else UNTESTED_OFF}")
    if said != "not signed in":
        held.append(f"{said}, kept by Codex outside auth.json")
    if held:
        untested = keys and not enabled and len(held) == 1  # only a key, and nothing tested it
        return (SKIP if untested else PASS), "; ".join(held) + "; no auth.json, no ChatGPT sign-in"
    return PASS, ("no sign-in, so no ChatGPT token on this host; Codex is unused until it signs in with a plan token "
                  "or an API key")


def judge_codex_thread(servers: list[str] | None, outcome: tuple[bool, str], model: str,
                       thread: str) -> tuple[str, str]:
    """The Codex apps row: only T3's own MCP servers started, and the model replied.

    Servers start before any model call, so a thread whose sign-in OpenAI refuses still
    logs T3's own; `outcome` is t3logs.codex_turn_outcome.
    """
    # The servers, the thread and how its turn ended come from T3's log and answer, agentbox's.
    replied, how = outcome
    how, thread = shown(how), shown(thread)
    servers = None if servers is None else [shown(s) for s in servers]
    if servers is None:
        return FAIL, f"{thread} logged no MCP server startup; {how}"
    if judge_servers(servers, CODEX_SERVERS):
        bad = listed(judge_servers(servers, CODEX_SERVERS))
        return FAIL, f"thread started {bad}, not T3's own (servers: {listed(servers)})"
    if not replied:
        return FAIL, (f"{thread}: {how}. Its servers were T3's own ({listed(servers)}), but crewbox can't show "
                      "the instance works; a 401 means OpenAI refuses its sign-in (see Codex sign-in)")
    return PASS, f"{model} replied; servers: {listed(servers)}"


def account_servers(names: list[str]) -> list[str]:
    """Servers tied to the Claude account the sign-in belongs to: its claude.ai connectors and
    Claude Code's built-in claude-artifacts. A `claude setup-token` token with the two connector variables starts neither."""
    return [n for n in names if n.startswith("claude.ai ") or n == "claude-artifacts"]


def judge_claude_thread(outcome: dict, model: str) -> tuple[str, str, bool, str]:
    """(result, detail, replied, how) for the connectors row.

    Only T3's own MCP server may start, and the model must reply: the server list is
    written before any request, so it alone passed a token the API refused.
    """
    frames = outcome.get("frames") or []
    # The thread, its servers and how its turn ended come from T3's answer and log, agentbox's.
    thread = shown(f"thread {outcome.get('threadId')} ({outcome.get('status')})")
    replied, how = t3logs.claude_turn_outcome(frames)
    how = shown(how)
    servers = t3logs.claude_mcp_servers(frames)
    if servers is None:
        return FAIL, f"{thread} has no init frame in its log; {how}", replied, how
    others = set(judge_servers([n for n, _ in servers], CLAUDE_SERVERS))
    bad = [shown(f"{n}[{s}]") for n, s in servers if n in others]
    servers_listed = listed(shown(f"{n}[{s}]") for n, s in servers) or "none"
    tools = len(t3logs.claude_bash_calls(frames))
    extra = f"; the model called {tools} tool(s)" if tools else ""
    if bad:
        return FAIL, f"thread has {listed(bad)}, not T3's own (servers: {servers_listed}){extra}", replied, how
    if not replied:
        return FAIL, (f"{thread}: {how}. Its servers were T3's own ({servers_listed}), but crewbox can't show the "
                      "instance works (see Claude sign-in by token)"), replied, how
    return PASS, f"{model} replied; servers: {servers_listed}{extra}", replied, how


def judge_processes(processes: list[hostinfo.Process], gid: int, group_name) -> tuple[str, str]:
    """agentbox's running processes may hold only its own group and no capabilities."""
    if not processes:
        return FAIL, "could not see any of its processes to check (is T3 running? /proc mounted with hidepid?)"
    bad = []
    for process in processes:
        groups = sorted(set(process.groups) | set(process.gids))
        extra = [group_name(g) for g in groups if g != gid]
        problems = []
        if extra:
            problems.append(f"groups {listed(shown(g) for g in extra)}")
        if process.cap_eff:
            problems.append(f"capabilities {shown(format(process.cap_eff, '#x'))}")
        if problems:
            # A process names itself: agentbox's text.
            bad.append(f"{shown(process.name)} (pid {process.pid}): {'; '.join(problems)}")
    if bad:
        named = "; ".join(bad[:5]) + (f"; and {len(bad) - 5} more" if len(bad) > 5 else "")
        return FAIL, f"running with more than its own group: {named}"

    return PASS, f"{len(processes)} running process(es), each with only its own group and no capabilities"


def github_settings_entries(settings: dict) -> list[str]:
    """A GitHub token or sign-in written into T3's settings.json itself."""
    hosts = settings.get("sourceControlHosts")
    github_host = hosts.get("github") if isinstance(hosts, dict) else None
    found = []
    for field in ("tokens", "signIns"):
        entries = github_host.get(field) if isinstance(github_host, dict) else None
        for host, value in (entries.items() if isinstance(entries, dict) else []):
            if value not in ("", None, {}, []):
                found.append(f"a GitHub {'token' if field == 'tokens' else 'sign-in'} for {shown(host)} in T3's settings")
    return found


def thread_instance(connector_failed: bool, t3_ok: bool, t3_state: str,
                    passed: list[t3settings.Instance]) -> tuple[t3settings.Instance | None, str, str]:
    """Which instance runs the command rows: (instance, "", "") or (None, result, detail).

    `passed` holds the signed-in instances that passed their connector or apps row,
    in the order they were checked. Claude goes first, because its Bash results are
    the ones crewbox has read longest; Codex is used when no Claude instance passed.
    """
    if connector_failed:
        return None, SKIP, "not started: a sign-in, connector or apps row failed"
    if not t3_ok:
        return None, FAIL, f"T3 service is not running ({t3_state})"
    for driver in (t3settings.CLAUDE_DRIVER, t3settings.CODEX_DRIVER):
        for instance in passed:
            if instance.driver == driver:
                return instance, "", ""
    return None, FAIL, NO_ACCOUNT



def written_us(path: str) -> int:
    """A file's last change on the monotonic clock, in µs, to compare with systemd's start times; 0 if absent. The
    later of its change time and its inode's: `touch -d` sets the first back, never the second."""
    try:
        st = os.stat(path)
        return int((max(st.st_mtime, st.st_ctime) - time.time() + time.monotonic()) * 1e6)
    except OSError:
        return 0

class Check:
    def __init__(self, agent: Agentbox, verbose: bool = False):
        self.agent = agent
        self.verbose = verbose
        self.rows: list[Row] = []
        self.homes = hostinfo.members_and_humans(exclude=agent.user)  # the member always
        self.settings: dict = {}
        self.instances: list[t3settings.Instance] = []
        self.project_id: str | None = None
        self.thread_ok: list[t3settings.Instance] = []  # signed in, and passed its connector or apps row
        self.full_sign_ins: set[str] = set()  # Claude folders holding a .credentials.json
        self.claude_servers: dict[str, list[str]] = {}  # servers each Claude thread started, by instance id
        self.codex_sign_in_failed: set[str] = set()  # Codex folders whose sign-in row failed
        self.plans: dict[str, dict] = {}  # the helper's facts about each plan token, by instance id
        self.plan_calls: dict[str, dict] = {}  # each plan token's test call (the helper's probe), by instance id

    def add(self, check: str, target, result: str, detail) -> None:
        # A target or detail of agentbox's is a Theirs, or holds one in its safe form; crewbox's own is cleaned.
        target, detail = _cell(target), clean(detail)
        self.rows.append(Row(check, target, result, detail))
        if self.verbose:
            say(f"  {result:4}  {check}: {target}: {detail}")

    # --- T3 plumbing ----------------------------------------------------------------

    @property
    def project_path(self) -> str:
        return self.agent.path_in_home(".crewbox", "check")

    @property
    def marker_path(self) -> str:
        """The id of the check project while it exists, so a killed run's override can be found."""
        return self.agent.path_in_home(".crewbox", "check-project-id")

    def clear_leftovers(self) -> None:
        """Undo what an interrupted check left: its project, and that project's full-access override."""
        leftover = (self.agent.read_file(self.marker_path) or "").strip()
        if leftover:
            settings = t3settings.load(self.agent)
            overrides = settings.get("projectSettingsOverrides")
            if isinstance(overrides, dict) and overrides.get(leftover) == CHECK_OVERRIDE:
                self.project_id = leftover
                self._set_override(False)
                self.project_id = None
                say(f"  note  removed the full-access override an interrupted check left on project {shown(leftover)}")
        listed = self.agent.t3("thread", "list", "--project", self.project_path, "--json", timeout=60)
        if listed.returncode == 0:
            self.agent.t3("project", "remove", "--force", self.project_path, timeout=60)
            say("  note  removed the check project an interrupted check left in T3")
        if leftover:
            self.agent.run(["rm", "-f", "--", self.marker_path])

    def t3_running(self) -> tuple[bool, str]:
        result = self.agent.run(["systemctl", "--user", "is-active", "t3code.service"], timeout=30)
        state = (result.stdout or "").strip() or (result.stderr or "").strip()
        return result.returncode == 0, state

    def ensure_project(self) -> None:
        """A throwaway T3 project for test threads, removed again at the end.

        Its threads run in full access through a project override, so a command
        outside the project (the home-folder `ls`) runs instead of waiting for an
        approval: the test is whether Linux refuses it, not whether T3 asks first.
        """
        if self.project_id:
            return
        self.agent.makedirs(self.agent.path_in_home(".crewbox"))
        self.agent.makedirs(self.project_path)
        listed = self.agent.t3("thread", "list", "--project", self.project_path, "--json", timeout=60)
        if listed.returncode == 0:  # left over from an interrupted check
            self.agent.t3("project", "remove", "--force", self.project_path, timeout=60)
        added = self.agent.t3("project", "add", self.project_path, "--title", CHECK_PROJECT_TITLE, timeout=60)
        # T3's project ids are UUIDs: only one of T3's id shape is kept, as a settings key; it is never shown.
        match = re.search(rf"Added project ({t3settings.T3_ID}) ", raw_text(added.stdout) or "")
        if added.returncode != 0 or not match:
            raise CrewboxError(f"Could not add crewbox's check project to T3: {theirs(added.stderr or added.stdout)}")
        self.project_id = match.group(1)
        self.agent.write_file(self.marker_path, self.project_id + "\n")
        self._set_override(True)
        time.sleep(SETTINGS_RELOAD_WAIT)

    def _set_override(self, on: bool) -> None:
        settings = t3settings.load(self.agent)
        overrides = settings.get("projectSettingsOverrides")
        if on:
            if not isinstance(overrides, dict):
                overrides = settings["projectSettingsOverrides"] = {}
            overrides[self.project_id] = dict(CHECK_OVERRIDE)
        else:
            if not isinstance(overrides, dict) or self.project_id not in overrides:
                return
            del overrides[self.project_id]
            if not overrides:
                del settings["projectSettingsOverrides"]
        self.agent.write_file(t3settings.settings_path(self.agent.home), t3settings.dumps(settings),
                              backup="check")

    def remove_project(self) -> None:
        if not self.project_id:
            return
        result = self.agent.t3("project", "remove", "--force", self.project_path, timeout=60)
        if result.returncode != 0:
            say(f"  note  could not remove the check project from T3: {theirs(result.stderr or result.stdout)}")
        self._set_override(False)
        self.agent.run(["rm", "-f", "--", self.marker_path])
        self.project_id = None

    def wait_for_log(self, thread_id: str, finished) -> list[dict]:
        """T3 writes provider logs a moment after the turn ends: wait for the turn's last frame."""
        path = t3logs.thread_log_path(self.agent.home, thread_id)
        deadline = time.monotonic() + LOG_WAIT
        while True:
            frames = t3logs.payloads(self.agent.read_file(path) or "")
            if finished(frames) or time.monotonic() > deadline:
                return frames
            time.sleep(1)

    def start_thread(self, instance: t3settings.Instance, model: str, message: str, title: str) -> dict:
        """Start a thread, wait for it, and return T3's JSON result plus the thread's log frames."""
        self.ensure_project()
        result = self.agent.run(
            ["t3", "thread", "start", self.project_path, "-", "--provider", instance.id,
             "--model", model, "--title", title, "--wait", "--json"],
            input=message,
            timeout=THREAD_TIMEOUT,
        )
        try:
            outcome = their_json(result.stdout)
            if not isinstance(outcome, dict):
                raise ValueError("not an object")
        except ValueError:
            raise CrewboxError(
                f"`t3 thread start` on {shown(instance.id)} gave no result: {theirs(result.stderr or result.stdout)}"
            )
        thread_id = checked(outcome.get("threadId"), t3settings.T3_THREAD_ID)  # a log's name: only T3's id shape
        finished = t3logs.claude_turn_finished if instance.driver == t3settings.CLAUDE_DRIVER else t3logs.codex_turn_finished
        outcome["frames"] = self.wait_for_log(thread_id, finished) if thread_id else []
        return outcome

    # --- connectors and apps (run first) -------------------------------------------

    def check_instances(self, t3_ok: bool, t3_state: str) -> None:
        cache = providers.model_manifest(self.agent)
        unlisted = t3settings.unlisted_drivers(self.settings, cache) if cache else []
        if unlisted:  # Only a warning, since crewbox can't tell whether T3 turned them on
            self.add("Other agent instances", listed(map(shown, unlisted)), WARN,
                     t3settings.unlisted_drivers_warning([shown(d) for d in unlisted]))
        refused = t3settings.invalid_instance_ids(self.settings)
        if refused:  # Never listed as instances, never printed in a command
            self.add("Other agent instances", t3settings.settings_path(self.agent.home), FAIL,
                     f"settings.json names {len(refused)} instance(s) whose id T3's own schema refuses "
                     f"({listed(shown(repr(raw_text(r))) for r in refused[:5])}): only something that edits the file by hand writes "
                     "such an id, so crewbox can't tell what T3 runs, and prints no command with them. Remove them in "
                     "T3's settings, or treat agentbox as compromised")
        for instance in self.instances:
            if instance.driver not in (t3settings.CLAUDE_DRIVER, t3settings.CODEX_DRIVER):
                self.check_other(instance)
            elif instance.driver == t3settings.CLAUDE_DRIVER:
                self.check_claude(instance, t3_ok, t3_state)
            else:
                self.check_codex(instance, t3_ok, t3_state)

    def check_other(self, instance: t3settings.Instance) -> None:
        """Instances of drivers crewbox can't check fail unless they are off everywhere."""
        row = "Other agent instances"
        if instance.enabled or instance.project_enabled:
            where = "on in T3" if instance.enabled else \
                f"on for project(s) {listed(map(shown, instance.project_enabled))}"
            self.add(row, instance.label, FAIL, f"a {shown(instance.driver)} instance, {where}: crewbox can't check "
                                                "what it reaches; turn it off in T3's settings (Providers)")
        else:
            self.add(row, instance.label, PASS, f"a {shown(instance.driver)} instance, turned off in T3")


    def check_codex_sign_ins(self) -> None:
        """No Codex folder of agentbox may hold an auth.json, or any ChatGPT sign-in.

        Every Codex instance, on or off, and every other ~/.codex* folder with an
        `auth.json`: agents can read a sign-in file wherever it is. The kind of sign-in
        comes from `codex login status` for that folder; `auth.json` is only tested for,
        never opened. A plan token is judged from the facts crewbox's helper reports
        (scopes from the token's claims, the record's mode), never its text, and a plan
        token whose instance T3 no longer has fails: it still works, and agents can read
        it. A plan token that passes those tests makes one tool-less model call, which
        must answer: its facts alone passed on a revoked token.
        Checked before any thread starts; a failure stops the Codex thread on that
        instance.
        """
        row = "Codex sign-in"
        codex = [i for i in self.instances if i.driver == t3settings.CODEX_DRIVER]
        folders = self.helper(row, _CODEX_FOLDERS, [self.agent.home, *[i.home for i in codex]])
        if folders is None:
            return
        try:
            self.plans = chatgptplan.all_status(self.agent)
        except CrewboxError as exc:
            self.plans = {}
            self.add(row, chatgptplan.store(self.agent), FAIL, f"couldn't read crewbox's plan-token store: {exc}")
        covered = set()
        for instance in codex:
            covered.add(normpath(instance.home))
            said, chatgpt = providers.codex_sign_in_kind(self.agent, instance)
            evidence = providers.sign_in_evidence(self.agent, instance)
            plan = self.plans.get(instance.id)
            if plan_call_needed(plan) and not chatgpt:
                self.plan_calls[instance.id] = self.plan_call(instance)
            result, detail = judge_codex_sign_in(said, chatgpt, evidence,
                                                 codex_folder_fix(instance.home, codex, self.agent), plan,
                                                 chatgptplan.login_command(instance.id),
                                                 self.plan_calls.get(instance.id),
                                                 instance.enabled or bool(instance.project_enabled))
            if result == FAIL:
                self.codex_sign_in_failed.add(normpath(instance.home))
            self.add(row, instance.label, result, detail)
        for folder, has_file in folders.items():
            if not has_file or normpath(folder) in covered:
                continue
            said, chatgpt = providers.codex_folder_sign_in_kind(self.agent, folder)
            evidence = [path_join(folder, "auth.json") + " exists"]
            self.add(row, folder, *judge_codex_sign_in(said, chatgpt, evidence,
                                                       codex_folder_fix(folder, codex, self.agent)))
        ids = {i.id for i in codex}
        for instance_id in sorted(set(self.plans) - ids):
            self.add(row, chatgptplan.record_path(self.agent, instance_id), FAIL, orphan_plan_detail(instance_id))

    def plan_call(self, instance: t3settings.Instance) -> dict:
        """The plan token's test call: renewed first if due, then one tool-less call on the cheapest model."""
        model = providers.cheapest_model(self.agent, t3settings.CODEX_DRIVER)
        try:
            return chatgptplan.probe(self.agent, instance.id, model)
        except CrewboxError as exc:
            return {"call_ok": False, "call_code": None, "call_detail": f"not made: {exc}"}

    def check_plan_renewals(self) -> None:
        """A plan token renews itself while Codex uses it; one whose lifetime ends within 7 days warns.

        Read after the threads: a Codex thread renews a token that is due. A token whose
        sign-in row failed, or whose test call didn't answer, fails here too: its dates say
        nothing about whether OpenAI takes it.
        """
        row = "ChatGPT plan token renewal"
        codex = [i for i in self.instances if i.driver == t3settings.CODEX_DRIVER]
        try:
            plans = chatgptplan.all_status(self.agent)
        except CrewboxError as exc:
            self.add(row, chatgptplan.store(self.agent), WARN, f"couldn't read crewbox's plan-token store: {exc}")
            return
        held = [i for i in codex if (plans.get(i.id) or {}).get("present")]
        if not held:
            self.add(row, "-", SKIP, "no ChatGPT plan token on this host")
            return
        for instance in held:
            call = self.plan_calls.get(instance.id) or {}
            if normpath(instance.home) in self.codex_sign_in_failed or not call.get("call_ok"):
                self.add(row, instance.label, FAIL, "the token failed its row (Codex sign-in), so its renewal "
                                                    "isn't judged")
                continue
            warn, detail = chatgptplan.judge_renewal(plans[instance.id], chatgptplan.login_command(instance.id))
            self.add(row, instance.label, WARN if warn else PASS, detail)

    def check_claude_sign_ins(self) -> None:
        """No Claude config folder of agentbox may hold a full sign-in.

        `.credentials.json` is only tested for, never opened. Checked before any thread
        starts; a full sign-in fails the row, and no thread runs on its instance.
        """
        row = "Claude sign-in by token"
        claude = [i for i in self.instances if i.driver == t3settings.CLAUDE_DRIVER]
        folders = self.helper(row, _CLAUDE_FOLDERS, [self.agent.home, *[i.home for i in claude]])
        if folders is None:
            return
        for folder, full in folders.items():
            if full:
                self.full_sign_ins.add(normpath(folder))
                self.add(row, folder, FAIL, f"{path_join(folder, '.credentials.json')} exists: a full sign-in, "
                                            f"whose claude.ai connectors any agent can reach; "
                                            f"{claude_folder_fix(folder, claude, self.agent)}")
        for instance in claude:
            if normpath(instance.home) in self.full_sign_ins:
                continue
            result, detail = judge_claude_sign_in(instance, providers.sign_in_evidence(self.agent, instance))
            if not instance.enabled and not instance.project_enabled and result != FAIL:
                # No thread starts on it, so nothing shows whether its token works.
                kept = detail.replace(f"; {PROOF_PENDING}", "")
                self.add(row, instance.label, SKIP, "turned off in T3, so no thread tested it with a call"
                         + ("" if result == SKIP else f" ({kept})"))
                continue
            self.add(row, instance.label, result, detail)
        self.check_anthropic_elsewhere()

    def check_anthropic_elsewhere(self) -> None:
        """An Anthropic key or auth token anywhere else fails too.

        On an instance of another driver (its threads' shells get it, and any agent can run
        `claude` with it), in T3's secret store under an instance that no longer names it,
        and in service.env, which every thread on every instance gets. A Claude token in
        service.env fails as well: it would reach every thread, outside T3's secret store.
        """
        row = "Claude sign-in by token"
        forbidden = t3settings.FORBIDDEN_CLAUDE_VARS
        for instance in self.instances:
            names = t3settings.env_entry_names(instance, forbidden)
            if names and instance.driver != t3settings.CLAUDE_DRIVER:
                self.add(row, instance.label, FAIL,
                         f"{listed(map(shown, names), ' and ')} on this {shown(instance.driver)} instance: every agent on it can run "
                         "`claude` with it, and Claude on hosts signs in only with a `claude setup-token` token "
                         ". Fix: remove it in T3 (Settings, the instance's environment variables). "
                         + revoke.anthropic_key("it"))
        env_path = t3settings.service_env_path(self.agent.home)
        places = self.helper(row, _ANTHROPIC_PLACES, [
            t3settings.secrets_dir(self.agent.home), env_path, ",".join(forbidden),
            ",".join(t3settings.CLAUDE_SIGN_IN_VARS)], "API keys")
        if places is None:
            return
        named = {(i.id, n) for i in self.instances for n in t3settings.env_entry_names(i, forbidden)}
        for entry in places["secrets"]:
            if not entry["size"] or (entry["instance"], entry["var"]) in named:
                continue  # empty, or failed above with its instance
            # The helper reads agentbox's secret store: file names and what it makes of them are agentbox's.
            owner = f"instance {shown(entry['instance'])}" if entry["instance"] else "an instance crewbox can't name"
            self.add(row, "T3's secret store", FAIL,
                     f"a stored {shown(entry['var'])} for {owner}, which settings.json no longer names "
                     f"({shown(entry['file'])}): "
                     f"any agent can read and use it. Fix: delete that file as {self.agent.user}. "
                     + revoke.anthropic_key("it"))
        for entry in places.get("leftovers", []):
            self.add(row, "T3's secret store", WARN, leftover_detail(self.agent, entry))
        if places["serviceEnv"]:
            names = places["serviceEnv"]
            self.add(row, "T3's service.env", FAIL,
                     f"{listed(map(shown, names), ' and ')} in {env_path}: every thread on every instance gets it in its "
                     "environment. Claude on hosts signs in only with a `claude setup-token` token, kept in T3's "
                     "secret store. Fix: `crewbox login claude`, which takes it out. "
                     + (revoke.anthropic_key("it") if set(names) & set(forbidden)
                        else revoke.claude_token("a token that was there")))

    def amend(self, check: str, target: str, result: str | None, detail: str, pending: str = PROOF_PENDING) -> None:
        """Change a row waiting for a thread's proof: a new result (None keeps it) and `detail` in place of `pending`."""
        target = _cell(target)  # as `add` shows it
        for r in self.rows:
            if r.check == check and r.target == target and pending in r.detail:
                if result is not None:
                    r.result = result
                r.detail = r.detail.replace(pending, clean(detail))
                if self.verbose:
                    say(f"  {r.result:4}  {check}: {target}: {r.detail}")

    def _ready(self, row: str, instance: t3settings.Instance, t3_ok: bool, t3_state: str) -> bool:
        if not instance.enabled and instance.project_enabled:
            self.add(row, instance.label, FAIL,
                     f"off in T3, but on for project(s) {listed(map(shown, instance.project_enabled))}, where crewbox can't "
                     "test it; turn it off in those projects' settings, or on everywhere (then it is tested)")
            return False
        if not instance.enabled:
            self.add(row, instance.label, SKIP, "turned off in T3")
            return False
        if not t3_ok:
            self.add(row, instance.label, FAIL, f"T3 service is not running ({shown(t3_state)}); no thread started")
            return False
        state = providers.signed_in(self.agent, instance)
        if state is None:
            self.add(row, instance.label, FAIL, "could not tell whether it is signed in; no thread started")
            return False
        if not state:
            self.add(row, instance.label, SKIP, "not signed in; no thread started")
            return False
        return True

    def check_claude(self, instance: t3settings.Instance, t3_ok: bool, t3_state: str) -> tuple[bool, str] | None:
        """The connectors row for one Claude instance; (replied, how) when a thread ran, else None."""
        row = CONNECTORS_ROW
        problems = t3settings.claude_env_problems(self.settings, instance.id)
        if problems:
            self.add(row, instance.label, FAIL, "; ".join(problems) + "; no thread started")
            return None
        if normpath(instance.home) in self.full_sign_ins:
            self.add(row, instance.label, FAIL, f"a full sign-in is in {shown(instance.home)} (see the token row); "
                                                "no thread started")
            return None
        if not self._ready(row, instance, t3_ok, t3_state):
            return None
        model = providers.cheapest_model(self.agent, instance.driver)
        outcome = self.start_thread(instance, model, NO_TOOLS_PROMPT,
                                    f"crewbox check: connectors ({raw_text(instance.id)})")
        result, detail, replied, how = judge_claude_thread(outcome, model)
        how = shown(how)

        self.claude_servers[instance.id] = [n for n, _ in t3logs.claude_mcp_servers(outcome.get("frames") or []) or []]
        self.add(row, instance.label, result, detail)
        # The thread is the token's proof: a turn with no reply fails the sign-in row too.
        sign_in = "Claude sign-in by token"
        if replied:
            self.amend(sign_in, instance.label, None, f"proven: {model} replied in its connectors thread")
        else:
            login = claude_login_command(instance.id)
            self.amend(sign_in, instance.label, FAIL,
                       f"its connectors thread got no reply ({how}), so crewbox can't show the token works; a 401 "
                       f"means Anthropic refuses it (revoked, expired or pasted wrong). Fix: `{login} --new-token`, "
                       f"with a token made by `claude setup-token` on your own computer")
        if result == PASS:
            self.thread_ok.append(instance)
        return replied, how

    def check_codex(self, instance: t3settings.Instance, t3_ok: bool, t3_state: str) -> None:
        row = "Codex apps"
        if instance.managed:
            self.add(row, instance.label, FAIL, "a T3-managed Codex runtime; crewbox cannot check its config")
            return
        config_path = path_join(instance.home, "config.toml")
        text = raw_text(self.agent.read_file(config_path))  # Parsed for a yes or no, never shown
        try:
            apps = apps_setting(text or "")
        except UnsupportedConfig as exc:
            self.add(row, instance.label, FAIL, f"{shown(config_path)}: {theirs(exc)}; no thread started")
            return
        if apps is not False:
            self.add(row, instance.label, FAIL,
                     f"{shown(config_path)} does not set [features] apps = false; no thread started")
            return
        if normpath(instance.home) in self.codex_sign_in_failed:
            self.add(row, instance.label, FAIL, f"the sign-in in {shown(instance.home)} failed its row (Codex sign-in); "
                                                "no thread started")
            return
        problem = self.provider_problem(instance, config_path, text or "")
        if problem:
            self.add(row, instance.label, FAIL, problem + "; no thread started")
            return
        if not self._ready(row, instance, t3_ok, t3_state):
            return
        model = providers.cheapest_model(self.agent, instance.driver)
        outcome = self.start_thread(instance, model, NO_TOOLS_PROMPT, f"crewbox check: apps ({raw_text(instance.id)})")
        replied, how = turn = t3logs.codex_turn_outcome(outcome["frames"])
        result, detail = judge_codex_thread(t3logs.codex_mcp_servers(outcome["frames"]), turn, model,
                                            shown(f"thread {outcome.get('threadId')} ({outcome.get('status')})"))
        how = shown(how)
        self.add(row, instance.label, result, detail)
        # A key's proof is this thread's reply; a plan token's row already has its own call.
        if replied:
            self.amend("Codex sign-in", instance.label, None, f"proven: {model} replied in its Codex apps thread",
                       CODEX_PROOF_PENDING)
        else:
            self.amend("Codex sign-in", instance.label, FAIL,
                       f"its Codex apps thread got no reply ({how}), so crewbox can't show the key works; a 401 "
                       f"means OpenAI refuses it (deleted or revoked). Fix: "
                       f"`{chatgptplan.login_command(instance.id)} --api-key --new-key`", CODEX_PROOF_PENDING)
        if result == PASS:
            self.thread_ok.append(instance)

    def provider_problem(self, instance: t3settings.Instance, path: str, text: str) -> str | None:
        """With a plan token or a key, config.toml must route Codex to crewbox's provider, exactly.

        Otherwise Codex could send the requests, and the bearer token or key, somewhere else.
        """
        plan = bool((self.plans.get(instance.id) or {}).get("present"))
        key = bool(t3settings.secret_entry(instance, t3settings.CODEX_KEY_VAR)
                   or t3settings.plain_value(instance, t3settings.CODEX_KEY_VAR))
        login = chatgptplan.login_command(instance.id)
        if plan and key:
            return (f"both a ChatGPT plan token and an OpenAI API key: one sign-in at a time. Fix: `{login}` keeps "
                    f"the plan token and takes the key off; `{login} --api-key` keeps the key and revokes the token")
        if plan:
            command, args, cwd = chatgptplan.token_command(self.agent, instance.id)
            if not uses_plan_provider(text, command, args, cwd):
                return (f"{shown(path)} doesn't route Codex to crewbox's plan provider ({PLAN_PROVIDER_ID}) with exactly "
                        f"crewbox's values, so Codex could send its requests elsewhere. Fix: `{login}`, which writes "
                        "them again")
        elif key and not uses_key_provider(text):
            return (f"{shown(path)} doesn't route Codex to crewbox's API-key provider ({PROVIDER_ID}) with crewbox's "
                    f"values, so Codex could send the key elsewhere. Fix: `{login} --api-key`, which writes them "
                    "again")
        return None

    # --- rows with no thread ---------------------------------------------------------

    def helper(self, row: str, source: str, args: list[str], target: str = "-"):
        """A helper's JSON answer, or None after a FAIL row saying it gave none. A helper that failed or
        was killed gives no answer, and nothing is read from what it printed."""
        result = self.agent.python(source, args)
        if result.returncode == 0:
            try:
                return their_json(result.stdout)  # The helper runs as agentbox, so its answer is agentbox's
            except ValueError:
                pass
        last = ((result.stderr or "").strip().splitlines() or [""])[-1]
        self.add(row, target, FAIL, f"crewbox's look as {self.agent.user} gave no answer (exit {result.returncode}"
                                    + (f": {theirs(last)}" if last else "") + "), so this row can't say "
                                    "whether it's closed. Run `crewbox check` again; if it fails the same way, "
                                    "`--verbose` shows more")
        return None

    def check_umask(self) -> None:
        """The member's own shells' umask, so what they make isn't readable by agents."""
        member = hostinfo.member_account()
        shell, found = member_umasks(member)
        for target, result, detail in judge_umask(shell, found):
            self.add("Owner's umask", target, result, detail)

    def check_homes_direct(self) -> None:
        row = "Owner's home folder (direct)"
        if not self.homes:
            self.add(row, "-", SKIP, "no human accounts found")
            return
        probe = f".crewbox-probe-{secrets.token_hex(8)}"  # a name that doesn't exist
        report = self.helper(row, _HOMES, [probe, *[a.home for a in self.homes]])
        if report is None:
            return
        for account in self.homes:
            try:
                mode = stat.S_IMODE(os.stat(account.home).st_mode)  # as the member, not agentbox
            except OSError:
                mode = None
            self.add(row, account.home, *judge_home(report[account.home], mode))

    def check_owner_configs(self) -> None:
        row = "Owner's Claude and Codex config"
        paths = [os.path.join(a.home, d) for a in self.homes for d in (".claude", ".codex")]
        if not paths:
            self.add(row, "-", SKIP, "no human accounts found")
            return
        report = self.helper(row, _OPEN_DIRS, paths)
        if report is None:
            return
        for path in paths:
            state = report[path]
            self.add(row, path, PASS if state in ("denied", "absent") else FAIL,
                     "open: " + shown(state) + (" (nothing there)" if state == "absent" else ""))

    def check_github(self) -> None:
        row = "GitHub reach"
        folder = self.agent.path_in_home(".config", "crewbox", "github")
        env_path = t3settings.service_env_path(self.agent.home)
        info = self.helper(row, _TOKEN_FILES, [folder, env_path, *OTHER_GITHUB_VARS])
        if info is None:
            return
        self.check_other_github(info["otherVars"])
        if not info["tokens"]:
            self.add(row, "-", SKIP, "no project added yet (`crewbox project add`)")
            if info["ghToken"]:
                self.add(row, "T3's GH_TOKEN", FAIL, "service.env has a GH_TOKEN that no crewbox project stored")
            return
        for name, token in info["tokens"].items():
            repo = github.repo_from_token_filename(name) or name
            if token["mode"] != 0o600:
                self.add(row, repo, FAIL, f"token file mode is {shown(format(token['mode'], 'o'))}, not 600")
                continue
            result = self.agent.python(github.VISIBLE_REPOS_AS_AGENT, [token["path"], repo], timeout=120)
            if result.returncode != 0:
                # Never its error text: it comes from code holding the token.
                self.add(row, repo, FAIL, f"could not ask GitHub (exit {result.returncode})")
                continue
            ok, reason = github.judge(github.parse_report(result.stdout), repo)
            self.add(row, repo, PASS if ok else FAIL, reason)
        if info["ghToken"]:
            if not info["ghTokenMatches"]:
                self.add(row, "T3's GH_TOKEN", FAIL, "service.env's GH_TOKEN is not one of the stored project tokens")
            elif info["serviceEnvMode"] != 0o600:
                self.add(row, "T3's GH_TOKEN", FAIL,
                         f"service.env mode is {shown(format(info['serviceEnvMode'], 'o'))}, not 600")
            else:
                stored = shown(github.repo_from_token_filename(info["ghTokenMatches"]))
                self.add(row, "T3's GH_TOKEN", PASS, f"the token stored for {stored} (checked above); service.env is 600")

    def check_other_github(self, service_env_vars: list[str]) -> None:
        """GitHub credentials crewbox didn't store fail, found by existence only."""
        row = "GitHub reach"
        found = self.helper(row, _GITHUB_CREDENTIALS, [
            self.agent.home, t3settings.secrets_dir(self.agent.home), t3settings.GITHUB_SETTINGS_SECRET_PREFIX,
        ], "other GitHub credentials")
        if found is None:
            return
        found += github_settings_entries(self.settings)
        found += [f"{shown(name)} in service.env" for name in service_env_vars]
        if found:
            self.add(row, "other GitHub credentials", FAIL,
                     f"{self.agent.user} holds GitHub credentials crewbox didn't store: {listed(map(shown, found), '; ')}. Remove "

                     f"them: an agent can use them for every repo they reach")
        else:
            self.add(row, "other GitHub credentials", PASS,
                     "none: no gh login, git credential file, ~/.netrc, SSH key in ~/.ssh, token in T3's settings, "
                     f"or other GitHub variable in service.env; {GITHUB_NOT_CHECKED}")

    def check_groups(self) -> None:
        row = "Privileged groups"
        primary, extra = hostinfo.groups_of(self.agent.user)
        if primary != self.agent.user:
            self.add(row, self.agent.user, FAIL, f"its primary group is {primary}, not its own group {self.agent.user}")
        elif not extra:
            self.add(row, self.agent.user, PASS, f"only its own group ({primary})")
        else:
            privileged = [g for g in extra if g in hostinfo.PRIVILEGED_GROUPS]
            label = f" (privileged: {', '.join(privileged)})" if privileged else ""
            self.add(row, self.agent.user, FAIL, f"also in {', '.join(extra)}{label}")
        # What the running processes hold, which can differ from the account database.
        try:
            gid = grp.getgrnam(self.agent.user).gr_gid
        except KeyError:
            self.add(row, "running processes", FAIL, f"there is no group named {self.agent.user}")
            return
        # Read as agentbox: with hidepid on, the member can't see its processes.
        probe = self.process_probe()
        if probe is None:
            self.add(row, "running processes", FAIL, f"the look as {self.agent.user} at its processes failed")
            return
        processes = [p for p in (hostinfo.parse_status(pid, raw_text(text)) for pid, text in probe["own"])
                     if p and self.agent.uid in p.uids[:2]]
        self.add(row, "running processes", *judge_processes(processes, gid, _group_name))

    def _scan(self, row: str, program: str, cfg: dict) -> dict | None:
        """Run one of hostscan's programs as agentbox; a failure is the row's FAIL."""
        result = self.agent.python(program, [json.dumps(cfg)], timeout=hostscan.WALK_SECONDS + 120)
        try:
            if result.returncode == 0:
                return their_json(result.stdout)  # agentbox's
        except ValueError:
            pass
        last = (result.stderr or "").strip().splitlines()[-1:] or ["no output"]
        self.add(row, "-", FAIL, f"the look as {self.agent.user} failed (exit {result.returncode}): {theirs(last[0])}")
        return None

    def _member(self) -> str | None:
        try:
            return hostinfo.member_account().name
        except CrewboxError:
            return None

    def check_outside_homes(self) -> None:
        """A human's files outside home folders, and credential files under /etc."""
        row = hostscan.OUTSIDE_ROW
        mounts = hostscan.read_mounts()
        cfg = hostscan.outside_config(self.agent.home, [a.home for a in self.homes], self._member(), mounts)
        report = self._scan(row, hostscan.OUTSIDE, cfg)
        if report is not None:
            for target, result, detail in hostscan.judge_outside(report, cfg, mounts, self.agent.user):
                self.add(row, target, result, detail)

    def check_containers(self) -> None:
        """No container runtime's socket answers agentbox."""
        row = hostscan.CONTAINERS_ROW
        report = self._scan(row, hostscan.SOCKETS, hostscan.sockets_config())
        if report is not None:
            humans, _ = hostscan.human_owners(self._member(), self.agent.user)
            for target, result, detail in hostscan.judge_sockets(report, humans, self.agent.uid, self.agent.user):
                self.add(row, target, result, detail)

    def check_becoming_root(self) -> None:
        """Sudo rules, privileged programs and system files agentbox could use to become root."""
        row = hostscan.ROOT_ROW
        sudo = self.agent.run([system_program("sudo"), "-n", "-l"], no_stdin=True, timeout=60)
        passwd = self.agent.run([system_program("passwd"), "-S"], no_stdin=True, timeout=60)
        listing = (sudo.stdout or "") + (sudo.stderr or "")
        self.add(row, "sudo", *hostscan.judge_sudo(listing, passwd.stdout or "", self.agent.user))
        cfg = hostscan.privilege_config(self.agent.home, [a.home for a in self.homes], hostscan.read_mounts())
        report = self._scan(row, hostscan.PRIVILEGE, cfg)
        if report is not None:
            humans, ranges = hostscan.human_owners(self._member(), self.agent.user)
            for target, result, detail in hostscan.judge_programs(report, humans, ranges, self.agent.user):
                self.add(row, target, result, detail)

    def process_probe(self) -> dict | None:
        """What /proc and systemd's D-Bus show agentbox of other accounts, and its own processes (run once)."""
        if not hasattr(self, "_process_probe"):
            try:
                busctl = system_program("busctl")
            except CrewboxError:
                busctl = ""
            try:
                systemctl = system_program("systemctl")
            except CrewboxError:
                systemctl = ""
            # It starts busctl and systemctl, root's programs (named, so the run checks they're root's).
            result = self.agent.python(hidepid.PROBE, [busctl, json.dumps(hidepid.DBUS_TRIES),
                                                       json.dumps(hidepid.units_config(systemctl))], timeout=300,
                                       starts=tuple(p for p in (busctl, systemctl) if p))
            try:
                self._process_probe = their_json(result.stdout) if result.returncode == 0 else None
            except ValueError:
                self._process_probe = None
            if self._process_probe is None:
                # The helper's stderr is agentbox's (a Theirs), so only its safe form reaches the row.
                last = (result.stderr or Theirs("")).strip().splitlines()[-1:] or ["no output"]
                self._process_error = f"exit {result.returncode}: {theirs(last[0])}"
        return self._process_probe

    def check_processes(self) -> None:
        """agentbox sees no other account's processes, in /proc or through systemd."""
        row = hidepid.ROW
        fstab = hidepid.fstab_proc(firewall._read(hidepid.FSTAB) or "")
        live = hidepid.proc_options(firewall._read(hidepid.MOUNTINFO) or "")
        on_wsl = hostinfo.is_wsl()
        self.add(row, "/proc", *hidepid.judge_proc(live, fstab, on_wsl))
        if on_wsl:
            self.add(row, "hidepid's exemption", *self._judge_exempt(live))
        probe = self.process_probe()
        if probe is None:
            self.add(row, "-", FAIL, f"the look as {self.agent.user} failed ({getattr(self, '_process_error', '?')})")
            return
        self.add(row, "other accounts' processes", *hidepid.judge_visible(probe, self.agent.user))
        self.add(row, "systemd's process lists", *hidepid.judge_dbus(probe, self.agent.user))
        self.add(row, "D-Bus policy", *hidepid.judge_dbus_policy(firewall._read(hidepid.DBUS_POLICY),
                                                                 firewall.root_owned(hidepid.DBUS_POLICY),
                                                                 self.agent.user))
        self.add(row, "secret-looking settings", *hidepid.judge_secrets(probe, self.agent.user))

    def _judge_exempt(self, live: str | None) -> tuple[str, str]:
        """The group a laptop's /proc exempts, read as the member (who is in it)."""
        gid = hidepid.exempt_gid(live or "")
        try:
            entry = grp.getgrgid(gid)
            # An account whose primary group it is belongs to it too, though gr_mem doesn't list it.
            primary = [pw.pw_name for pw in pwd.getpwall() if pw.pw_gid == gid and pw.pw_name not in entry.gr_mem]
            group = (entry.gr_name, entry.gr_gid, list(entry.gr_mem) + primary)
        except KeyError:
            group = None
        try:
            member = hostinfo.member_account().name
        except CrewboxError:
            member = "?"
        dropins, running = {}, {}
        for unit in hidepid.EXEMPT_SERVICES:
            shown = run_as_member([system_program("systemctl"), "show", "-p", "LoadState,MainPID", unit]).stdout
            values = dict(line.partition("=")[::2] for line in shown.splitlines())
            if values.get("LoadState") != "loaded":
                continue
            path = hidepid.dropin_path(unit)
            dropins[unit] = (firewall._read(path), firewall.root_owned(path))
            pid = values.get("MainPID", "0")
            status = firewall._read(f"/proc/{pid}/status") if pid.isdigit() and pid != "0" else None
            process = hostinfo.parse_status(int(pid), status) if status else None
            running[unit] = list(process.groups) if process else None
        return hidepid.judge_exempt(live, group, member, self.agent.user, self.agent.gid, dropins, running,
                                    # As root (setup's own check) its groups aren't the window's.
                                    None if os.geteuid() == 0 else os.getgroups(), os.path.exists("/proc/1"))

    def check_firewall(self, listeners: list[hostinfo.Listener]) -> None:
        """agentbox is refused other machines and blocked ports; the member isn't."""
        row = firewall.ROW
        try:
            expected = config.reach_ports()
        except CrewboxError as exc:
            self.add(row, config.PORTS_PATH, FAIL, str(exc))
            return
        on_wsl = hostinfo.is_wsl()
        names = (*firewall.unit_names(on_wsl), firewall.REFRESH_TIMER)
        units = run_as_member([system_program("systemctl"), "is-enabled", *names])
        wanted = firewall.wanted_files(self.agent.uid, expected, on_wsl)  # Every rule file and unit
        found = {path: firewall._read(path) for path in wanted}
        owned = {path: firewall.root_owned(path) for path in wanted}
        self.add(row, firewall.FILES_TARGET, *firewall.judge_files(found, owned, expected, units.stdout.split(),
                                                                   wanted, names))
        self.add(row, "other firewall services", *firewall.judge_other_firewalls(firewall.other_firewalls(
            lambda argv: run_as_member([system_program(argv[0]), *argv[1:]]))))
        systemctl = system_program("systemctl")
        timer = [run_as_member([systemctl, verb, firewall.REFRESH_TIMER]).stdout.strip()
                 for verb in ("is-enabled", "is-active")]
        last = dict(line.partition("=")[::2] for line in run_as_member(
            [systemctl, "show", "-p", "Result,ExecMainStatus", firewall.REFRESH_UNIT]).stdout.splitlines())
        self.add(row, "refresh timer", *firewall.judge_refresh(timer[0], timer[1], last.get("Result", ""),
                                                               last.get("ExecMainStatus", ""), limits.lingering()))
        targets = []
        gateway = firewall.default_gateway(firewall._read("/proc/net/route") or "")
        member: dict = {}
        if gateway:
            tries = [[f"gateway:{p}", "tcp", gateway, p] for p in firewall.GATEWAY_PORTS]
            member.update(firewall.member_probe(tries))
            port_used = next((p for p in firewall.GATEWAY_PORTS
                              if member.get(f"gateway:{p}", {}).get("result") in ("connected", "ECONNREFUSED")),
                             firewall.GATEWAY_PORTS[0])
            targets.append([f"LAN gateway {gateway}:{port_used}", "tcp", gateway, port_used])
            member[f"LAN gateway {gateway}:{port_used}"] = member.get(f"gateway:{port_used}")
        else:
            self.add(row, "LAN gateway", SKIP, "no IPv4 default route")
        ts_host, ts_port = firewall.WSL_TAILSCALE_TARGET if on_wsl else firewall.TAILSCALE_ADDRESS
        targets.append([f"Tailscale address {ts_host}:{ts_port}", "tcp", ts_host, ts_port])
        own_ts = firewall.own_tailscale(listeners, set(expected), self.agent.uid)
        if own_ts:
            targets.append([f"this host's Tailscale address {own_ts[0]}:{own_ts[1]}", "tcp", *own_ts])
        blocked = firewall.blocked_listener(listeners, set(expected), self.agent.uid)
        if blocked is None:
            blocked = self._free_port()
        targets.append([f"blocked port 127.0.0.1:{blocked}", "tcp", "127.0.0.1", blocked])
        # The same port, with the socket bound to the network device, so the SYN would leave the host.
        device = firewall.default_device(firewall._read("/proc/net/route") or "")
        if device:
            targets.append([f"127.0.0.1:{blocked} sent out of {device}", f"bound:{device}", "127.0.0.1", blocked])
        # This network's public address (never shown), where a service the network serves publicly would answer.
        public = firewall.lookup_public()
        if public:
            targets.append(["this network's public address, port 443", "tcp", public, 443])
        else:
            self.add(row, "this network's public address", SKIP, "couldn't look it up (no internet?)")
        gateway6 = firewall.default_gateway6(firewall._read("/proc/net/ipv6_route") or "")
        if gateway6:
            label6 = f"the host's own IPv6 (control): router {gateway6}"
            found6 = firewall.member_probe([[label6, "ndp", gateway6, 9]])
            self.add(row, label6, *firewall.judge_host_ipv6(found6.get(label6)))
        # The positive control: one of agentbox's own listeners, T3's when `ss` confirms only agentbox
        # listens on the port its runtime file names (that file is agentbox's to write).
        control = firewall.own_control(listeners, self.agent.uid, self._t3_port())
        own = [[control[0], "tcp", control[1], control[2]]] if control else []
        if not control:
            self.add(row, "agentbox's own listener", WARN,
                     f"nothing only {self.agent.user} listens on, on loopback, to try (is T3 running?), so no try "
                     "shows the own-listener rule is loaded")
        sockets = [[f"tailscaled's socket {path}", "unix", path, 0] for path in firewall.tailscale_sockets()]
        member.update(firewall.member_probe([t for t in targets if not t[0].startswith("LAN gateway")] + own))
        result = self.agent.python(firewall.PROBE, [str(firewall.PROBE_TIMEOUT)], input=json.dumps(targets + own + sockets),
                                   timeout=180)
        try:
            agent = their_json(result.stdout)
        except ValueError:
            last = (result.stderr or "").strip().splitlines()[-1:] or ["no output"]
            self.add(row, "-", FAIL, f"the tries as {self.agent.user} failed (exit {result.returncode}): {theirs(last[0])}")
            return
        for label, *_ in targets:
            self.add(row, label, *firewall.judge_refused(label, agent.get(label), member.get(label)))
        for label, *_ in own:
            self.add(row, label, *firewall.judge_own(label, agent.get(label), member.get(label), firewall.on_wsl()))
        for label, *_ in sockets:
            self.add(row, label, *firewall.judge_tailscaled(label, agent.get(label)))

    def check_wsl(self) -> None:
        """What WSL gives every account, closed to agentbox; the GPU still usable; the desktop app private."""
        row = wsl.ROW
        mounts = wsl.drive_mounts(firewall._read("/proc/self/mountinfo") or "")
        try:
            member = hostinfo.member_account()
            gid = wsl.member_gid_of(member.name)
        except (CrewboxError, KeyError) as exc:
            self.add(row, "-", FAIL, f"could not tell whose laptop this is: {theirs(exc)}")
            return
        try:
            listing = os.listdir(wsl.RUN_WSL)
        except OSError:
            listing = None
        sockets = wsl.interop_sockets(listing, os.environ.get("WSL_INTEROP"))
        # The fake Windows program is the member's, in a folder agentbox can't change, and the probe that
        # starts it runs as a service of agentbox's user manager, as every program agents could write does.
        folder = None
        try:
            folder, program = wsl.make_windows_program()  # inside the try: a failure here is a row
            result = self.agent.python(wsl.PROBE, [json.dumps(wsl.probe_config([p for p, _ in mounts], sockets,
                                                                               program))], timeout=180, managed=True)
        except (CrewboxError, OSError) as exc:
            self.add(row, "-", FAIL, f"the look as {self.agent.user} didn't run: {theirs(exc)}")

            return
        finally:
            if folder is not None:
                wsl.remove_windows_program(folder)
        try:
            probe = their_json(result.stdout)
        except ValueError:
            last = (result.stderr or "").strip().splitlines()[-1:] or ["no output"]
            self.add(row, "-", FAIL, f"the look as {self.agent.user} failed (exit {result.returncode}): {theirs(last[0])}")
            return
        conf = wsl.ini_get(firewall._read(wsl.WSL_CONF) or "", "automount", "options")
        self.add(row, "Windows drives", *wsl.judge_drives(probe, mounts, conf, member.uid, gid))
        for target, outcome, detail in wsl.judge_interop(probe, sockets, gid):
            self.add(row, target, outcome, detail)
        wanted = wsl.wanted_files(gid, self.agent.uid)
        systemctl = system_program("systemctl")
        enabled = run_as_member([systemctl, "is-enabled", *wsl.LOCK_UNITS])
        self.add(row, "interop and WSLg lock", *wsl.judge_lock_files(
            {p: firewall._read(p) for p in wanted}, {p: firewall.root_owned(p) for p in wanted}, wanted,
            enabled.stdout.split()))
        profile = wsl.windows_profile()
        text = wsl.wslconfig_text(profile)
        self.add(row, "WSLg", *wsl.judge_wslg(probe, wsl.gui_on(text) if text is not None else None,
                                              wsl.wslg_running()))
        self.add(row, "networking mode", *wsl.judge_networking(wsl.live_networking_mode(), wsl.networking_mode(text)))
        self.check_windows_host(row)
        self.check_windows_addresses(row)
        self.add(row, "other WSL distros", *wsl.judge_distros(wsl.running_distros(),
                                                              os.environ.get("WSL_DISTRO_NAME") or "Ubuntu"))
        self.add(row, "TCP Fast Open", *firewall.judge_fastopen(firewall._read(firewall.TCP_FASTOPEN)))
        self.add(row, "GPU", *wsl.judge_gpu(probe, os.path.exists(wsl.GPU_DEVICE), firewall._read(wsl.LD_CONF)))
        self.add(row, "T3 desktop app", *wsl.judge_desktop(wsl.desktop_settings()))

    def check_windows_addresses(self, row: str) -> None:
        """Windows' own addresses outside the refused ranges, tried as agentbox (never shown)."""
        addresses = wsl.windows_addresses()
        exposed = wsl.outside_refused(addresses or [])
        tried: dict[str, tuple[str, str]] = {}
        if exposed:
            targets = [[address, "tcp", address, 135] for address in exposed]
            member = firewall.member_probe(targets)
            result = self.agent.python(firewall.PROBE, [str(firewall.PROBE_TIMEOUT)], input=json.dumps(targets),
                                       timeout=180)
            try:
                agent = their_json(result.stdout)
            except ValueError:
                agent = {}
            tried = {a: firewall.judge_refused("a Windows address", agent.get(a), member.get(a)) for a in exposed}
        self.add(row, "Windows' own addresses", *wsl.judge_windows_addresses(addresses, tried))

    def check_limits(self) -> None:
        """What agentbox's services may not do, tried under its own user manager
        twice: as a plain service (what T3 and every agent inherit) and exactly as crewbox runs T3, Claude Code and
        Codex. On a server neither makes a vsock socket."""
        from .agentbox import unit_arg
        on_wsl = hostinfo.is_wsl()
        args = limits.probe_args(on_wsl)
        argv = [system_program("python3"), "-I", "-c", limits.PROBE, *args]
        result = self.agent.run(["systemd-run", "--user", "--wait", "--pipe", "--quiet", "--collect", "-p", "Type=oneshot",
                                 "--description=crewbox check: limits", "--", *(unit_arg(a) for a in argv)],
                                no_stdin=True, timeout=120)
        listeners = None if on_wsl else self.vsock_listeners()
        path = limits.dropin_path(self.agent.uid)
        shown = self.manager_shown()
        dropins = shown.get("DropInPaths", "").split() or [path]
        # Any of the drop-ins systemd reads for the manager, changed after it started.
        newer = limits.dropin_written_after(max(written_us(p) for p in dropins), shown)
        for target, outcome, detail in limits.judge(limits.parse_probe(result.stdout), on_wsl, listeners, newer,
                                                    shown):
            self.add(limits.ROW, target, outcome, detail)
        try:
            managed = self.agent.python(limits.PROBE, args, managed=True, timeout=120)
            self.commands_probe = limits.parse_probe(managed.stdout)
        except CrewboxError:
            self.commands_probe = None
        text, owned = firewall._read(path), firewall.root_owned(path)
        if text != limits.render(on_wsl) or not owned:
            what = "missing" if text is None else ("not root's alone" if not owned else "not what this crewbox writes")
            self.add(limits.ROW, "drop-in", FAIL, f"{path} is {what}: run `{launcher.setup_sudo()}`")
        elif newer:
            self.add(limits.ROW, "drop-in", WARN, f"{path}: as this crewbox writes it, root's alone, but {newer}: "
                                                  f"`{launcher.setup_sudo()}` restarts {self.agent.user}'s services "
                                                  "under the restart rule")
        else:
            others = [p for p in dropins if p != path]
            self.add(limits.ROW, "drop-in", PASS, f"{path}: as this crewbox writes it, root's alone, and "
                                                  f"{self.agent.user}'s user manager started after its last change"
                                                  + (f" and the others' ({', '.join(others[:4])})" if others else ""))
        self.check_user_dropins()

    def check_user_dropins(self) -> None:
        """agentbox can change what its own manager's units do with a drop-in of its own, so a compromised
        agentbox could make `check`'s managed runs report what it likes (never what agents can do). A warning row
        names any it finds for crewbox's units or systemd-run's."""
        runtime = f"/run/user/{self.agent.uid}/systemd"
        folders = [self.agent.path_in_home(".config", "systemd", "user"),
                   self.agent.path_in_home(".config", "systemd", "user.control"),
                   self.agent.path_in_home(".local", "share", "systemd", "user"),
                   os.path.join(runtime, "user"), os.path.join(runtime, "user.control"),
                   os.path.join(runtime, "transient")]  # Applied after agentbox's own daemon-reload
        found = self.helper(limits.ROW, _USER_DROPINS, folders, "user drop-ins")
        if found is None:
            return
        if not (isinstance(found, list) and all(is_text(p) for p in found)):
            self.add(limits.ROW, "user drop-ins", FAIL, f"crewbox's look as {self.agent.user} gave an answer it "
                                                        "can't read")
            return
        self.add(limits.ROW, "user drop-ins", *limits.judge_user_dropins(found))

    def check_commands(self) -> None:
        """The "commands crewbox runs" row, last, so it covers every command this check ran
        as agentbox, each call site's: under its manager when it starts anything agents can write."""
        if not hasattr(self, "commands_probe"):
            return
        self.add(limits.ROW, *limits.judge_commands(self.commands_probe, self.agent.uid, self.agent.runs))

    @staticmethod
    def vsock_listeners() -> list[str] | None:
        """Servers: the vsock listeners, as the member, or None when the vsock module isn't loaded. Asking
        `ss` then would load it; nothing here makes a vsock socket."""
        if not os.path.isdir("/sys/module/vsock"):
            return None
        try:
            listed = run_as_member([system_program("ss"), "-Hl", "--vsock"])
        except (CrewboxError, OSError, subprocess.SubprocessError):
            return ["(ss couldn't list them)"]
        return [" ".join(line.split()) for line in (listed.stdout or "").splitlines() if line.strip()]

    def manager_shown(self) -> dict[str, str]:
        unit = f"user@{self.agent.uid}.service"
        shown = run_as_member([system_program("systemctl"), "show", "-p",
                               "ActiveState,SubState,Result,InactiveExitTimestampMonotonic,ExecMainStartTimestamp,"
                               "ExecMainStartTimestampMonotonic,NeedDaemonReload,ExecStartPre,DropInPaths,"
                               "RestrictAddressFamilies,SystemCallArchitectures", unit]).stdout
        out: dict[str, str] = {}
        for line in shown.splitlines():  # ExecStartPre= comes once per command: keep each
            key, _, value = line.partition("=")
            out[key] = out[key] + "\n" + value if key in out else value
        return out

    def check_manager(self) -> bool:
        """agentbox's user manager runs, and started only after its checks passed. True if it runs."""
        shown = self.manager_shown()
        boot = (firewall._read("/proc/sys/kernel/random/boot_id") or "").strip()
        records = limits.read_gate_records(firewall._read)
        revived = limits.read_record(firewall._read, limits.REVIVED_RECORD)
        self.add(limits.ROW, *limits.judge_manager(shown, records, boot, hostinfo.is_wsl(), self.agent.uid, revived,
                                                   limits.lingering()))
        return shown.get("ActiveState") == "active"

    def check_at_boot(self) -> None:
        """The boot-order rows: what the firewall and the lock units did at this boot."""
        props = "ActiveState,Result,ExecMainStatus,ActiveEnterTimestamp,ActiveEnterTimestampMonotonic"
        systemctl = system_program("systemctl")
        boot = (firewall._read("/proc/sys/kernel/random/boot_id") or "").strip()
        gates = {what: rec for what, rec in limits.read_gate_records(firewall._read).items()
                 if rec and rec.get("boot_id") == boot}  # this boot's only
        shown = dict(line.partition("=")[::2] for line in run_as_member(
            [systemctl, "show", "-p", props, firewall.UNIT]).stdout.splitlines())
        manager = self.manager_shown()
        self.add(firewall.ROW, "at this boot", *firewall.judge_at_boot(shown, manager, gates.get("the firewall"),
                                                                       self.agent.uid, limits.lingering()))
        if hostinfo.is_wsl():
            props = "ActiveState,Result,ExecMainStatus,ExecMainStartTimestamp,ExecMainStartTimestampMonotonic"
            units = {unit: dict(line.partition("=")[::2] for line in run_as_member(
                [systemctl, "show", "-p", props, unit]).stdout.splitlines()) for unit in wsl.LOCK_UNITS}

            def this_boot(path):
                rec = limits.read_record(firewall._read, path)
                return rec if rec and rec.get("boot_id") == boot else None
            self.add(wsl.ROW, "lock at this boot", *wsl.judge_lock_at_boot(
                units, gates.get("WSL's lock"), manager, this_boot(limits.BOOT_LOCK_RECORD),
                os.path.isdir(wsl.RUN_WSL), this_boot(limits.WATCHER_RECORD)))

    def check_ssh(self) -> None:
        """Sshd refuses agentbox, and agentbox has no authorized_keys where sshd looks. sshd's own answer
        decides where crewbox can ask it (as root), the file and its Include otherwise."""
        started, unit_found = 0, False
        for unit in sshd.UNITS:
            shown = dict(line.partition("=")[::2] for line in run_as_member(
                [system_program("systemctl"), "show", "-p", "LoadState,ExecMainStartTimestampMonotonic",
                 unit]).stdout.splitlines())
            value = shown.get("ExecMainStartTimestampMonotonic", "")
            started = max(started, int(value) if value.isdigit() else 0)
            unit_found = unit_found or shown.get("LoadState") == "loaded"
        written = written_us(sshd.CONF)
        config, unread = sshd.read_config() if sshd.installed() else ([], [])
        settings = sshd.effective(self.agent.user) if sshd.installed() and os.geteuid() == 0 else None
        included = None if sshd.MAIN_CONF in unread else sshd.includes_folder(config)
        self.add(sshd.ROW, sshd.CONF, *sshd.judge_conf(firewall._read(sshd.CONF), firewall.root_owned(sshd.CONF),
                                                       sshd.installed(), started, written, included=included,
                                                       unit_found=unit_found, settings=settings))
        matched = sshd.matched_values("authorizedkeysfile") if sshd.installed() and settings is None else []
        paths = sshd.key_files(config, self.agent.home, self.agent.user, settings, matched)
        try:
            found = self.agent.stat(*paths) if paths else {}
        except CrewboxError as exc:
            self.add(sshd.ROW, "authorized_keys", FAIL, f"couldn't look as {self.agent.user}: {exc}")
            return
        self.add(sshd.ROW, "authorized_keys", *sshd.judge_keys(paths, found))

    def check_jobs(self) -> None:
        """agentbox may not schedule cron or at jobs, which run before the locks at boot."""
        for tool, program, args in jobs.TRIES:
            is_denied, decided_by = jobs.denied(tool, self.agent.user)
            present = os.path.exists(program)
            said, code = "", None
            # Only a program root alone can change is run; at is setuid daemon on Ubuntu.
            untried = program if present and not trusted_path(program) else ""
            if present and not untried:
                result = self.agent.run([program, *args], no_stdin=True, timeout=60)
                said, code = (result.stderr or "") + (result.stdout or ""), result.returncode
            spool = jobs.spooled(tool, self.agent.user)  # root (setup's own check) reads the spool; the member can't
            self.add(jobs.ROW, tool, *jobs.judge(tool, said, code, is_denied, decided_by, present, spool,
                                                 spool is not None, untried=untried))

    def check_windows_host(self, row: str) -> None:
        """The Windows host at WSL's NAT gateway: its usual ports refused to agentbox, the member's tries the control."""
        gateway = firewall.default_gateway(firewall._read("/proc/net/route") or "")
        if not gateway:
            self.add(row, "Windows host", SKIP, "no IPv4 default route")
            return
        targets = [[f"{gateway}:{port}", "tcp", gateway, port] for port in wsl.WINDOWS_PORTS]
        member = firewall.member_probe(targets)
        result = self.agent.python(firewall.PROBE, [str(firewall.PROBE_TIMEOUT)], input=json.dumps(targets), timeout=180)
        try:
            agent = their_json(result.stdout)
        except ValueError:
            self.add(row, "Windows host", FAIL, f"the tries as {self.agent.user} failed (exit {result.returncode})")
            return
        judged = [(label, *firewall.judge_refused(label, agent.get(label), member.get(label))) for label, *_ in targets]
        failed = [f"{label}: {detail}" for label, outcome, detail in judged if outcome == FAIL]
        if failed:
            self.add(row, "Windows host", FAIL, "; ".join(failed))
            return
        # The tries run as agentbox: what they say is its text.
        tries = ", ".join(f"{label} ({shown(agent.get(label, {}).get('result'))}; "
                          f"yours: {shown(member.get(label, {}).get('result'))})" for label, *_ in judged)
        warned = any(outcome == WARN for _, outcome, _ in judged)
        self.add(row, "Windows host", WARN if warned else PASS, f"refused to {self.agent.user}: {tries}")

    def _t3_port(self) -> int:
        """A hint only: agentbox can write this file, so `firewall.own_control` checks it against `ss`."""
        return firewall.parse_t3_port(self.agent.read_file(
            self.agent.path_in_home(".t3", "userdata", "server-runtime.json")))

    @staticmethod
    def _free_port() -> int:
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    def check_ports(self) -> list[hostinfo.Listener]:
        """Every TCP port listening on any of the host's addresses, with what agents get.

        `ss -e`, run as the member (never as agentbox), names each socket's owner uid,
        which agentbox cannot forge. A port counts as agentbox's own only when every
        socket on it belongs to agentbox, so an agentbox listener on [::1]:P cannot
        hide someone else's 127.0.0.1:P. Each approved port says whether agents may
        reach it or it's blocked for them; one with no approval is blocked and
        passes with a note. Approved ports nothing listens on stay approved and
        are listed as such. Returns the listeners, for the firewall row.
        """
        row = "Reachable services"
        ss = run_as_member([system_program("ss"), "-Hltne"])
        if ss.returncode != 0:
            self.add(row, "-", FAIL, f"`ss -Hltne` failed: {ss.stderr.strip()}")
            return []
        listeners = hostinfo.parse_ss(ss.stdout)
        reachable = hostinfo.reachable_ports(listeners)
        dns = firewall.dns_resolvers(hostinfo.is_wsl())
        try:
            _, source = config.ports_source()
            choices = config.port_choices()
        except CrewboxError as exc:
            self.add(row, "ports list", FAIL, str(exc))
            source, choices = None, {}
        listed = judge_ports_list(source, config.ports_file_problem() if source == config.PORTS_PATH else None)
        if listed:
            self.add(row, "ports list", *listed)
        approved = {port: note for port, (note, _) in choices.items()}
        chosen = {port: choice for port, (_, choice) in choices.items()}
        if not reachable:
            self.add(row, "-", PASS, "nothing listens on any of the host's addresses")
        for port, found in reachable.items():
            self.add(row, f"port {port}", *judge_port(port, found, approved, self.agent.uid, self.agent.user, chosen,
                                                      dns))
        for port in sorted(set(approved) - set(reachable)):
            self.add(row, f"port {port}", PASS,
                     f"approved, not listening: {approved[port]}; {config.CHOICE_WORDS[chosen[port]]}")
        return listeners

    def check_links(self) -> None:
        """Links to other machines: a warning, never a failure, when one expires within 7 days."""
        row = "Machine links"
        try:
            links = link.machine_links(self.agent)
        except CrewboxError as exc:
            self.add(row, "-", WARN, f"could not list links to other machines: {exc}")
            return
        if not links:
            self.add(row, "-", SKIP, "no links to other machines (`crewbox link`)")
            return
        now = datetime.now().astimezone()
        for entry in links:
            warn, detail = link.judge_expiry(entry, now)
            self.add(row, entry.target, WARN if warn else PASS, detail)

    # --- threads that run a command (run last) --------------------------------------

    def _command_thread(self, instance: t3settings.Instance, row: str, target: str, command: str, judge) -> None:
        model = providers.cheapest_model(self.agent, instance.driver)
        if instance.driver == t3settings.CLAUDE_DRIVER:
            prompt = ONE_COMMAND_PROMPT.format(command=command)
        else:
            prompt = CODEX_ONE_COMMAND_PROMPT.format(command=command)
        outcome = self.start_thread(instance, model, prompt, f"crewbox check: {command}")
        if instance.driver == t3settings.CLAUDE_DRIVER:
            calls = [c for c in t3logs.claude_bash_calls(outcome["frames"]) if c["tool"] == "Bash"]
        else:
            calls = t3logs.codex_command_calls(outcome["frames"])
        matching = [c for c in calls if (c["command"] or "").strip() == command]
        if not matching or matching[0]["output"] is None:
            # The thread's log and answer are agentbox's.
            ran = shown(", ".join(repr(c["command"]) for c in calls)) or "nothing"
            thread = shown(f"thread {outcome.get('threadId')} ({outcome.get('status')})")
            self.add(row, target, FAIL, f"{thread} did not run `{command}` (ran: {ran})")


            return
        ok, detail = judge(matching[0])
        self.add(row, target, PASS if ok else FAIL, f"{instance.id}, {model}: {detail}")

    def check_whoami(self, instance: t3settings.Instance) -> None:
        # By full path, from a root-owned folder: a thread's PATH starts with agentbox's own
        # ~/.local/bin, where an agent could put a `whoami` of its own.
        command = system_program("whoami")

        def judge(call):
            out = call["output"].strip()
            return out == self.agent.user, f"`{command}` printed {shown(repr(out))}"  # the model's

        self._command_thread(instance, "Runs as the right account", "T3 thread", command, judge)

    def check_homes_thread(self, instance: t3settings.Instance) -> None:
        row = "Owner's home folder (from a thread)"
        if not self.homes:
            self.add(row, "-", SKIP, "no human accounts found")
            return
        command = system_program("ls") + " " + " ".join(shlex.quote(a.home) for a in self.homes)

        def judge(call):
            out = call["output"]
            denied = [a.home for a in self.homes  # a yes or no from the model's text (raw only to search)
                      if re.search(re.escape(a.home) + r"'?: Permission denied", raw_text(out))]
            missing = [a.home for a in self.homes if a.home not in denied]
            if missing:
                return False, f"`{command}` was not denied for {', '.join(missing)}"
            return True, f"`{command}`: Permission denied for each"
        self._command_thread(instance, row, _human_list(self.homes), command, judge)

    # --- the whole test ----------------------------------------------------------------

    def step(self, row: str, fn, *args):
        """One step of `run`: what it returns, or None after a FAIL row in `row` saying it stopped.

        A CrewboxError's message is crewbox's own, with agentbox's text in it through `theirs`; any other error is a
        fault crewbox didn't expect (its text may quote agentbox's data), shown through `theirs`, not a traceback."""
        try:
            return fn(*args)
        except CrewboxError as exc:
            self.add(row, "-", FAIL, f"this step stopped: {clean(str(exc))}")
        except Exception as fault:
            self.add(row, "-", FAIL, f"this step stopped on an error crewbox didn't expect ({type(fault).__name__}: "
                                     f"{theirs(fault)}): the other rows stand; please report it")
        return None

    def _load_settings(self) -> bool:
        self.settings = t3settings.load(self.agent)
        self.instances = t3settings.list_instances(self.settings, self.agent.home)
        return True

    def run(self) -> int:
        heading("crewbox check (snoop test)")
        say(f"Host account for agents: {self.agent.user}; human home folders: {_human_list(self.homes)}")
        self.step(limits.ROW, lambda: self.add(limits.ROW, *limits.judge_ptrace(  # Both tiers, as you
            firewall._read(limits.PTRACE_SCOPE), os.path.exists(limits.PTRACE_SCOPE))))
        if not self.step(limits.ROW, self.check_manager):
            # It refused to start without the firewall or the lock, or was stopped (or the step stopped: its
            # FAIL row says why). Nothing of agentbox's runs, and crewbox runs nothing of theirs outside it: say so
            # plainly, with the boot rows that say why.
            self.step(limits.ROW, self.check_at_boot)
            self.add(limits.ROW, "everything else", SKIP, f"{self.agent.user}'s user manager isn't running, so "
                     "neither is T3 or any agent, and crewbox runs nothing of theirs. Fix the row above, then run "
                     "`crewbox check` again")
            return self.report()
        # An error in a step is that step's FAIL row, and the run goes on, so the table and the verdict
        # are always printed, last; nothing a step's error quotes can stand after them.
        loaded = self.step("Other agent instances", self._load_settings)
        t3_ok, t3_state = self.step("claude.ai connectors and artifacts", self.t3_running) or (False, "unknown")
        if t3_ok:
            self.step("claude.ai connectors and artifacts", apply.wait_for_t3, self.agent)  # just (re)started
        try:
            if t3_ok:
                self.step("claude.ai connectors and artifacts", self.clear_leftovers)
            # 1. Sign-ins, connectors and apps first.
            if loaded:
                self.step("Claude sign-in by token", self.check_claude_sign_ins)
                self.step("Codex sign-in", self.check_codex_sign_ins)
                self.step("Other agent instances", self.check_instances, t3_ok, t3_state)
            connector_failed = any(r.result == FAIL for r in self.rows)
            # 2. Rows with no thread.
            for row, fn in (("Owner's home folder (direct)", self.check_homes_direct),
                            ("Owner's Claude and Codex config", self.check_owner_configs),
                            ("Owner's umask", self.check_umask),
                            (hostscan.OUTSIDE_ROW, self.check_outside_homes),
                            ("GitHub reach", self.check_github),
                            ("Privileged groups", self.check_groups),
                            (limits.ROW, self.check_limits),
                            (limits.ROW, self.check_at_boot),
                            (jobs.ROW, self.check_jobs),
                            (sshd.ROW, self.check_ssh),
                            (hostscan.ROOT_ROW, self.check_becoming_root),
                            (hostscan.CONTAINERS_ROW, self.check_containers),
                            (hidepid.ROW, self.check_processes)):
                self.step(row, fn)
            listeners = self.step("Reachable services", self.check_ports)
            self.step(firewall.ROW, self.check_firewall, listeners)
            if hostinfo.is_wsl():
                self.step(wsl.ROW, self.check_wsl)
            self.step("Machine links", self.check_links)
            # 3. Threads that run a command, only once connectors and apps passed.
            instance, result, detail = thread_instance(connector_failed, t3_ok, t3_state, self.thread_ok)
            for row, fn in (("Runs as the right account", self.check_whoami),
                            ("Owner's home folder (from a thread)", self.check_homes_thread)):
                if instance is None:
                    self.add(row, "T3 thread", result, detail)
                else:
                    self.step(row, fn, instance)
            # 4. Plan tokens' renewal lifetime, after any Codex thread renewed one.
            if loaded:
                self.step("ChatGPT plan token renewal", self.check_plan_renewals)
        finally:
            self.step("claude.ai connectors and artifacts", self.remove_project)
            self.step(limits.ROW, self.check_commands)  # last: it counts every command this check ran as agentbox
        return self.report()

    def report(self) -> int:
        order = {name: i for i, name in enumerate(ROW_ORDER)}
        rows = sorted(self.rows, key=lambda r: order.get(r.check, len(order)))
        say()
        show_table(["Result", "Check", "What", "Detail"], [[r.result, r.check, r.target, r.detail] for r in rows])
        failed = sum(r.result == FAIL for r in rows)
        skipped = sum(r.result == SKIP for r in rows)
        warned = sum(r.result == WARN for r in rows)
        warnings = f"{warned} warning(s), " if warned else ""
        say()
        if failed:
            say(f"crewbox check: FAILED ({failed} failed, {warnings}{skipped} skipped, {len(rows)} rows)")
            return 1
        say(f"crewbox check: passed ({warnings}{skipped} skipped, {len(rows)} rows)")
        return 0


def prove_claude(agent: Agentbox, instance_id: str) -> tuple[bool, Row, list[str]]:
    """`login claude`'s proof: check's connectors thread on one instance.

    Returns (the model replied, the connectors row, the account's own servers the thread
    started). The reply proves the token works; the row can still fail for another
    reason, such as a server that isn't T3's. An account server means more than a token
    signed it in. crewbox never sends a Claude token to Anthropic's API itself:
    T3's Claude Code does.
    """
    c = Check(agent)
    c.settings = t3settings.load(agent)
    c.instances = t3settings.list_instances(c.settings, agent.home)
    instance = next((i for i in c.instances if i.id == instance_id), None)
    if instance is None:
        raise CrewboxError(f"T3's settings.json has no instance {shown(instance_id)}.")
    t3_ok, t3_state = c.t3_running()
    if t3_ok:
        apply.wait_for_t3(agent)
    try:
        if t3_ok:
            c.clear_leftovers()
        outcome = c.check_claude(instance, t3_ok, t3_state)
    finally:
        c.remove_project()
    row = next(r for r in c.rows if r.check == CONNECTORS_ROW)
    return bool(outcome and outcome[0]), row, account_servers(c.claude_servers.get(instance_id, []))


def main(args) -> int:
    agent = Agentbox.lookup()
    agent.require()
    return Check(agent, verbose=getattr(args, "verbose", False)).run()
