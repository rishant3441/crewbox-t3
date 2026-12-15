"""Command-line entry point: `crewbox <command>`."""

from __future__ import annotations

import argparse
import importlib
import os
import sys

from . import __version__, launcher
from .ui import CrewboxError, clean, columns, render, theirs

COMMANDS = {
    ("server", "setup"): "server_setup",
    ("server", "uninstall"): "uninstall",
    ("laptop", "setup"): "laptop_setup",
    ("laptop", "uninstall"): "uninstall",
    ("changes",): "changes",
    ("login",): "login",
    ("logout",): "logout",
    ("project", "add"): "project_add",
    ("pair",): "pair",
    ("devices",): "devices",
    ("link",): "link",
    ("ports", "approve"): "ports",
    ("ports", "revoke"): "ports",
    ("ports", "apply"): "ports",
    ("check",): "check",
    ("update",): "update",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crewbox",
        description="Set up T3 Code so a small group of friends can share one project safely.",
    )
    parser.add_argument("--version", action="version", version=f"crewbox {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    server = sub.add_parser("server", help="set up this host as the group's server")
    server_sub = server.add_subparsers(dest="action", metavar="<action>")
    setup = server_sub.add_parser("setup", help="create agentbox and install T3, Claude Code and Codex (run with sudo)")
    setup.add_argument("--yes", "-y", action="store_true",
                       help="answer yes to ordinary questions, such as locking a home folder (it never restarts "
                            "T3 over running agent turns: see --restart-now)")
    setup.add_argument("--restart-now", action="store_true", help="restart T3 even if agent turns are running, without asking (they stop)")
    setup.add_argument("--skip-check", action="store_true", help="do not run `crewbox check` at the end")
    server_sub.add_parser("uninstall", help="remove agentbox and everything setup made as root, after showing each "
                                            "command and asking for the account's name (run with sudo)")

    laptop = sub.add_parser("laptop", help="set up your own WSL laptop to run the group's agents")
    laptop_sub = laptop.add_subparsers(dest="action", metavar="<action>")
    lsetup = laptop_sub.add_parser("setup", help="create agentbox in this WSL distro, close Windows drives, interop "
                                                 "and vsock to it, turn WSLg off, and install T3, Claude Code and "
                                                 "Codex (run as root: sudo, or `wsl -u root` from PowerShell)")
    lsetup.add_argument("--member", metavar="NAME", help="your Linux account, when run as root without sudo "
                                                        "(`wsl -u root`); WSL's default user otherwise")
    lsetup.add_argument("--keep-awake", choices=["yes", "no"],
                        help="keep WSL, and agentbox's T3, running with no WSL window open (asked if not given)")
    lsetup.add_argument("--connect", action="store_true",
                        help="turn on T3 Connect, after `crewbox check` passes (run once setup is done)")
    lsetup.add_argument("--yes", "-y", action="store_true",
                        help="answer yes to ordinary questions (it never restarts T3 over running agent turns, and "
                             "never restarts WSL)")
    lsetup.add_argument("--restart-now", action="store_true",
                        help="restart T3 even if agent turns are running, without asking (they stop)")
    lsetup.add_argument("--skip-check", action="store_true", help="do not run `crewbox check` at the end")
    laptop_sub.add_parser("uninstall", help="remove agentbox and everything `laptop setup` changed as root, after "
                                            "showing each command and asking for the account's name (run with sudo)")

    changes = sub.add_parser("changes", help="list every change crewbox makes on this machine: whether it's in "
                                             "place, how to check it, how to undo it")
    changes.add_argument("--tier", choices=["server", "laptop"],
                         help="the changes of this tier, not this machine's (the README's table comes from it)")
    changes.add_argument("--markdown", action="store_true", help="print a Markdown table, without the live state")

    login = sub.add_parser("login", help="add a Claude account (by token) or Codex (by ChatGPT plan token, or "
                                         "OpenAI API key with --api-key) for agents on this host")
    login.add_argument("provider", choices=["claude", "codex"])
    login_which = login.add_mutually_exclusive_group()
    login_which.add_argument("--as", dest="name", metavar="NAME",
                             help="a friend's account: its own instance and config folder")
    login_which.add_argument("--choose", action="store_true",
                             help="list this provider's accounts on this host by number and ask which to sign in "
                                  "(what `crewbox check` points to)")
    login.add_argument("--yes", "-y", action="store_true", help="answer yes to ordinary questions (it never restarts T3 over running agent turns: see --restart-now)")
    login.add_argument("--restart-now", action="store_true", help="restart T3 even if agent turns are running, without asking (they stop)")
    login.add_argument("--new-token", action="store_true",
                       help="Claude: replace the token already stored for this account with a new one. Codex: revoke "
                            "the stored ChatGPT plan token and sign in again")
    login.add_argument("--api-key", action="store_true",
                       help="Codex: sign in with an OpenAI API key instead of a ChatGPT plan token")
    login.add_argument("--new-key", action="store_true",
                       help="Codex: replace the OpenAI API key already stored for this account (implies --api-key)")
    login.add_argument("--skip-check", action="store_true", help="do not run `crewbox check` at the end")

    logout = sub.add_parser("logout", help="remove a friend's account added with `login --as`")
    logout.add_argument("name", nargs="?", help="the name given to `crewbox login --as`")
    logout.add_argument("--choose", action="store_true",
                        help="list friends' accounts on this host by number and ask which to remove (what `crewbox "
                             "check` points to)")
    logout.add_argument("--yes", "-y", action="store_true",
                        help="remove without asking (it never restarts T3 over running agent turns: see --restart-now)")
    logout.add_argument("--restart-now", action="store_true", help="restart T3 even if agent turns are running, without asking (they stop)")

    project = sub.add_parser("project", help="add the group's GitHub project")
    project_sub = project.add_subparsers(dest="action", metavar="<action>")
    add = project_sub.add_parser("add", help="store a repo-scoped token, clone the repo and add it to T3")
    add.add_argument("repo", help="owner/name of the GitHub repo")
    add.add_argument("--new-token", action="store_true", help="replace the token already stored for this repo")
    add.add_argument("--yes", "-y", action="store_true", help="answer yes to ordinary questions (it never restarts T3 over running agent turns: see --restart-now)")
    add.add_argument("--restart-now", action="store_true", help="restart T3 even if agent turns are running, without asking (they stop)")
    add.add_argument("--skip-check", action="store_true", help="do not run `crewbox check` at the end")

    pair = sub.add_parser("pair", help="print a one-time link and QR code to pair a device")
    pair.add_argument("--url", help="this host's T3 Connect address, if crewbox cannot find it")
    pair.add_argument("--label", default="crewbox pair",  # pair.DEFAULT_LABEL
                      help="name shown in T3's list of paired devices and by `crewbox devices`, such as "
                           "\"alex's phone\"")
    pair.add_argument("--ttl", default="15m", help="how long the link works (default 15m)")

    sub.add_parser("devices", help="list the devices and sessions signed in to this host's T3, and sign one out")

    link = sub.add_parser("link", help="link this host and another so agents can send work both ways")
    link.add_argument("machine", help="a name for the other machine, such as alex-laptop")
    link.add_argument("--url", help="this host's T3 Connect address, if crewbox cannot find it")
    link.add_argument("--renew", action="store_true",
                      help="redo a link that already exists, before it expires (run it on both machines)")

    ports = sub.add_parser("ports", help="manage the host's listening ports: agents may reach each, or not")
    ports_sub = ports.add_subparsers(dest="action", metavar="<action>")
    approve = ports_sub.add_parser("approve", help="approve a listening port: agents may reach it, or it's blocked for them")
    approve.add_argument("port", type=int)
    approve.add_argument("agents", choices=["reach", "blocked"],
                         help="reach: agents may reach it; blocked: the firewall refuses agents")
    approve.add_argument("note", help="what listens there, for example 'sshd'; stored in /etc/crewbox/ports.json, "
                                      "which every account on this host can read, agents too")
    revoke = ports_sub.add_parser("revoke", help="take a port off the approved list (agents are blocked from it)")
    revoke.add_argument("port", type=int)
    ports_sub.add_parser("apply", help="(root) load the firewall's rules from the approved list")

    check = sub.add_parser("check", help="run the snoop test")
    check.add_argument("--verbose", "-v", action="store_true", help="print each row as it runs")

    update = sub.add_parser("update", help="update T3, Claude Code and Codex for agentbox")
    update.add_argument("--restart-now", action="store_true", help="restart T3 even if agent turns are running, without asking (they stop)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    key = tuple(x for x in (args.command, getattr(args, "action", None)) if x)
    module_name = COMMANDS.get(key)
    if module_name is None:
        if args.command is None:
            parser.print_help()
        else:
            parser.parse_args([*key, "--help"])
        return 2
    module = importlib.import_module(f"crewbox.{module_name}")
    hint = launcher.setup_hint()
    if hint:
        _emit(hint)  # Laid out by `render`, so a word of it the terminal would cut starts the next row whole
    try:
        return int(module.main(args) or 0)
    except KeyboardInterrupt:
        print("\ncrewbox: stopped.", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 -- a traceback would print its message as it is
        return report_error(exc)


def _emit(line: str) -> None:
    """One of crewbox's lines on stderr, laid out by `ui.render` (agentbox's text in it starts no screen row)."""
    for row in render(clean(line), columns(sys.stderr)):  # Laid out at the width of the terminal it goes to
        print(row, file=sys.stderr)


def report_error(exc: Exception) -> int:
    """How a command's error reaches the member: one line, whatever its message holds, then crewbox's own
    further lines, indented. An error crewbox didn't expect is shown through `theirs`, with where it happened in
    crewbox's own code (file, line, function: never a value), not as a traceback."""
    if isinstance(exc, CrewboxError):
        return _report_crewbox_error(exc)
    import traceback
    _emit(f"crewbox: stopped on an error crewbox didn't expect ({type(exc).__name__}: {theirs(exc)})")
    for frame in traceback.extract_tb(exc.__traceback__)[-6:]:
        _emit(f"  at {os.path.basename(frame.filename)}:{frame.lineno} in {frame.name}")
    return 1


def _report_crewbox_error(exc: CrewboxError) -> int:
    # The message's agentbox text is a Theirs (or went through theirs), so its safe form; render keeps
    # each piece from starting a screen row.
    _emit(f"crewbox: {exc}")
    for line in exc.lines:
        _emit(f"  {line}")
    return 1
