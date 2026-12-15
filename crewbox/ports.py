"""`sudo crewbox ports approve <port> reach|blocked <note>`, `sudo crewbox ports revoke <port>` and
`sudo crewbox ports apply`.

Each listening port on the host is "agents may reach" (`reach`) or "blocked for agents"
(`blocked`), enforced by the agentbox firewall on loopback and every address of the
host's own. An unapproved port is blocked, and `crewbox check`'s "Reachable
services" row passes it with a note saying so: only "agents may reach" needs a
choice. An approval stays when nothing listens on the port.

The list is the machine's, not a member's: `/etc/crewbox/ports.json`, root's alone,
so every command here runs with sudo. A change loads the firewall's rules in the same run,
so the list and the live rules never disagree. The first root run moves a member's old
`~/.config/crewbox/ports.json` there.
"""

from __future__ import annotations

import os
import pwd
import shlex

from . import AGENT_USER, config, firewall, hostinfo, launcher
from .ui import CrewboxError, changed, done, note, say


def _port(port: int) -> int:
    if not 1 <= port <= 65535:
        raise CrewboxError(f"{port} is not a TCP port (1-65535).")
    return port


def _as_root(args_text: str) -> None:
    if os.geteuid() != 0:
        raise CrewboxError(f"The approved ports are the host's, kept in {config.PORTS_PATH} where only root can "
                           f"change them, so this runs with sudo: `{launcher.sudo(args_text)}`.")


def migrate(member: hostinfo.Account) -> None:
    """Root: the first root run moves a member's old list into /etc/crewbox."""
    moved = config.migrate_ports(member)
    if moved is None:
        return
    what, legacy = moved
    if what == "moved":
        changed(f"moved the approved ports from {legacy} to {config.PORTS_PATH}, the host's list, which only root "
                "can change")
    note(f"{legacy} is no longer read: the host's list is {config.PORTS_PATH}. Delete it with `rm {shlex.quote(legacy)}`.")


def _apply_now() -> None:
    """After a change: load the firewall from the new list, if it's installed (root)."""
    try:
        agent = pwd.getpwnam(AGENT_USER)
    except KeyError:
        agent = None
    if agent is None or not os.path.exists(firewall.RULES):
        say(f"  next  the {AGENT_USER} firewall isn't installed yet; `{launcher.setup_sudo()}` installs it "
            "with these choices")
        return
    firewall.setup(agent.pw_uid)


def approve(args) -> int:
    port, agents, text = _port(args.port), args.agents, args.note.strip()
    if not text:
        raise CrewboxError(f"Say what listens there, for example: "
                           f"`{launcher.sudo(f'ports approve {port} blocked sshd')}`.")
    _as_root(f"ports approve {port} {agents} {shlex.quote(text)}")
    member = hostinfo.member_account()
    migrate(member)
    words = config.CHOICE_WORDS[agents]
    current = config.port_choices().get(port)
    if current == (text, agents):
        done(f"port {port} is approved: {text}; {words}")
    else:
        if current is not None:
            say(f"  will  change port {port} from {current[0]!r} ({config.CHOICE_WORDS[current[1]]}) to {text!r} "
                f"({words})")
        else:
            say(f"  will  approve port {port}: {text}; {words}")
        _, path = config.approve_port(port, text, agents, by=member.name)
        changed(f"port {port} approved: {text}; {words} ({path})")
    _apply_now()
    return 0


def revoke(args) -> int:
    port = _port(args.port)
    _as_root(f"ports revoke {port}")
    migrate(hostinfo.member_account())
    current = config.port_choices().get(port)
    if current is None:
        done(f"port {port} is not on the approved list")
        return 0
    say(f"  will  take port {port} ({current[0]}; {config.CHOICE_WORDS[current[1]]}) off the approved list")
    _, path = config.revoke_port(port)
    changed(f"port {port} is no longer approved ({path}); agents are blocked from it, as from every port without "
            "an approval")
    _apply_now()
    return 0


def apply(args) -> int:
    """Root: write the firewall's rules from the approved list and load them."""
    if os.geteuid() != 0:
        raise CrewboxError(f"`ports apply` changes the firewall, so it runs with sudo: `{firewall.apply_command()}`.")
    try:
        agent = pwd.getpwnam(AGENT_USER)
    except KeyError as exc:
        raise CrewboxError(f"There is no {AGENT_USER} account here: run `{launcher.setup_sudo()}` "
                           "first.") from exc
    migrate(hostinfo.member_account())
    firewall.setup(agent.pw_uid)
    return 0


def main(args) -> int:
    return {"revoke": revoke, "apply": apply}.get(args.action, approve)(args)
