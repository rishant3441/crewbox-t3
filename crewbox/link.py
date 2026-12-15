"""`crewbox link <machine> [--renew]`: link this host and another crewbox host both ways, at full access.

Run it on both machines at once. Each side first prints its own T3 Connect
address and a one-time code for the other side, then asks for the other side's
address and code and runs `t3 environment link --from - --access full-access`.
The code is read without echo and goes to T3 on standard input, never as an
argument. A direction that is already linked is reported and left alone, and a
code the other side did not need is revoked.

`--renew` redoes both directions before they expire: this side always
makes a new code for the other, and always asks for one from it (whether renewal could do
without isn't measured yet). `t3 environment link --from -`
leaves a link that has not expired as it is, so this side's old link is
forgotten (`t3 environment unlink`) once the new code is in hand, then linked
again.

How T3 records a link (T3 0.1.15, `apps/server/src/peer/PeerLinks.ts`): the
linking side keeps it in `t3 environment list`, with `expiresAt`; the linked
side holds an MCP client session named "T3 Code · <linking machine's T3 name>"
(LINK_CLIENT_NAME_PREFIX), listed by `t3 auth session list`, with `expiresAt`.
"""

from __future__ import annotations

import json
import os
import shlex
import socket
from dataclasses import dataclass
from datetime import datetime, timedelta

from . import config, connect, pair
from .agentbox import Agentbox
from .restart import format_duration, parse_time
from .ui import (CrewboxError, Theirs, ask, ask_secret, changed, done, heading, is_interactive, is_text, note,
                 plan, say, shell_arg, shown, their_json, theirs, warn)

LINK_SESSION_PREFIX = "T3 Code · "
EXPIRY_WARNING = timedelta(days=7)


def _json(agent: Agentbox, *args: str):
    result = agent.t3(*args, "--json", timeout=60)
    try:
        return their_json(result.stdout)  # agentbox's `t3`
    except ValueError:
        raise CrewboxError(f"`t3 {' '.join(args)} --json` failed: {theirs(result.stderr or result.stdout)}")


def outbound_links(agent: Agentbox) -> list[dict]:
    """Machines this host's agents can send work to (`t3 environment list`)."""
    links = _json(agent, "environment", "list")
    return links if isinstance(links, list) else []


def sessions(agent: Agentbox) -> list[dict]:
    found = _json(agent, "auth", "session", "list")
    if isinstance(found, dict):
        found = found.get("sessions") or found.get("clientSessions") or []
    return [s for s in found or [] if isinstance(s, dict)]


def inbound_links(found: list[dict]) -> dict[str, datetime | None]:
    """Machine name -> latest expiry, for every machine whose agents link to this host."""
    links: dict[str, datetime | None] = {}
    for session in found:
        client = session.get("client")
        label = client.get("label") if isinstance(client, dict) else None  # T3's list is agentbox's
        if not is_text(label) or not label.startswith(LINK_SESSION_PREFIX):
            continue
        if session.get("subject") not in (None, "mcp-client"):
            continue
        machine = label[len(LINK_SESSION_PREFIX):].strip()
        expires = parse_time(session.get("expiresAt"))
        current = links.get(machine)
        if machine not in links or (expires and (current is None or expires > current)):
            links[machine] = expires
    return links


def pairing_still_open(agent: Agentbox, pairing_id: str) -> bool:
    links = _json(agent, "auth", "pairing", "list")
    if isinstance(links, dict):
        links = links.get("pairingLinks") or []
    return any(isinstance(l, dict) and l.get("id") == pairing_id for l in links or [])


# --- expiry, for `crewbox check` ----------------------------------------------


@dataclass(frozen=True)
class MachineLink:
    machine: str
    outbound: bool  # True: this host -> machine; False: machine -> this host
    expires: datetime | None

    @property
    def target(self) -> str:
        machine = shown(self.machine)  # another machine's name, from T3's list
        return f"this host -> {machine}" if self.outbound else f"{machine} -> this host"


def machine_links(agent: Agentbox) -> list[MachineLink]:
    found = [MachineLink(Theirs(l.get("label") or l.get("environmentId") or "?"), True, parse_time(l.get("expiresAt")))
             for l in outbound_links(agent)]
    found += [MachineLink(machine, False, expires) for machine, expires in sorted(inbound_links(sessions(agent)).items())]
    return found


def judge_expiry(link: MachineLink, now: datetime, warning: timedelta = EXPIRY_WARNING) -> tuple[bool, str]:
    """(warn, detail): warn when the link expires within `warning` (or has expired)."""
    # The machine name is the other machine's T3 label, which its owner sets, kept in agentbox's T3 data. The command names no machine;
    # the member gives the name they use for it, as when they linked it.
    renew = "renew it with `crewbox link --renew <a name for that machine>`, run on both machines"
    if link.expires is None:
        return True, f"T3 gave no expiry date; {renew}"
    day = link.expires.date().isoformat()
    left = link.expires - now
    if left <= timedelta(0):
        return True, f"expired on {day}; {renew}"
    if left <= warning:
        return True, f"expires on {day} (in {format_duration(left.total_seconds())}); {renew}"
    return False, f"expires on {day} (in {left.days} days)"


# --- the command ---------------------------------------------------------------------


def _unexpired(link: dict, now: datetime) -> bool:
    expires = parse_time(link.get("expiresAt"))
    return link.get("status") != "expired" and (expires is None or expires > now)


def _record(info: dict, url: str) -> None:
    """The address the member gave for a linked machine, recorded in the member's own config, so `crewbox
    update` asks only addresses the member gave, never one from agentbox's T3 data."""
    if os.geteuid() == 0:
        return
    config.save_link_url(info["environmentId"], url)  # checked to T3's id shape (connect.environment)


def main(args) -> int:
    if not is_interactive():

        raise CrewboxError("`crewbox link` asks for the other machine's address and code, so it needs a terminal.")
    machine = args.machine.strip()
    renew = bool(getattr(args, "renew", False))
    agent = Agentbox.lookup()
    agent.require()
    heading(f"{'Renew the link between' if renew else 'Link'} this host and {machine}")
    url = connect.find(agent, args.url)
    here = socket.gethostname()
    label = f"crewbox link {machine}"

    # 1. The other machine's way in: a fresh one-time code. If it turns out to be
    #    linked already (not --renew), the code is revoked at the end.
    plan(f"create a one-time code for {machine}, valid for 15 minutes, labelled {label!r}")
    pairing = pair.create_pairing(agent, url, "15m", label)
    say()
    say(f"  On {machine}, run `crewbox link {'--renew ' if renew else ''}{shell_arg(here)}` and give it:")
    say(f"    address: {connect._address(url)}")  # one from T3's log keeps its own part agentbox's
    say(f"    code:    {pairing['credential']}")  # T3's answer, checked to a pairing code's shape: still agentbox's
    say()

    # 2. This host's way out: link to the other machine with its address and code.
    other = connect.normalize(ask(f"{machine}'s T3 Connect address (from `crewbox link` there):"))
    info = connect.environment(other)
    # The other machine's label is its owner's to set: shown on one line.
    name = shown(info.get("label") or machine)
    now = datetime.now().astimezone()
    existing = [l for l in outbound_links(agent) if l.get("environmentId") == info["environmentId"]]
    current = next((l for l in existing if _unexpired(l, now)), None)
    if current and not renew:
        done(f"this host already links to {name} ({shown(current.get('access'))} access, "
             f"{shown(current.get('status'))}, expires {shown(current.get('expiresAt'))})")
        _record(info, other)
    else:
        code = ask_secret(f"{machine}'s code (input hidden):")
        if not code:
            raise CrewboxError("No code given.")
        if current:
            plan(f"forget this host's link to {name} (it expires {shown(current.get('expiresAt'))}), then link again "
                 "with the new code")
            result = agent.t3("environment", "unlink", info["environmentId"], timeout=120)
            if result.returncode != 0:
                raise CrewboxError(f"`t3 environment unlink` failed: {theirs(result.stderr or result.stdout)}")
            # On success, crewbox's own words only; `t3`'s output isn't shown.
            changed(f"forgot the old link to {name}")
        plan(f"link this host to {name} at {connect._address(other)} with full access")
        result = agent.t3("environment", "link", "--from", "-", "--access", "full-access",
                          input=f"{other} {code}\n", timeout=120)
        if result.returncode != 0:
            raise CrewboxError(
                f"`t3 environment link` failed: {theirs(result.stderr or result.stdout)}"
                + (f". The old link was already forgotten: run `crewbox link {shlex.quote(machine)}` again with a new code "
                   f"from {machine}." if current else "")
            )
        changed(f"linked to {machine}")  # crewbox's own words only
        _record(info, other)

    # 3. The code printed above: used, not needed, or to be revoked.
    ask(f"Press Enter once {machine} has finished its side.")
    inbound = inbound_links(sessions(agent))
    if not pairing["id"] or not pairing_still_open(agent, pairing["id"]):
        if name in inbound:
            changed(f"the machine {name} {'renewed its link' if renew else 'now links'} to this host "
                    f"(until {inbound[name].date().isoformat() if inbound[name] else '?'})")
        else:
            note(f"the code for {machine} was used or has expired, but no link session from {name} shows here")
        return 0
    if pairing["id"]:
        agent.t3("auth", "pairing", "revoke", pairing["id"], timeout=60)
    expires = inbound.get(name)
    if not renew and name in inbound and (expires is None or expires > now):
        done(f"the machine {name} already links to this host (until {expires.date().isoformat() if expires else '?'}); "
             "its unused code is revoked")
        return 0
    warn(f"{machine} did not use its code, so crewbox revoked it. "
         f"Run `crewbox link {'--renew ' if renew else ''}{shlex.quote(machine)}` again.")
    return 1
