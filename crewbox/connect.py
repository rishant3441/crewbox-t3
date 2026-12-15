"""This host's T3 Connect address.

T3 0.1.15 prints the Connect hostname nowhere: not in `t3 status`, not in
`t3 connect status`. It appears in T3's trace log, in the URL
T3 uses to check its own reachability (`https://<host>/.well-known/t3/environment`).
crewbox reads it from there once, confirms it by asking that public endpoint for
the environment id (it must match this host's own), and keeps it in the member's
crewbox config. If the log has no such address, crewbox asks the member.

A new address can take about 30 minutes to resolve on the host's own network
. When the log has one that doesn't resolve yet, crewbox says so,
and offers to wait for it with a countdown; it never asks for an address it has
already found, and never uses one it couldn't confirm.
"""

from __future__ import annotations

import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request

from . import config, launcher, t3settings
from .agentbox import Agentbox
from .ui import (Checked, CrewboxError, ask, changed, checked, confirm, done, framed, is_interactive, listed, note, plan,
                 raw_text, shown, their_json, theirs, warn)

WELL_KNOWN = "/.well-known/t3/environment"
WAIT_LIMIT = 45 * 60
POLL_SECONDS = 30


class Unresolved(CrewboxError):
    """The address doesn't resolve on this network (yet)."""

# Lists the Connect hosts in T3's trace logs, oldest first, as agentbox.
_TRACE_HOSTS = r"""
import json, os, re, sys
logs = sys.argv[1]
pattern = re.compile(r"https://(prod-[0-9a-f]{16}\.t3coderelay\.com)/")
names = sorted((n for n in os.listdir(logs) if n.startswith("server.trace")),
               key=lambda n: os.stat(os.path.join(logs, n)).st_mtime) if os.path.isdir(logs) else []
hosts = []
for name in names:
    with open(os.path.join(logs, name), errors="replace") as f:
        for line in f:
            for host in pattern.findall(line):
                if host in hosts:
                    hosts.remove(host)
                hosts.append(host)
print(json.dumps(hosts))
"""


def normalize(url: str) -> str:
    url = url.strip().rstrip("/")
    if not url:
        raise CrewboxError("No address given.")
    if "://" not in url:
        url = "https://" + url
    if not url.startswith("https://"):
        raise CrewboxError(f"The address {shown(url)} is not an https address.")
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A T3 server's answer is read from the address crewbox asked, never from one it is sent on to."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"sent on elsewhere (HTTP {code}); crewbox doesn't follow",
                                     headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirect)


def environment(url: str, timeout: float = 15) -> dict:
    """The public description a T3 server gives at /.well-known/t3/environment. Redirects are not followed."""
    # The address itself: urllib makes it text with str(), which for one from T3's log (a Checked) is its display
    # form.
    request = urllib.request.Request(raw_text(url) + WELL_KNOWN, headers={"User-Agent": "crewbox"})
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            # Another T3's answer is as much its agents' text as agentbox's own data is here.
            data = their_json(response.read())
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, socket.gaierror):
            raise Unresolved(f"The address {shown(url)} doesn't resolve on this network yet") from exc
        raise CrewboxError(f"The address {shown(url)} did not answer as a T3 server: {theirs(exc)}") from exc
    except (OSError, ValueError) as exc:
        raise CrewboxError(f"The address {shown(url)} did not answer as a T3 server: {theirs(exc)}") from exc
    if not isinstance(data, dict) or not checked(data.get("environmentId"), t3settings.T3_ID):
        raise CrewboxError(f"The address {shown(url)} did not answer as a T3 server.")
    data["environmentId"] = checked(data["environmentId"], t3settings.T3_ID)  # an id of T3's shape, crewbox's text
    return data


def local_environment_id(agent: Agentbox) -> str:
    value = (agent.read_file(agent.path_in_home(".t3", "userdata", "environment-id")) or "").strip()
    if not value:
        raise CrewboxError(f"{agent.user}'s T3 has no environment id yet. Is T3 set up "
                           f"(`{launcher.setup_sudo()}`)?")
    return value


TRACE_HOST = r"prod-[0-9a-f]{16}\.t3coderelay\.com"


def trace_hosts(agent: Agentbox) -> list[str]:
    """T3 Connect hosts named in T3's trace log. The helper reads the log as agentbox, so its answer is agentbox's:
    each host is checked again here, in crewbox's own process, against T3 Connect's shape, and only then
    fetched. A Checked, so still agentbox's when shown (`address_pieces`)."""
    result = agent.python(_TRACE_HOSTS, [agent.path_in_home(".t3", "userdata", "logs")], timeout=120)
    try:
        found = their_json(result.stdout)
    except ValueError:
        return []
    hosts = [checked(h, TRACE_HOST) for h in found] if isinstance(found, list) else []
    return [h for h in hosts if h]


def _state(url: str, env_id: str, quiet: bool = False) -> str:
    """"match", "other" (another T3), "unresolved" (no DNS answer yet), or "error"."""
    try:
        return "match" if environment(url).get("environmentId") == env_id else "other"
    except Unresolved:
        return "unresolved"
    except CrewboxError as exc:
        if not quiet:
            warn(str(exc))
        return "error"


def _matches(url: str, env_id: str) -> bool:
    return _state(url, env_id) == "match"


def wait_until_resolved(url: str, env_id: str, *, interactive=is_interactive, sleep=time.sleep,
                        clock=time.monotonic, out=None) -> str:
    """Offer to wait for an address found in T3's log that doesn't resolve yet; confirm it when it does."""
    out = out or sys.stdout
    where = _address(url)  # read from T3's log: crewbox's text only once of an address's shape
    note(f"found this host's T3 Connect address ({where}), but this network can't resolve it yet. "
         "A new address usually resolves within about 30 minutes.")
    later = "Run this again once it resolves (usually within 30 minutes of `crewbox server setup`)."
    if not interactive() or not confirm(f"Wait for it here (checking every {POLL_SECONDS} s, up to "
                                        f"{WAIT_LIMIT // 60} minutes)?", False, default=True):
        raise CrewboxError(f"Not done: the address doesn't resolve yet. {later}")
    start = clock()
    try:
        while clock() - start < WAIT_LIMIT:
            waited = int(clock() - start) // 60
            for left in range(POLL_SECONDS, 0, -1):
                out.write(f"\r  wait  not resolving yet; waited {waited} min; checking again in {left:2d} s "
                          "(Ctrl-C stops) ")
                out.flush()
                sleep(1)
            state = _state(url, env_id, quiet=True)
            if state == "match":
                out.write("\n")
                plan(f"use {where}: it resolves now and answers with this host's environment id")
                return url
            if state == "other":
                out.write("\n")
                raise CrewboxError(f"The address {where} resolves now, but answers as another T3 (its environment "
                                   "id differs).")
    except KeyboardInterrupt:
        out.write("\n")
        raise CrewboxError(f"Stopped waiting. {later}") from None
    out.write("\n")
    raise CrewboxError(f"The address {where} still doesn't resolve after {WAIT_LIMIT // 60} minutes. Check that this "
                       "host's network can resolve public names (for example `getent hosts github.com`), then run this "
                       "again.")


def _remember(url: str) -> None:
    if config.connect_url() == url:
        return
    if os.geteuid() == 0:
        note("running as root, so the address is not saved; crewbox looks it up again next time")
        return
    path = config.save_connect_url(url)
    changed(f"recorded {_address(url)} as this host's T3 Connect address, in {path}")


# An address of a T3 server's shape: https, a host name, a port, a plain path. One crewbox recorded (the member's own
# config) is shown as crewbox's own text once it has this shape; one of agentbox's (`trace_hosts`) never is.
ADDRESS = r"https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]{0,200})?"


def address_pieces(url) -> tuple:
    """An address as pieces for a line or a link. One found in T3's log (`trace_hosts`: a Checked) is
    agentbox's: crewbox's own fixed `https://prod-` and `.t3coderelay.com` (its pattern) around the 16 hex digits
    agentbox's log chose, which stay a value of agentbox's. One the member gave or crewbox recorded (crewbox's own,
    a str) is one piece of crewbox's own text."""
    if isinstance(url, Checked) and re.fullmatch("https://" + TRACE_HOST, raw_text(url)):
        return framed(url, "https://prod-", ".t3coderelay.com")
    return (url,)


def _address(url) -> str:
    """An address for a sentence. The member's own (a str) of a T3 server's shape is crewbox's own text; one of
    agentbox's is a value of agentbox's even of that shape (a Checked), framed when it is T3 Connect's
    (`address_pieces`); anything else is shown as agentbox's (`shown`), on a marked line once it is long."""
    if isinstance(url, Checked):
        return listed(address_pieces(url), "")
    return checked(url, ADDRESS) or str(shown(url))


def _member_says_yes(question: str, refusal: str) -> None:
    """The member's yes, in a terminal, or a CrewboxError that says how to go on."""
    if not is_interactive():
        raise CrewboxError(f"{refusal} That needs your yes, in a terminal. Nothing was changed.")
    if not confirm(question, False):
        raise CrewboxError(f"{refusal} Nothing was changed.")


def _switch(recorded: str, found: str, where: str) -> None:
    """A recorded address is never replaced silently. Both are shown, the recorded one named, and the
    member says yes, or nothing changes."""
    note(f"crewbox recorded {_address(recorded)} as this host's T3 Connect address; {where} gives {_address(found)}.")
    _member_says_yes(f"Record {_address(found)} in place of {_address(recorded)} and use it? A pairing link sends a "
                     "friend's device to it", f"crewbox keeps the address it recorded, {_address(recorded)}.")


def find(agent: Agentbox, override: str | None = None) -> str:
    """This host's T3 Connect address, confirmed against its own environment id.

    Once an address is recorded (in the member's own config), crewbox never switches to another without
    asking: it shows both, says which one it recorded, and waits for the member's yes. An address read from T3's
    log, which agentbox can write, is never taken without the member's yes either, recorded or not."""
    env_id = local_environment_id(agent)
    cached = config.connect_url()
    if override:
        url = normalize(override)
        if cached and cached != url:
            _switch(cached, url, "--url")
        if not _matches(url, env_id):
            raise CrewboxError(f"The address {_address(url)} is not this host's T3 (its environment id differs).")
        _remember(url)
        return url
    if cached:
        state = _state(cached, env_id)
        if state == "match":
            done(f"this host's T3 Connect address is the one crewbox recorded ({_address(cached)}), and it answers as "
                 "this host")
            return cached
        why = {"other": "answers as another T3", "unresolved": "doesn't resolve on this network"}.get(
            state, "didn't answer")
        warn(f"the T3 Connect address crewbox recorded, {_address(cached)}, {why}; looking in T3's log")
    hosts = trace_hosts(agent)
    unresolved = None
    for host in reversed(hosts):
        url = "https://" + host  # A Checked still (agentbox's log), not its display form
        if url == cached:
            continue
        state = _state(url, env_id)
        if state == "match":
            if cached:
                _switch(cached, url, "T3's log, which agentbox can write,")
            else:
                note(f"T3's log, which agentbox can write, names {_address(url)}. It answers with this host's "
                     "environment id, but that id is in agentbox's own files, so a server agentbox chose could answer "
                     "with it too: before you say yes, compare the address with the one the T3 app shows for this "
                     "host (Settings, Environments).")
                _member_says_yes(f"Record {_address(url)} as this host's T3 Connect address and use it? A pairing link "
                                 "sends a friend's device to it",
                                 "crewbox takes no address from a file agentbox can write without your yes; give it "
                                 "with --url instead.")
            _remember(url)
            return url
        if state == "unresolved" and unresolved is None:
            unresolved = url  # the newest address that doesn't resolve yet
    if unresolved:
        url = wait_until_resolved(unresolved, env_id)
        if cached:
            _switch(cached, url, "T3's log, which agentbox can write,")
        else:
            _member_says_yes(f"Record {_address(url)} as this host's T3 Connect address and use it? A pairing link "
                             "sends a friend's device to it",
                             "crewbox takes no address from a file agentbox can write without your yes; give it with "
                             "--url instead.")
        _remember(url)
        return url
    if cached:
        raise CrewboxError(f"The T3 Connect address crewbox recorded, {_address(cached)}, doesn't answer as this host, "
                           "and T3's log names no other that does. Nothing was changed. If this host's address "
                           "changed, give the new one with --url.")
    note("could not find this host's T3 Connect address in T3's trace log")
    url = normalize(ask("This host's T3 Connect address (https://…):"))
    if not _matches(url, env_id):
        raise CrewboxError(f"The address {_address(url)} is not this host's T3 (its environment id differs).")
    _remember(url)
    return url

