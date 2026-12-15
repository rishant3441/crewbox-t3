"""`crewbox devices`: the devices and sessions signed in to this host's T3, and signing one out.

T3 keeps a session for each paired device (`crewbox pair`), each T3 Connect device and
each machine link. crewbox lists them by number, newest use first, and on request
revokes one with `t3 auth session revoke` as agentbox, after asking. Session ids and
addresses aren't printed: a number picks the session, and the label, device and times
tell sessions apart. Revoking a T3 Connect device's session takes the
device's trust and its other sessions with it (T3's own help).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from .agentbox import Agentbox
from .link import LINK_SESSION_PREFIX, sessions
from .restart import parse_time
from .ui import (CrewboxError, changed, checked, confirm, heading, is_interactive, is_text, listed, note, plan, raw_text,
                 say, show_table, shown, theirs)

SESSION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}")

KINDS = {
    "one-time-token": "paired device",
    "cloud-connect": "T3 Connect device",
    "mcp-client": "machine link",
}


def _client(session: dict) -> dict:
    """A session's client record; {} when T3's list has anything but a record there."""
    client = session.get("client")
    return client if isinstance(client, dict) else {}


def _text(value) -> str | None:
    """A field of T3's list when it is non-empty text, else None: agentbox's data may hold a list or a number."""
    return value if is_text(value) and value else None


def label_of(session: dict):
    return _text(_client(session).get("label"))


def kind(session: dict) -> str:
    subject = _text(session.get("subject"))
    label = label_of(session) or ""
    if subject == "mcp-client" or label.startswith(LINK_SESSION_PREFIX):
        return "machine link"
    if subject in KINDS:
        return KINDS[subject]
    # T3's session list is agentbox's data: a kind crewbox doesn't know is shown on one line. With
    # none given, "session" is crewbox's own word.
    given = subject or _text(session.get("method"))
    # agentbox's text in quotes (`repr`, so a quote in it is
    # escaped and can't end them), crewbox's own words bare, so a kind T3's data names can't read as crewbox's.
    return quoted(given) if given else "session"


def quoted(value) -> str:
    """A value of agentbox's in `devices`' list, in quotes it can't end (`repr`): crewbox's own notes there
    ("session", "no label", "not recorded") are bare, so nothing agentbox wrote looks like one of them."""
    return shown(repr(raw_text(value)))


def device(session: dict) -> str:
    client = _client(session)
    parts = [quoted(client.get(k)) for k in ("deviceType", "os", "browser") if _text(client.get(k))]
    return listed(parts) or "not recorded"


def when(value) -> str:
    moment = parse_time(value)  # None for a time that is no instant in UTC
    if not moment:
        return "never"
    try:
        return moment.astimezone().strftime("%Y-%m-%d %H:%M")
    except (OverflowError, ValueError, OSError):  # `0001-01-01T00:00:00Z` west of UTC
        return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _last_use(session: dict) -> datetime:
    moment = parse_time(session.get("lastConnectedAt")) or parse_time(session.get("issuedAt"))
    return moment or datetime.min.replace(tzinfo=timezone.utc)


def ordered(found: list[dict]) -> list[dict]:
    """Newest use first: a device in use now at the top."""
    return sorted(found, key=lambda s: (bool(s.get("connected")), _last_use(s)), reverse=True)


def rows(found: list[dict]) -> list[list[str]]:
    out = []
    for number, session in enumerate(found, start=1):
        last = "connected now" if session.get("connected") else when(session.get("lastConnectedAt"))
        if last == "never" and kind(session) == "machine link":
            # T3 records a use only when a session opens a live connection (ws.ts's markConnected); a machine
            # link sends its work as requests, so its use isn't recorded.
            last = "not recorded"
        label = label_of(session)
        out.append([str(number), kind(session), quoted(label) if label else "no label", device(session),
                    when(session.get("issuedAt")), last, when(session.get("expiresAt"))])
    return out


def show(found: list[dict]) -> None:
    if not found:
        say("No device or session is signed in to this host's T3.")
        return
    show_table(["#", "Kind", "Label", "Device", "Signed in", "Last used", "Expires"], rows(found))
    say()
    say("A session's expiry moves to 30 days after its last use, so a device in use stays signed in.")
    if any(kind(s) == "machine link" and not s.get("lastConnectedAt") for s in found):
        say("T3 records a machine link's use only when it opens a live connection; one that only sends work, as "
            "`delegate_task` does, shows \"not recorded\".")


def describe(number: int, session: dict) -> str:
    label = label_of(session)
    return (f"{number} ({kind(session)} {quoted(label) if label else 'with no label'}, {device(session)}, signed in "
            f"{when(session.get('issuedAt'))})")


def choose(found: list[dict]) -> int | None:
    """The number picked, or None for none."""
    while True:
        answer = input("Sign one out? Enter its number, or press Enter for none: ").strip()
        if not answer:
            return None
        if answer.isdecimal() and answer.isascii() and 1 <= int(answer) <= len(found):  # Not a superscript two
            return int(answer)
        say(f"  Enter a number from 1 to {len(found)}, or press Enter.")


def revoke(agent: Agentbox, session: dict, number: int) -> None:
    session_id = checked(session.get("sessionId"), SESSION_ID)  # passed to `t3` only; still agentbox's
    if not session_id:
        raise CrewboxError(f"T3 listed session {number} with an id crewbox won't pass on; nothing was revoked.")
    what = describe(number, session)
    plan(f"sign out {what}: `t3 auth session revoke` as {agent.user}")
    result = agent.t3("auth", "session", "revoke", session_id, timeout=60)
    text = (result.stdout or "") + (result.stderr or "")
    if result.returncode != 0:
        raise CrewboxError(f"`t3 auth session revoke` failed (exit {result.returncode}): "
                           f"{theirs(text.replace(session_id, '<id>'))}")
    if "No active session" in text:
        note(f"T3 had no active session for {what} any more (signed out already, or taken with another)")
    else:
        changed(f"signed out {what}")


def main(args) -> int:
    agent = Agentbox.lookup()
    agent.require()
    heading("Devices and sessions")
    found = ordered(sessions(agent))
    show(found)
    if not found:
        return 0
    if not is_interactive():
        say("Run `crewbox devices` in a terminal to sign one out.")
        return 0
    say()
    try:
        number = choose(found)
    except EOFError:
        number = None
    if number is None:
        say("Nothing was signed out.")
        return 0
    session = found[number - 1]
    warning = (" A T3 Connect device's session takes the device's trust and its other sessions with it."
               if kind(session) == "T3 Connect device" else
               " The agents on the other machine can no longer send work here; `crewbox link` there makes a new "
               "link." if kind(session) == "machine link" else
               " The device stays out until it's paired again with a new `crewbox pair` link.")
    say(f"Signing out {describe(number, session)}.{warning}")
    if not confirm("Sign it out?", False):
        say("Nothing was signed out.")
        return 0
    revoke(agent, session, number)
    say()
    show(ordered(sessions(agent)))
    return 0
