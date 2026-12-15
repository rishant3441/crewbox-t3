"""`crewbox pair`: a one-time link and QR code that pairs one friend's device with this host.

The link opens the hosted T3 app (app.t3.codes) and points it at this host's
T3 Connect address. It works once and for --ttl (15 minutes by default). It is
printed to the terminal only; nothing is written to a file.
"""

from __future__ import annotations

import json

from . import connect, qr
from .agentbox import Agentbox
from .ui import CrewboxError, checked, heading, link, plain, plan, say, say_link, shown, their_json, theirs


HOSTED_APP = "https://app.t3.codes"
DEFAULT_LABEL = "crewbox pair"


def hosted_link(connect_url: str, credential: str, label: str) -> str:
    """The hosted app's pairing link (`buildHostedPairingUrl` in T3's web app), as a line crewbox prints.

    The code is agentbox's `t3`'s, and an address found in T3's log is agentbox's too, each checked
    to its shape (a Checked). Each stays a value of agentbox's in the link (`ui.link`; the address framed as crewbox's
    own `https://prod-` and `.t3coderelay.com` around its 16 hex digits), so `say_link` prints the link with none of
    them at a row's start. The QR code and anything else that needs the link itself take `plain(link)`."""
    return link(f"{HOSTED_APP}/pair", [("host", connect.address_pieces(connect_url)), ("label", label)],
                [("token", credential)])


# T3 0.1.15 makes a pairing code of 12 characters from 23456789ABCDEFGHJKLMNPQRSTUVWXYZ (packages/contracts/src/
# auth.ts); its ids are UUIDs. crewbox takes a code or an id only of a token's shape, so the
# line the member copies and the link holds nothing else of agentbox's `t3`; still agentbox's (a Checked).
CREDENTIAL = r"[A-Za-z0-9_-]{8,128}"


def create_pairing(agent: Agentbox, connect_url: str, ttl: str, label: str) -> dict:
    """T3's new pairing: {"credential", "id", "expiresAt"}, the credential and id checked to a token's shape (crewbox's
    own text), the expiry agentbox's (a Theirs)."""
    result = agent.t3("auth", "pairing", "create", "--base-url", connect_url, "--ttl", ttl,
                      "--label", label, "--json", timeout=60)
    try:
        data = their_json(result.stdout)
        credential = checked(data["credential"], CREDENTIAL)
    except (ValueError, KeyError, TypeError):
        raise CrewboxError(f"`t3 auth pairing create` failed: {theirs(result.stderr or result.stdout)}")
    if credential is None:
        raise CrewboxError("`t3 auth pairing create` gave a code that isn't of a pairing code's shape, so crewbox "
                           "doesn't show it. Nothing else was changed.")
    return {"credential": credential, "id": checked(data.get("id"), CREDENTIAL), "expiresAt": data.get("expiresAt")}


def main(args) -> int:
    agent = Agentbox.lookup()
    agent.require()
    heading("Pair a device")
    url = connect.find(agent, args.url)
    plan(f"create a one-time pairing link, valid for {args.ttl}, labelled {args.label!r}")
    pairing = create_pairing(agent, url, args.ttl, args.label)
    line = hosted_link(url, pairing["credential"], args.label)
    say()
    say("Open this link on the device, or scan the code with its camera. It works once.")
    say()
    say_link(line)  # agentbox's code and address in it never start a row
    say()
    say(qr.render(plain(line)), raw=True)  # crewbox's own colours, of the link itself
    say()
    say(f"Expires {shown(pairing.get('expiresAt', 'in ' + args.ttl))}. The link is not saved anywhere.")
    say("It signs a device in to this host's T3 with full use of its projects: send it only to a friend, privately, "
        "one link per device.")
    if args.label == DEFAULT_LABEL:
        say('Name each device (`crewbox pair --label "alex\'s phone"`) so `crewbox devices` can tell them apart '
            "when one has to be signed out.")
    return 0
