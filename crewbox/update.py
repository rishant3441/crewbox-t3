"""`crewbox update`: update T3, Claude Code and Codex for agentbox.

Each tool's own updater does the work (`t3 update`, `claude update`,
`codex update`), and only when there is something newer: `t3 update` and
`claude update` check first by themselves, but `codex update` reinstalls the
same version every run, so crewbox first asks the source Codex's
own installer uses for the latest version and skips Codex when it is current.

`t3 update` runs with no terminal on its input, so it installs a new version but
never restarts T3's service itself; crewbox then restarts it under the restart
rule when the running server is older than the installed CLI. Linked
machines are asked for their T3 version at their public /.well-known/t3/environment
address, because `t3 environment list` does not report it.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

from . import apply, config, connect, launcher, providers, t3settings
from .agentbox import Agentbox
from .link import outbound_links
from .restart import Gate
from .ui import (Checked, CrewboxError, Theirs, changed, done, heading, note, plan, raw_text, say, show_table, shown,
                 their_json, warn)

TOOLS = (
    ("T3 Code", "t3"),
    ("Claude Code", "claude"),
    ("Codex", "codex"),
)

# Where Codex's installer (https://chatgpt.com/codex/install.sh) looks up the latest
# release: releases.openai.com first, GitHub Releases as its fallback. Both answer
# with {"tag_name": "rust-v<version>", ...}.
CODEX_LATEST_URLS = (
    "https://releases.openai.com/codex/channels/latest",
    "https://api.github.com/repos/openai/codex/releases/latest",
)

# Bounded, since a version found is crewbox's own text: at most 9 digits a part and a pre-release
# of at most 64 characters, whole (a longer one isn't cut to fit; it isn't a version crewbox shows).
_VERSION = re.compile(r"(?<![0-9.])(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-([0-9A-Za-z.-]{1,64}))?(?!\.?[0-9A-Za-z-])")


def parse_version(text) -> str | None:
    """The x.y.z[-pre] in a tool's version output: `codex-cli 0.175.0`, `2.1.341 (Claude Code)`, `t3 v0.1.15`. The
    output is agentbox's programs' (a Theirs): only a version of the pattern's ASCII shape comes out. One from agentbox's text is a `Checked`, still agentbox's when shown; one from crewbox's own text (GitHub's
    answer) is crewbox's own."""
    raw = raw_text(text)
    match = _VERSION.search(raw if isinstance(raw, str) else "")
    if not (match and match.group(0).isascii()):
        return None
    return Checked(match.group(0)) if isinstance(text, (Theirs, Checked)) else match.group(0)


def version_key(version: str) -> tuple:
    """Sort key: numbers compare as numbers, and a pre-release sorts before its release."""
    match = _VERSION.fullmatch(version.strip())
    if not match:
        raise ValueError(f"not a version: {shown(repr(version))}")
    major, minor, patch, pre = match.groups()
    if pre is None:
        pre_key: tuple = (1,)
    else:
        pre_key = (0, tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")))
    return (int(major), int(minor), int(patch), pre_key)


def is_current(installed: str | None, latest: str | None) -> bool:
    """True when the installed version is the latest or newer. False when either is unknown."""
    if not installed or not latest:
        return False
    try:
        return version_key(installed) >= version_key(latest)
    except ValueError:
        return False


def latest_codex_version(timeout: float = 20) -> str | None:
    """The latest Codex release, from the same places Codex's own installer asks; None if neither answers."""
    for url in CODEX_LATEST_URLS:
        request = urllib.request.Request(url, headers={"User-Agent": "crewbox", "Accept": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = json.load(response)
        except (urllib.error.URLError, OSError, ValueError):
            continue
        tag = data.get("tag_name") if isinstance(data, dict) else None
        if isinstance(tag, str) and tag.startswith("rust-v"):
            version = parse_version(tag[len("rust-v"):])
            if version:
                return version
    return None


def version(agent: Agentbox, command: str) -> str | None:
    if not agent.has_command(command):
        return None
    lines = agent.run([command, "--version"], timeout=60).stdout.strip().splitlines()
    return lines[-1].strip() if lines else None


def t3_version(agent: Agentbox) -> str | None:
    return parse_version(version(agent, "t3"))


def running_t3_version(agent: Agentbox) -> str | None:
    """The version of the T3 server running now, from the server-runtime.json it writes when it starts."""
    text = agent.read_file(agent.path_in_home(".t3", "userdata", "server-runtime.json"))
    try:
        return parse_version(their_json(text or "{}").get("serverVersion"))
    except (ValueError, AttributeError, TypeError):
        return None


def update_tool(agent: Agentbox, name: str, command: str) -> None:
    said = version(agent, command)
    before = shown(said) if said is not None else None  # the tool's own output
    if before is None:
        warn(f"{name} is not installed for {agent.user}; run `{launcher.setup_sudo()}`")
        return
    if command == "codex":
        latest = latest_codex_version()
        if is_current(parse_version(said), latest):
            done(f"{name} is up to date ({shown(parse_version(said))}, the latest release); not reinstalled")
            return
        if latest is None:
            note("could not look up Codex's latest release; letting `codex update` decide (it reinstalls)")
    argv = [command, "update"]
    plan(f"check for a newer {name}: `{' '.join(argv)}` as {agent.user}")
    # No terminal on its input: `t3 update` then never restarts T3's service itself.
    result = agent.run(argv, capture=False, timeout=900, no_stdin=True)
    now = version(agent, command)
    after = shown(now) if now is not None else None
    if result.returncode != 0:
        warn(f"`{' '.join(argv)}` exited {result.returncode}")
    if after == before:
        done(f"{name} is up to date ({after})")
    else:
        changed(f"{name}: {before} -> {after}")


def switch_t3_service(agent: Agentbox, gate: Gate) -> None:
    """Restart T3's service onto the installed version, if it runs an older one (under the restart rule)."""
    if not apply.t3_service_active(agent):
        return
    installed, running = t3_version(agent), running_t3_version(agent)
    if installed is None or running is None:
        warn("could not compare the running T3 server's version with the installed one; not restarting it")
        return
    if installed == running:
        done(f"T3's service runs the installed version ({shown(running)})")
        return
    gate.restart(f"it runs T3 {shown(running)}, and {shown(installed)} is installed")


def new_drivers(agent: Agentbox) -> None:
    """After an update, warn about a driver T3 knows that crewbox's lists don't name."""
    cache = providers.model_manifest(agent)
    if cache is None:
        note("couldn't read T3's model manifest, so crewbox can't tell whether T3 knows a new kind of agent")
        return
    drivers = t3settings.unlisted_drivers(t3settings.load(agent), cache)
    if drivers:
        warn(t3settings.unlisted_drivers_warning([shown(d) for d in drivers]))
    else:
        done("T3 knows no kind of agent beyond the ones crewbox checks or knows T3 leaves off")


def peer_versions(agent: Agentbox, local: str | None, recorded: dict[str, str] | None = None) -> None:
    """Each linked machine's T3 version, asked only at the address the member gave at `crewbox link` (never one from agentbox's T3 data), with no redirect followed (`connect.environment`)."""
    links = outbound_links(agent)
    if not links:
        note("no linked machines (`crewbox link`), so no versions to compare")
        return
    recorded = config.link_urls() if recorded is None else recorded
    rows, differ = [], []
    for number, link in enumerate(links, start=1):
        # The label and status are agentbox's T3 data; the version is the other machine's answer.
        name = shown(link.get("label") or link.get("environmentId"))
        url = recorded.get(raw_text(link.get("environmentId")))  # A lookup in the member's own config
        peer = None
        if url:
            try:
                peer = shown(connect.environment(url).get("serverVersion"))
            except CrewboxError:
                pass
        # crewbox's own number starts each row, so no machine's label can start a line.
        rows.append([str(number), name, peer or ("(did not answer)" if url else "(no address recorded at `crewbox link`)"),
                     shown(link.get("status", ""))])
        if peer and local and peer != local:
            differ.append(f"{name} runs T3 {peer}")
    show_table(["#", "Linked machine", "T3 version", "Link status"], rows)
    if differ:
        warn(f"this host runs T3 {shown(local)}, but {'; '.join(differ)}. "
             "Run `crewbox update` there too: linked machines should run the same T3.")

    else:
        done("every linked machine that answered runs the same T3 as this host")


def main(args) -> int:
    agent = Agentbox.lookup()
    agent.require()
    heading(f"Update tools for {agent.user}")
    for name, command in TOOLS:
        update_tool(agent, name, command)
    switch_t3_service(agent, Gate(agent, args.restart_now))
    new_drivers(agent)
    heading("Linked machines")
    local = t3_version(agent)
    say(f"  This host: T3 {shown(local)}")

    peer_versions(agent, local)
    return 0
