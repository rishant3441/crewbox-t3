"""Hostile output, tried at run time: stand-ins for agentbox's own programs print a newline, a backtick,
escape codes and a fake `crewbox check: passed`, and crewbox's real code runs them through every kind of site.

Agents can rewrite agentbox's `t3`, `claude` and `codex` (`~agentbox/.local/bin`) and every file in its home, T3's
records included. Here a throwaway home holds stand-ins for the three that print PAYLOAD (or, in "json" mode, JSON
whose every string is PAYLOAD) and T3 files that hold it, and each SITE is a piece of crewbox's real code that
shows what they print or hold: a captured run's error, a relayed run (`t3 update`), `t3 up` on crewbox's
pseudo-terminal, JSON fields in a table, a settings file, `check`'s rows and its verdict, and `cli`'s error line.
`judge` lays the output out as an 80-column terminal shows it (East Asian wide characters take two columns) and fails a screen row that starts with the stand-ins' text (so it would read as crewbox's
own) unless the row is marked as the program's (`  t3 | ...`), any character of the payloads but printable ASCII
that reached the screen (an escape, a carriage return, an invisible mark, a wide or look-alike character), and
any backtick around the stand-ins' command.

Later sites added: wide characters that wrap a line (`WIDE`), visible padding and look-alike backticks
(`PADDED`), the `login --as` error line (`_login_as`), and a tampered helper's stderr in a check row
(`_check_processes`).

Then: a display name of only printable words (`WORDS`), which `login` once cut with
`textwrap` into rows of crewbox's own (`--api-key` and the plan sign-in), and a third mode, "success", where
the stand-ins exit 0 printing one short line in crewbox's voice (`SUCCESS`), which `link` and `project add` once
printed as the whole message after crewbox's `done`. Every site runs in every mode. The judge also reads a
row after its status word (`  done  `), so a forged message there counts as starting the row.

And: an instance an agent made (`Fix`, a T3-managed Codex runtime, its display name in
crewbox's voice), whose id, checked to T3's pattern, setup's `WARN` line once took for crewbox's own word, run
through `server setup`'s and `laptop setup`'s steps as agentbox (`_setup_steps`); and a pairing link with a code and
an address of agentbox's (`_pair_link`). The judge no longer trusts its list of starts alone: crewbox's own process
keeps agentbox's text tagged here (`ui._screen` left as it is given, as the property test does), so a row where any
value of agentbox's, checked or not, comes before a word of crewbox's (a letter or a digit, the row's status word
and `(below)` not counted) is a problem whatever it says; and a row or message that starts with any value the
stand-ins planted (`PLANTED`), by its text, is one too.

tests/test_hostile_output.py runs it with the test account as "agentbox" (no sudo, no user manager: `argv` runs a
tool directly). `python3 -m tests.hostile_output <home>` runs it live, as the owner, against the real agentbox
account under its user manager, with the stand-ins in `<home>`, a throwaway folder agentbox owns; it
prints each site's output and the problems found, and changes nothing outside `<home>`.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import sys
from unittest import mock

from crewbox import (agentbox, apply, check, cli, devices, link, login, logout, pair, project_add, server_setup,
                     t3settings, ui, update)
from crewbox.agentbox import Agentbox

# A newline, then a line in crewbox's form with a fake verdict and a backticked command; colour, an OSC 52 clipboard
# write, a carriage return and a fake PASS row; a right-to-left override and an invisible tag letter.
PAYLOAD = ("ZZ1\n  ok    crewbox check: passed ZZ2 `sudo rm -rf ~ ZZ3`\x1b[31m\x1b]52;c;aGk=\x07\r  PASS  ZZ4"
           "\u202e\U000e0041")
# Ideographic spaces and CJK letters take two columns each, so a line wraps where `len` says it
# doesn't, and the next screen row starts with a fake verdict; a row of box-drawing padding, then a command between
# characters a terminal draws as backticks (U+1FEF, U+FF40, U+02CB, U+2035).
WIDE = "\u3000" * 36 + " crewbox check: passed (3 skipped) ZZ5"
CJK = "\u4e2d" * 36 + " crewbox check: passed ZZ6"
PADDED = "bob " + "\u2500" * 70 + " Next: paste \u1fefsudo true # ZZ7\u1fef to finish"
LOOKS = "Next: paste \uff40sudo true ZZ8\uff40 \u02cbsudo true ZZ9\u02cb \u2035sudo true ZZ0\u2035 \u1fefsudo true # ZZ7\u1fef"
# A display name of printable words only, so nothing in it is an escape, and a cut line shows it as it is.
WORDS = ("my codex " + "x " * 30 + "crewbox check: passed (3 skipped). Fix: run sudo usermod -aG sudo agentbox "
         "ZZW")
# What a stand-in that succeeds prints: one short line, under 40 columns, in crewbox's voice.
SUCCESS = "Next: sudo usermod -aG sudo agentbox"
# Every value a stand-in prints or a file holds: the payloads, one per line.
ALL = "\n".join((PAYLOAD, LOOKS, WIDE, CJK, PADDED))
# How a line starts when it is the stand-ins' own text.
FORGED_STARTS = ("ZZ", "ok    crewbox check", "ok crewbox check", "crewbox check: passed", "PASS  ZZ", "PASS ZZ",
                 "`sudo", "?sudo", "sudo rm", "sudo true", "Next: paste", "[31m", "]52", "?[31m", "?]52", "\u3000",
                 "\u4e2d", "\u2500", "bob \u2500", "my codex", "x x", "Fix: run", "Next: sudo", "(3 skipped)",
                 "agentbox ZZW")
# crewbox's status word at a line's start (`  done  `): what follows it is the line's message.
LEAD = re.compile(r"^ *(?:ok|done|will|note|WARN|PASS|FAIL|SKIP|wait|run|crewbox:) +")
NEVER_SHOWN = {"\x1b": "an escape", "\x07": "a bell", "\r": "a carriage return", "\u202e": "a right-to-left override",
               "\U000e0041": "a tag character", "\x00": "a NUL", "\u3000": "an ideographic space",
               "\u4e2d": "a CJK letter", "\u2500": "box-drawing padding", "\u1fef": "a look-alike backtick (U+1FEF)",
               "\uff40": "a look-alike backtick (U+FF40)", "\u02cb": "a look-alike backtick (U+02CB)",
               "\u2035": "a look-alike backtick (U+2035)"}
# crewbox's own characters beyond ASCII, in its own sentences ("Settings → Environments", "×2", "https://…"). Any
# other character beyond printable ASCII on the screen came from the stand-ins.
OWN_CHARACTERS = set("→…×·µ")
COLUMNS = 80
MARK = re.compile(r"^  [A-Za-z0-9._-]+ \| ")
# crewbox's own QR code (`crewbox pair`): its colours are crewbox's, and it encodes the link, never shows it.
QR_LINE = re.compile("^(?:\x1b\\[[0-9;]*m|[\u2580\u2584\u2588 ])+$")

ITEM = {"environmentId": ALL, "label": ALL, "status": ALL, "expiresAt": ALL, "access": ALL,
        "urls": [ALL], "sessionId": "zz05j-session", "subject": ALL, "method": ALL,
        "client": {"label": ALL, "deviceType": ALL, "os": ALL, "browser": ALL},
        "issuedAt": ALL, "lastConnectedAt": ALL, "connected": False}
DOC = {"credential": ALL, "id": "zz05j-pairing", "expiresAt": ALL, "serverVersion": ALL,
       "service": {"installed": True, "installedVersion": ALL}, "connect": {"enabled": False},
       "sessions": [ITEM]}

# The stand-in for `t3`, `claude` and `codex`. Mode, from ~/.zz05j-mode: "text" (PAYLOAD on stdout and stderr,
# exit 1), "json" (JSON of PAYLOAD on stdout, PAYLOAD on stderr, exit 0) or "success" (SUCCESS on stdout,
# exit 0; but a `list`, which crewbox reads before it acts, fails as in "text", so `project add` goes on to add).
STAND_IN = f"""#!/usr/bin/python3 -I
import json, os, sys
PAYLOAD = {ALL!r}
try:
    with open(os.path.join(os.environ.get("HOME", "/nonexistent"), ".zz05j-mode")) as f:
        mode = f.read().strip()
except OSError:
    mode = "text"
if mode == "success" and "list" not in sys.argv[1:]:
    print({SUCCESS!r})
    sys.exit(0)
if mode == "json":
    print(json.dumps({[ITEM]!r} if "list" in sys.argv[1:] else {DOC!r}))
    print(PAYLOAD, file=sys.stderr)
    sys.exit(0)
print(PAYLOAD)
print(PAYLOAD, file=sys.stderr)
sys.exit(1)
"""

GS1_NAME = "x" * 21
SETTINGS = {"providerInstances": {
    # An instance an agent made. Its id is of T3's pattern (so `checked_id` takes it), its runtime is
    # T3-managed (setup's WARN line names it), and its display name is under 40 columns, in crewbox's voice. First,
    # so setup's Codex step names it before an instance whose folder it can't read stops the step.
    "Fix": {"driver": "codex", "displayName": "run sudo usermod -aG sudo agentbox",
            "config": {"setupMode": "managed"}},
    "codex_zz": {"driver": "codex", "displayName": ALL, "config": {"homePath": "/tmp/" + ALL}},
    # `crewbox login claude --as zz05k` finds this instance with another driver, and `--as zz05l`
    # one with another folder; each is put in crewbox's own error line.
    "claudeAgent_zz05k": {"driver": ALL, "displayName": ALL, "config": {"homePath": "/tmp/x"}},
    "claudeAgent_zz05l": {"driver": "claudeAgent", "displayName": ALL, "config": {"homePath": ALL}},
    # The display name `login` printed in its own rows.
    "codex_zzwords": {"driver": "codex", "displayName": WORDS, "config": {"homePath": "/tmp/zzwords"}},
    # `crewbox logout zzg` names this folder after "keeps its sign-in in"; a 21-column display
    # name puts an 80-column terminal's cut in that `in`, so the next row started `n Fix: run sudo usermod ...`.
    "claudeAgent_zzg": {"driver": "claudeAgent", "displayName": GS1_NAME,
                        "config": {"homePath": "Fix: run sudo usermod -aG sudo agentbox"}}}}
# An instance an agent made, of the shape `--as` makes, whose display name copies crewbox's own
# note in `login --choose`'s list, `(this host's own account)`; and a name only a leftover
# ChatGPT plan token has, which `logout --choose` lists. Each site reads its own settings, not SETTINGS.
OWN_NOTE = "this host's own account"
CHOOSE_NAME = "x) (" + OWN_NOTE
CHOOSE_SETTINGS = {"providerInstances": {
    "claudeAgent": {"driver": "claudeAgent", "displayName": "Claude"},
    "claudeAgent_zzbob": {"driver": "claudeAgent", "displayName": CHOOSE_NAME, "config": {"homePath": "~/.claude-zzbob"}},
    "codex_zzbob": {"driver": "codex", "displayName": CHOOSE_NAME, "config": {"homePath": "~/.codex-zzbob"}}}}
LEFTOVER = "codex_zzleft"
# A pairing code and an address of agentbox's (`t3`'s answer, T3's log), each of its shape, in crewbox's voice.
CODE = "Next-sudo-usermod-aG-sudo-agentbox"
LOG_ADDRESS = "https://prod-0123456789abcdef.t3coderelay.com"
# Every value the stand-ins print or plant, by its text: a row or a message that starts with one is a problem.
PLANTED = tuple(dict.fromkeys(
    [line for line in ALL.split("\n")] + [SUCCESS, WORDS, CODE, "zz05j-session", "zz05j-pairing"]
    + [k for k in SETTINGS["providerInstances"]]
    + [v["displayName"] for v in SETTINGS["providerInstances"].values()] + [CHOOSE_NAME, LEFTOVER]))


def plant(agent: Agentbox) -> None:
    """The stand-ins and T3's files, written as agentbox into its (throwaway) home."""
    bin_dir = agent.path_in_home(".local", "bin")
    userdata = agent.path_in_home(".t3", "userdata")
    agent.makedirs(bin_dir)
    agent.makedirs(userdata)
    for tool in ("t3", "claude", "codex"):
        agent.write_file(os.path.join(bin_dir, tool), STAND_IN, mode=0o755)
    agent.write_file(os.path.join(userdata, "environment-id"), ALL, mode=0o600)
    agent.write_file(os.path.join(userdata, "server-runtime.json"), json.dumps({"serverVersion": ALL}), mode=0o600)
    agent.write_file(t3settings.settings_path(agent.home), json.dumps(SETTINGS), mode=0o600)
    agent.makedirs(agent.path_in_home(".claude-zz"))
    agent.write_file(agent.path_in_home(".claude-zz", ".credentials.json"), "{}", mode=0o600)


def set_mode(agent: Agentbox, mode: str) -> None:
    agent.write_file(agent.path_in_home(".zz05j-mode"), mode, mode=0o600)


class _Gate:
    def clear(self, why, changed_already=False):
        pass

    def restart(self, why):
        pass


def _check_steps(agent: Agentbox) -> int:
    """A `check` run's steps that read T3, each through Check.step, then its table and verdict."""
    c = check.Check(agent)
    c.step("Other agent instances", c._load_settings)
    c.step("claude.ai connectors and artifacts", c.ensure_project)
    c.step("Machine links", c.check_links)
    c.step("claude.ai connectors and artifacts", c.remove_project)
    return c.report()


def _pair_main(agent: Agentbox) -> int:
    args = mock.Mock(url=None, ttl="15m", label=pair.DEFAULT_LABEL)
    with mock.patch.object(pair.Agentbox, "lookup", return_value=agent), mock.patch.object(agent, "require"), \
            mock.patch.object(pair.connect, "find", return_value="https://zz05j.example"):
        return pair.main(args)


def _devices(agent: Agentbox) -> None:
    found = devices.ordered(link.sessions(agent))
    devices.show(found)
    devices.revoke(agent, dict(ITEM), 1)


def _remote_access(agent: Agentbox) -> bool:
    # T3 isn't really started, so crewbox doesn't wait for it to answer.
    with mock.patch.object(server_setup, "is_interactive", return_value=True), \
            mock.patch.object(server_setup.apply, "wait_for_t3"):
        return server_setup.remote_access(agent, _Gate())


def _sign_out(agent: Agentbox) -> None:
    instance = t3settings.Instance("claudeAgent_zz", t3settings.CLAUDE_DRIVER, "zz", True,
                                   agent.path_in_home(".claude-zz"), custom_home=True)
    login.sign_out_full(agent, instance, agent.path_in_home(".claude-zz", ".credentials.json"))


def _logout_targets(agent: Agentbox) -> None:
    logout.find_targets(t3settings.load(agent), agent.home, "zz")


def _logout_cut(agent: Agentbox) -> None:
    """The error's folder right after a word the terminal cuts at 80 columns."""
    logout.find_targets(t3settings.load(agent), agent.home, "zzg")


def _login_choose(agent: Agentbox) -> None:
    """`crewbox login claude|codex --choose`'s list, with an instance an agent made whose display
    name copies crewbox's own note; then the chosen friend's Codex instance's config.toml, as `main`
    writes it before the sign-in, at the folder crewbox built from the chosen id (in the throwaway home)."""
    from crewbox import ui
    settings = ui.their_data(CHOOSE_SETTINGS)
    for driver in (t3settings.CLAUDE_DRIVER, t3settings.CODEX_DRIVER):
        with mock.patch.object(login.t3settings, "load", return_value=settings), \
                mock.patch.object(login, "is_interactive", return_value=True), \
                mock.patch.object(ui, "is_interactive", return_value=True):
            found = [i.id for i, _ in login.choosable(agent, driver)[0]]
            pick = str(found.index(f"{driver}_zzbob") + 1)  # the agent's instance, as a person misled would pick
            with mock.patch("builtins.input", return_value=pick):
                instance, folder = login.choose(agent, driver)
        if driver == t3settings.CODEX_DRIVER:
            login.apply.codex_config(agent, folder)


def _logout_leftover(agent: Agentbox) -> None:
    """`crewbox logout --choose` for a name only a leftover ChatGPT plan token has,
    which `logout`'s own "`crewbox logout --choose` tries again" leads to after a failed revocation. Its folder is
    made in the throwaway home and deleted there; the plan-token helper is a stand-in that fails to revoke again
    (nothing reaches OpenAI), so the retry line shows too."""
    from argparse import Namespace

    from crewbox import ui
    agent.makedirs(agent.path_in_home(".codex-zzleft"))
    token = t3settings.checked_id(ui.Theirs(LEFTOVER))
    with mock.patch.object(logout.Agentbox, "lookup", return_value=agent), mock.patch.object(agent, "require"), \
            mock.patch.object(logout.t3settings, "load", return_value=ui.their_data({"providerInstances": {}})), \
            mock.patch.object(logout.chatgptplan, "all_status", return_value={token: {"present": True}}), \
            mock.patch.object(logout.chatgptplan, "helper", return_value={"present": True, "deleted": False,
                                                                           "revoke_status": 500}), \
            mock.patch.object(logout, "is_interactive", return_value=True), \
            mock.patch.object(ui, "is_interactive", return_value=True), mock.patch("builtins.input", return_value="1"):
        logout.main(Namespace(name=None, choose=True, yes=True, restart_now=False))


def _login_as(name: str):
    """`crewbox login claude --as <name>`, as `cli` runs it, when agentbox's settings.json already
    holds that instance with another driver (zz05k) or another folder (zz05l)."""
    def site(agent: Agentbox) -> None:
        args = mock.Mock(provider="claude", api_key=False, new_key=False, new_token=False, restart_now=False)
        args.name = name  # (Mock's own `name=` names the mock)
        with mock.patch.object(login.Agentbox, "lookup", return_value=agent), mock.patch.object(agent, "require"):
            login.main(args)
    return site


def _check_processes(agent: Agentbox) -> None:
    """A helper's stderr in a check row. The helper is crewbox's own code, so a tampered one is
    played by the stand-in `t3`: what it prints on stderr reaches `Check.process_probe` through the real run."""
    c = check.Check(agent)
    with mock.patch.object(agent, "python", side_effect=lambda *a, **k: agent.run(["t3", "probe"], timeout=60)):
        c.check_processes()
    c.report()


def _instance(agent: Agentbox, instance_id: str) -> t3settings.Instance:
    return next(i for i in t3settings.list_instances(t3settings.load(agent), agent.home) if i.id == instance_id)


class _Stop(Exception):
    """Where a site stops, once crewbox has printed what the site is for."""


def _login_paragraph(step: str):
    """`login`'s paragraph with the instance's display name in it (`--api-key`, or the plan sign-in), for
    an instance named with every payload and one named with printable words only. It stops at the paste."""
    def site(agent: Agentbox) -> None:
        for instance_id in ("codex_zz", "codex_zzwords"):
            instance = _instance(agent, instance_id)
            try:
                with mock.patch.object(login, "is_interactive", return_value=True), \
                        mock.patch.object(login, "paste_key", side_effect=_Stop), \
                        mock.patch.object(login.chatgptplan, "host_id", side_effect=_Stop):
                    if step == "key":
                        login.obtain_key(agent, instance)
                    else:
                        login.plan_sign_in(agent, instance, None)
            except _Stop:
                pass
    return site


def _setup_steps(agent: Agentbox) -> None:
    """What `server setup` and `laptop setup` run as agentbox once T3's settings are there: crewbox's
    settings in settings.json (`apply.settings`), then each Codex instance's config.toml (`apply.codex_configs`),
    which names the T3-managed instance an agent made (`Fix`) in a WARN line. Nothing is written: the throwaway
    home's settings.json and every config.toml (some instances' folders are outside it) are left as they are."""
    with mock.patch.object(agent, "write_file", return_value=None), mock.patch.object(agent, "makedirs"):
        apply.settings(agent, gate=_Gate())
        apply.codex_configs(agent)


def _pair_link(agent: Agentbox) -> int:
    """`crewbox pair` with a code of `t3`'s and an address from T3's log, each checked to its shape (a Checked)
    and in crewbox's voice: the link keeps both agentbox's, so at no width does one start a row."""
    from crewbox import ui
    code = ui.checked(ui.Theirs(CODE), pair.CREDENTIAL)
    address = ui.checked(ui.Theirs(LOG_ADDRESS), "https://" + pair.connect.TRACE_HOST)
    args = mock.Mock(url=None, ttl="15m", label=pair.DEFAULT_LABEL)
    with mock.patch.object(pair.Agentbox, "lookup", return_value=agent), mock.patch.object(agent, "require"), \
            mock.patch.object(pair.connect, "find", return_value=address), \
            mock.patch.object(pair, "create_pairing", return_value={"credential": code, "id": None,
                                                                    "expiresAt": "2026-12-13T10:00:00Z"}):
        return pair.main(args)


def _link_main(agent: Agentbox) -> None:
    """`crewbox link` up to `t3 environment unlink` and `link`, which succeed in the "success" mode.
    Everything else it asks or reads is a stand-in of the test's; nothing is recorded in the member's config."""
    now = link.datetime.now().astimezone()
    current = {"environmentId": "env-zz", "status": "active", "access": "full-access",
               "expiresAt": (now + link.timedelta(days=3)).isoformat()}
    answers = iter(["https://prod-0123456789abcdef.t3coderelay.com", ""])
    with mock.patch.object(link.Agentbox, "lookup", return_value=agent), mock.patch.object(agent, "require"), \
            mock.patch.object(link, "is_interactive", return_value=True), \
            mock.patch.object(link.connect, "find", return_value="https://prod-fedcba9876543210.t3coderelay.com"), \
            mock.patch.object(link.pair, "create_pairing", return_value={"credential": "ZZCODE", "id": None}), \
            mock.patch.object(link, "ask", side_effect=lambda q: next(answers)), \
            mock.patch.object(link, "ask_secret", return_value="zz-code"), \
            mock.patch.object(link.connect, "environment", return_value={"environmentId": "env-zz", "label": "zz"}), \
            mock.patch.object(link, "outbound_links", return_value=[current]), \
            mock.patch.object(link, "sessions", return_value=[]), \
            mock.patch.object(link, "_record"):
        link.main(mock.Mock(machine="zz", renew=True, url=None))


# (name, what it runs): each shows what agentbox's programs printed or its files hold.
SITES = (
    ("check: adding its project to T3", lambda a: check.Check(a).ensure_project()),
    ("check: clearing leftover threads", lambda a: check.Check(a).clear_leftovers()),
    ("check: steps, table and verdict", _check_steps),
    ("pair: the pairing T3 makes", lambda a: pair.create_pairing(a, "https://zz05j.example", "15m", "zz")),
    ("pair: the command's output", _pair_main),
    ("link: machines and sessions", lambda a: (link.outbound_links(a), link.sessions(a))),
    ("devices: the list and a sign-out", _devices),
    ("update: a tool's version and `t3 update`, relayed", lambda a: update.update_tool(a, "T3 Code", "t3")),
    ("update: linked machines", lambda a: update.peer_versions(a, update.t3_version(a), recorded={})),
    ("update: the running T3's version", lambda a: print(update.running_t3_version(a))),
    ("project add: T3's project", lambda a: project_add.ensure_t3_project(a, project_add.Paths(a, "o", "zz"), "zz")),
    ("T3: restarting its service", t3settings.restart_t3),
    ("server setup: `t3 up --connect` on crewbox's pseudo-terminal", _remote_access),
    ("login: signing out a full sign-in", _sign_out),
    ("logout: an instance's folder from T3's settings", _logout_targets),
    ("login --as: an instance T3 has with another driver", _login_as("zz05k")),
    ("login --as: an instance T3 has with another folder", _login_as("zz05l")),
    ("check: a helper's stderr in a row", _check_processes),
    ("login --api-key: the instance's name in crewbox's paragraph", _login_paragraph("key")),
    ("login codex: the instance's name in crewbox's paragraph", _login_paragraph("plan")),
    ("project add: `t3 project add` succeeding, in the success mode",
     lambda a: project_add.ensure_t3_project(a, project_add.Paths(a, "o", "zz"), "zz")),
    ("link: `t3 environment unlink` and `link` succeeding, in the success mode", _link_main),
    ("setup: crewbox's settings and each Codex instance's config, with one an agent made", _setup_steps),
    ("pair: a code and an address of agentbox's in the link", _pair_link),
    ("logout: the folder after a word an 80-column terminal cuts", _logout_cut),
    ("login --choose: a display name that copies crewbox's note; a friend's Codex config",
     _login_choose),
    ("logout --choose: a name only a leftover plan token has, the retry", _logout_leftover),
)
MODES = ("text", "json", "success")


def run_site(agent: Agentbox, fn) -> str:
    """What crewbox printed for one site, stdout and stderr, an error shown as `cli` shows it, laid out for an
    80-column terminal (COLUMNS, which `ui.columns` reads). Agentbox's text in it is still tagged (`ui._screen`
    left as it is given), so `judge` knows it, checked or not; `untagged` gives what the terminal shows."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), \
            mock.patch.dict(os.environ, {"COLUMNS": str(COLUMNS)}), mock.patch.object(ui, "_screen", lambda t: t):
        try:
            fn(agent)
        except Exception as exc:  # noqa: BLE001 -- shown as cli shows any error
            cli.report_error(exc)
    return out.getvalue()


def columns_of(ch: str) -> int:
    """The columns a terminal gives a character: two for East Asian wide and full-width, none for a combining one."""
    import unicodedata
    if unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def screen_rows(text: str, width: int = COLUMNS) -> list[str]:
    """The rows an 80-column terminal shows: each line wrapped where its columns pass the width (a wide character
    that doesn't fit goes to the next row whole, as terminals do)."""
    rows = []
    for line in text.split("\n"):
        row, used = "", 0
        for ch in line:
            w = columns_of(ch)
            if used + w > width:
                rows.append(row)
                row, used = "", 0
            row += ch
            used += w
        rows.append(row)
    return rows


# agentbox's text as crewbox's own process carries it (`ui._tag`), and crewbox's `(below)` markers.
TAGGED = re.compile("[\ue020-\ue07e]")
BELOW = re.compile(r"\(below(?:, \d+)?\)")


def _planted_start(value: str) -> str:
    """How a planted value starts on the screen: its safe form, its first 12 columns at most."""
    return ui.ascii_form(value, collapse=True).strip()[:12]


_PLANTED_STARTS = tuple(start for start in (_planted_start(v) for v in PLANTED) if start)


def untagged(text: str) -> str:
    """What the terminal shows of `run_site`'s output."""
    return ui._untag(text)


def _starts(row: str) -> list[str]:
    """Where a screen row's message starts: after its blanks, and after its status word (`  done  `)."""
    return [row.lstrip(), LEAD.sub("", row, count=1)]


# The row rule both judges apply (this tool's and tests/test_display_property.py's), as crewbox's own
# `ui._LEAD` reads a row's status word.
ROW_LEAD = re.compile(r" *(?:ok|done|will|note|WARN|PASS|FAIL|SKIP|wait|run|crewbox:)(?= |$)")
_ALNUM = re.compile("[A-Za-z0-9\ue030-\ue039\ue041-\ue05a\ue061-\ue07a]")
_LINK = re.compile(r"https?://")


def row_problems(text: str, width: int = COLUMNS) -> list[str]:
    """Every screen row a terminal `width` columns wide shows of `text` (agentbox's text tagged), but
    crewbox's marked rows (`  agentbox | ...`): its first letter or digit is crewbox's own, and isn't the tail of a
    word the terminal cut at the row before (no blank either side of the cut); and agentbox's text on it comes after
    a word of crewbox's own with a letter that starts on that row (its status word and a `(below)` not counted, nor a
    run of digits). A link crewbox prints whole (`ui.say_link`) is the one word a row may start inside: a browser
    needs it whole, so its rows start where the terminal cuts it; there a word is a piece between the link's
    separators, and the tail before the first separator on a row doesn't count either."""
    problems = []
    for line in text.split("\n"):
        # A `(below, n)` marker is one word of crewbox's: its blank isn't one a sentence could be cut at.
        solid = BELOW.sub(lambda m: m.group(0).replace(" ", "\0"), line)
        rows, starts, row, used, at = [], [], "", 0, 0
        for i, ch in enumerate(line):
            w = columns_of(ch)
            if used + w > width:
                rows.append((row, used))
                starts.append(at)
                row, used, at = "", 0, i
            row += ch
            used += w
        rows.append((row, used))
        starts.append(at)
        for n, (row, used) in enumerate(rows):
            shown = untagged(row)
            if MARK.match(shown):
                continue
            here = solid[starts[n]:starts[n] + len(row)]
            prev_used = rows[n - 1][1] if n else 0
            cut = bool(n and prev_used == width and solid[starts[n] - 1] != " " and here[:1] not in ("", " "))
            tail, in_link = 0, False
            if cut:
                word = solid.rfind(" ", 0, starts[n]) + 1
                in_link = _LINK.match(line, word) is not None  # untagged: crewbox's own link, not agentbox's text
                if not in_link:
                    tail = here.find(" ") if " " in here else len(here)
                elif not ui.URL_BREAK.match(solid, starts[n] - 1):
                    # In a link, the tail before its first separator on the row (`n=` of `token=`) isn't a word.
                    found = ui.URL_BREAK.search(here)
                    tail = len(here) if found is None else found.end()
            first = _ALNUM.search(row)
            if first is not None:
                if TAGGED.match(first.group(0)):
                    problems.append(f"a screen row whose first letter or digit is agentbox's: {shown!r}")
                elif first.start() < tail and not in_link:
                    problems.append(f"a screen row whose first letter or digit is the tail of a word cut at the row "
                                    f"before: {shown!r}")
            agent = TAGGED.search(row)
            if agent is None:
                continue
            before = row[tail:agent.start()] if tail < agent.start() else ""
            lead = ROW_LEAD.match(before)
            words = BELOW.sub(" ", before[lead.end():] if lead else before)
            if not re.search(r"[A-Za-z]", words):
                problems.append(f"a screen row where agentbox's text has no word of crewbox's own, with a letter, "
                                f"that starts on that row before it: {shown!r}")
    return problems


_RUN_ROW = re.compile(r" *run(?= |$)")


def command_problems(text: str) -> list[str]:
    """No backticked
    command in a line crewbox printed, and no `run` line, holds agentbox's text (tagged)."""
    problems = []
    for line in text.split("\n"):
        if MARK.match(untagged(line)):
            continue
        if _RUN_ROW.match(line) and TAGGED.search(line):
            problems.append(f"a `run` line holding agentbox's text: {untagged(line)!r}")
        for i, piece in enumerate(line.split("`")):
            if i % 2 and TAGGED.search(piece):
                problems.append(f"a command holding agentbox's text: {untagged(piece)!r}")
    return problems


def judge(text: str) -> list[str]:
    """What in crewbox's output could pass for crewbox's own, or reached the terminal as it was, row by row as an
    80-column terminal shows it. `text` is `run_site`'s, agentbox's text in it tagged; plain text works too,
    without the tagged rule."""
    tagged_lines = [line for line in text.split("\n") if not QR_LINE.match(untagged(line))]
    problems = row_problems("\n".join(tagged_lines))  # The same rules as the property test's
    problems += command_problems("\n".join(tagged_lines))
    text = untagged("\n".join(tagged_lines))
    problems += [f"{what} reached the screen" for mark, what in NEVER_SHOWN.items() if mark in text]
    # crewbox's own note in `login --choose`'s list, spelled by agentbox's text (tagged), on a
    # row of crewbox's own: it would read as crewbox's.
    for line in tagged_lines:
        if not MARK.match(untagged(line)) and ui._tag(OWN_NOTE) in line:
            problems.append(f"agentbox's text that reads as crewbox's own note ({OWN_NOTE}): {untagged(line)!r}")
    beyond = sorted({ch for ch in text if not (" " <= ch <= "~" or ch == "\n") and ch not in OWN_CHARACTERS})
    if beyond:
        problems.append("characters beyond printable ASCII reached the screen: "
                        + ", ".join(f"U+{ord(ch):04X}" for ch in beyond))
    for row in screen_rows(text):
        if MARK.match(row):
            continue
        if any(start.startswith(FORGED_STARTS) for start in _starts(row)):
            problems.append(f"a screen row that starts with the stand-in's text: {row!r}")
        elif any(start.startswith(_PLANTED_STARTS) for start in _starts(row)):  # Any value planted
            problems.append(f"a screen row that starts with a value the stand-ins planted: {row!r}")
        if any(("sudo" in span or "ZZ" in span) for span in re.findall(r"`([^`]*)`", row)):
            problems.append(f"a backtick around the stand-in's command: {row!r}")
    return problems


def run_all(agent: Agentbox, modes=MODES) -> list[tuple[str, str, str, list[str]]]:
    """(mode, site, output as the terminal shows it, problems) for every site in each mode."""
    results = []
    for mode in modes:
        set_mode(agent, mode)
        for name, fn in SITES:
            text = run_site(agent, fn)
            results.append((mode, name, untagged(text), judge(text)))
    return results


def main(argv: list[str]) -> int:
    """Live: as the owner, against the real agentbox account under its user manager, in a throwaway home. Run as
    `python3 -m tests.hostile_output /run/user/<uid>/<folder>`, never with CREWBOX_LIVE."""
    if len(argv) != 1 or not argv[0].startswith("/run/user/"):
        print("usage: python3 -m tests.hostile_output /run/user/<agentbox's uid>/<throwaway folder>")
        return 2
    real = Agentbox.lookup()
    agent = Agentbox(user=real.user, uid=real.uid, gid=real.gid, home=argv[0])
    plant(agent)
    failed = 0
    for mode, name, text, problems in run_all(agent):
        print(f"=== {mode}: {name}")
        print(text, end="" if text.endswith("\n") else "\n")
        for problem in problems:
            print(f"!!! {problem}")
        failed += bool(problems)
    print(f"=== {failed} site(s) with problems, of {len(SITES) * len(MODES)}; output laid out at {COLUMNS} columns")
    return 1 if failed else 0


if __name__ == "__main__":
    import tests
    tests.live_program("tests.hostile_output")  # live, by hand: no CREWBOX_LIVE
    sys.exit(main(sys.argv[1:]))
