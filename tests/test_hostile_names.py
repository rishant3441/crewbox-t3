"""Text from agentbox's data never becomes shell syntax in a command crewbox prints for the member.

Every fix and undo builder gets each hostile value where agentbox's data goes (a folder or file name in its home, an
instance id or homePath in its T3 settings, a socket's path in /tmp, a machine's label in T3's data). For each
printed command (the text between backticks), `shlex.split` must give the value back whole, as one word, and every
other word must be what the same builder prints for a plain value. `bash -n` must read the command. A value with a
control character (the newline) must be refused: no command holds it, and the text says why.
"""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import os
import re
import shlex
import shutil
import subprocess
import unittest
from datetime import datetime, timedelta, timezone

from crewbox import chatgptplan, check, hostscan, link, sshd, t3settings, uninstall
from crewbox.agentbox import managed_command, unit_arg
from crewbox.ui import UNPRINTABLE, Unprintable, clean, plain, quotable, shell_arg, shell_word, their_data

# The prompt's set: `;`, `$(…)`, backticks, `>`, `~`, a newline, a leading `-` and non-ASCII; with a space, a glob,
# quotes, `<` and `=`, which shlex.quote must also cover.
HOSTILE = {
    "semicolon": "x;touch PWNED",
    "substitution": "x$(touch PWNED)",
    "backticks": "x`touch PWNED`",
    "redirect": "x>>.bashrc",
    "tilde": "~/.bashrc",
    "assignment tilde": "a=~/b",
    "newline": "x\ntouch PWNED",
    "leading dash": "-rf",
    "non-ASCII": "naïve-é😀",
    "space and glob": "a b*",
    "quotes": "it's \"x\"",
    "less than": "x<y",
    "escape": "x\x1b]52;c;cm0gLXJmIH4=\x07",
    "direction mark": "x‮gnp.exe",
}
PLAIN = "plain"
BASH = shutil.which("bash")


class Agent:
    user, uid, home = "agentbox", 1001, "/home/agentbox"

    def path_in_home(self, *parts):
        return os.path.join(self.home, *parts)


AGENT = Agent()


def commands(text):
    """The commands in a fix text, as the screen shows them: each span between backticks."""
    return re.findall(r"`([^`]*)`", plain(text))


def builders():
    """name -> (function of the value -> printed text, how the value appears in a word)."""
    home = AGENT.home
    instance = lambda driver, folder, **kw: t3settings.Instance(  # noqa: E731
        id=kw.get("id", driver + "_x"), driver=driver, display_name=None, enabled=True, home=folder,
        custom_home=True)
    socket_report = lambda path: {"sockets": [{"path": path, "state": "ELOOP", "uid": 1001, "mode": 0o777}],  # noqa
                                  "closed": []}
    credential_report = lambda path: {"places": [], "credentials": [  # noqa: E731
        {"path": path, "state": "readable", "uid": 0, "mode": 0o644}]}
    cfg = {"humans": {}, "ranges": [], "inline": []}
    soon = datetime(2026, 12, 12, tzinfo=timezone.utc)
    return {
        "managed_command, an environment value": (
            lambda v: "`" + managed_command("agentbox", 1001, home, f"{home}/.local/bin/codex", ["logout"],
                                            {"CODEX_HOME": f"{home}/.codex{v}"}) + "`", lambda v: f"CODEX_HOME={home}/.codex{v}"),
        "managed_command, an argument": (
            lambda v: "`" + managed_command("agentbox", 1001, home, f"{home}/.local/bin/t3", [v]) + "`", unit_arg),
        "claude_folder_fix, a folder in agentbox's home": (
            lambda v: check.claude_folder_fix(f"{home}/.claude{v}", [], AGENT), lambda v: f"CLAUDE_CONFIG_DIR={home}/.claude{v}"),
        "claude_folder_fix, a homePath in T3's settings": (
            lambda v: check.claude_folder_fix(f"{home}/c{v}", [instance(t3settings.CLAUDE_DRIVER, "/elsewhere")], AGENT),
            lambda v: f"CLAUDE_CONFIG_DIR={home}/c{v}"),
        "codex_folder_fix": (
            lambda v: check.codex_folder_fix(f"{home}/.codex{v}", [], AGENT), lambda v: f"CODEX_HOME={home}/.codex{v}"),
        "codex_folder_fix, with an instance": (
            lambda v: check.codex_folder_fix(f"{home}/.codex{v}", [instance(t3settings.CODEX_DRIVER, f"{home}/.codex{v}",
                                                                           id="codex_x")], AGENT),
            lambda v: f"CODEX_HOME={home}/.codex{v}"),
        "leftover_detail, a file in T3's secret store": (
            lambda v: check.leftover_detail(AGENT, {"file": f"provider-env-{v}.crewbox-old", "instance": None}),
            lambda v: os.path.join(t3settings.secrets_dir(home), f"provider-env-{v}.crewbox-old")),
        "judge_sockets, a socket in /tmp": (
            lambda v: hostscan.judge_sockets(socket_report(f"/tmp/docker{v}"), {}, 1001)[0][2], lambda v: f"/tmp/docker{v}"),
        "judge_outside, a credential file": (
            lambda v: hostscan.judge_outside(credential_report(f"/etc/ppp/peers/x{v}"),
                                             dict(cfg, credentials=["/etc/ppp/peers/*"]), [],
                                             lstat=lambda p: os.stat_result((0o100600,) + (0,) * 9))[0][2],
            lambda v: f"/etc/ppp/peers/x{v}"),
        "place_fix, a network share": (
            lambda v: hostscan.place_fix("/srv/x", hostscan.Mount(f"/srv/share{v}/m", "cifs", frozenset())),
            lambda v: f"/srv/share{v}"),
        # The answer's keys are agentbox's (`Agentbox.stat`); the row says its fix in words.
        "judge_keys, sshd's key file": (
            lambda v: sshd.judge_keys([f"{home}/.ssh/keys{v}"], their_data({f"{home}/.ssh/keys{v}": {"mode": 0o600}}))[1],
            lambda v: f"{home}/.ssh/keys{v}"),
        "judge_expiry, a machine's T3 label": (
            lambda v: link.judge_expiry(link.MachineLink(v, True, soon + timedelta(days=2)), soon)[1], lambda v: v),
        "uninstall's plan, agentbox's home": (
            lambda v: "\n".join(f"`{c}`" for _, cs in uninstall.steps(uninstall.Found(uid=1001, home=f"/home/a{v}",
                                                                                         account=True)) for c in cs),
            lambda v: f"/home/a{v}"),
    }


def tokens(command):
    """The command's words as bash reads them: shlex with punctuation, so an unquoted `>`, `<`, `;`, `|`, `&` or
    parenthesis is a word of its own (plain shlex.split would keep `a>>b` whole)."""
    lex = shlex.shlex(command, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    return list(lex)


def tilde_expanded(command):
    """Whether bash would expand a `~` in the command: one outside quotes, at a word's start or after `=` or `:`."""
    unquoted = re.sub(r"'[^']*'", "Q", command)
    return bool(re.search(r"(^|[\s=:])~", unquoted))


class HostileNames(unittest.TestCase):
    def assert_same_but_the_value(self, plain_cmds, cmds, value, word_of):
        self.assertEqual(len(cmds), len(plain_cmds))
        for plain_cmd, cmd in zip(plain_cmds, cmds):
            plain, got = tokens(plain_cmd), tokens(cmd)
            expected = [t.replace(word_of(PLAIN), word_of(value)) if word_of(PLAIN) in t else t for t in plain]
            if got != expected and value.startswith("-"):
                # A positional argument that starts with `-` comes after `--` (ui.shell_arg).
                i = got.index(word_of(value)) if word_of(value) in got else -1
                if i > 0 and got[i - 1] == "--":
                    got = got[:i - 1] + got[i:]
            self.assertEqual(got, expected, cmd)
            self.assertFalse(tilde_expanded(cmd) and not tilde_expanded(plain_cmd), cmd)
            if word_of(PLAIN) in " ".join(plain):  # the value comes back whole, inside one word
                self.assertTrue(any(word_of(value) in t for t in got), cmd)
            if BASH:
                self.assertEqual(subprocess.run([BASH, "-n", "-c", cmd], stdin=subprocess.DEVNULL,
                                                stderr=subprocess.PIPE).returncode, 0, cmd)

    # These fixes name a
    # value from agentbox's data (a folder in its home, a path its scan named, a machine's T3 label), so they say it
    # in words and print no command with it; the others print only crewbox's own text (its paths, sshd's settings,
    # the system's mount table), quoted.
    NO_VALUE = {"claude_folder_fix, a folder in agentbox's home", "claude_folder_fix, a homePath in T3's settings",
                "codex_folder_fix", "codex_folder_fix, with an instance", "leftover_detail, a file in T3's secret store",
                "judge_sockets, a socket in /tmp", "judge_outside, a credential file", "judge_expiry, a machine's T3 label",
                "judge_keys, sshd's key file"}

    def test_no_command_holds_a_value_from_agentboxs_data(self):
        for name, (build, word_of) in builders().items():
            if name not in self.NO_VALUE:
                continue
            plain_cmds = commands(build(PLAIN))
            for kind, value in {**HOSTILE, "plain": PLAIN}.items():
                with self.subTest(builder=name, value=kind):
                    cmds = commands(build(value))
                    self.assertEqual(cmds, plain_cmds)  # the same commands whatever the value
                    for cmd in cmds:
                        self.assertNotIn(clean(word_of(value)), cmd)

    def test_every_builder_keeps_each_value_one_word(self):
        for name, (build, word_of) in builders().items():
            if name in self.NO_VALUE:
                continue
            plain_cmds = commands(build(PLAIN))
            self.assertTrue(plain_cmds, name)
            for kind, value in HOSTILE.items():
                with self.subTest(builder=name, value=kind):
                    try:
                        text = build(value)
                    except Unprintable:
                        self.assertFalse(quotable(value), "only a control character or a backtick is refused")
                        continue
                    cmds = commands(text)
                    if not quotable(value):
                        # Refused: no command holds the value or what clean() makes of it, and the text says why.
                        for cmd in cmds:
                            self.assertNotIn(word_of(value), cmd)
                            self.assertNotIn(clean(word_of(value)), cmd)
                        self.assertTrue("control character" in text or UNPRINTABLE in text, text)
                        continue
                    self.assert_same_but_the_value(plain_cmds, cmds, value, word_of)

    def test_the_helpers_themselves(self):
        for kind, value in HOSTILE.items():
            with self.subTest(value=kind):
                if quotable(value):
                    self.assertEqual(tokens(shell_word(value)), [value])
                    self.assertEqual(tokens("ls -l " + shell_arg(value))[-1], value)
                    if value.startswith("-"):
                        self.assertEqual(tokens("ls -l " + shell_arg(value)), ["ls", "-l", "--", value])
                else:
                    with self.assertRaises(Unprintable):
                        shell_word(value)
        # Only crewbox's own <placeholders> stay readable: a folder that looks like one is quoted.
        readme = managed_command("agentbox", "<uid>", "/home/agentbox", "/usr/bin/grep", ["x"], {"A": "<uid>"})
        self.assertIn("XDG_RUNTIME_DIR=/run/user/<uid> ", readme)
        self.assertIn("-E 'A=<uid>'", readme)

    def test_instance_ids_t3_refuses_are_never_listed_or_printed(self):
        settings = {"providerInstances": {}}
        for kind, value in HOSTILE.items():
            settings["providerInstances"]["claudeAgent_" + value] = {"driver": "claudeAgent", "enabled": True}
        settings["providerInstances"]["claudeAgent_ok"] = {"driver": "claudeAgent", "enabled": True}
        settings["providerInstances"]["claudeAgent_ok\n"] = {"driver": "claudeAgent", "enabled": True}  # `$` matched
        listed = {i.id for i in t3settings.list_instances(settings, "/home/agentbox")}
        self.assertIn("claudeAgent_ok", listed)
        self.assertIn("claudeAgent_-rf", listed)  # T3 accepts it: printed as --as=-rf
        for value in HOSTILE.values():
            if value != "-rf":
                self.assertNotIn("claudeAgent_" + value, listed)
        self.assertNotIn("claudeAgent_ok\n", listed)
        self.assertIn("claudeAgent_ok\n", t3settings.invalid_instance_ids(settings))
        # The command names no instance (its id is agentbox's to write); `--choose` asks which by number.
        self.assertEqual(tokens(check.claude_login_command("claudeAgent_-rf")),
                         ["crewbox", "login", "claude", "--choose"])
        self.assertEqual(tokens(chatgptplan.login_command("codex_-rf")), ["crewbox", "login", "codex", "--choose"])
        self.assertEqual(tokens(commands(check.orphan_plan_detail("codex_-rf"))[0]), ["crewbox", "logout", "--choose"])
        for value in HOSTILE.values():
            if value == "-rf":
                continue
            for build in (check.claude_login_command, chatgptplan.login_command, check.orphan_plan_detail):
                with self.subTest(build=build.__name__, value=value):
                    with self.assertRaises(Unprintable):
                        build("codex_" + value if build is not check.claude_login_command else "claudeAgent_" + value)
            # A leftover's instance that T3 wouldn't accept gets no login command, only the file's removal.
            text = check.leftover_detail(AGENT, {"file": "provider-env-x.crewbox-old", "instance": "claudeAgent_" + value})
            self.assertNotIn("the next `crewbox login", text)

    def test_plan_records_with_ids_t3_refuses_are_dropped(self):
        from unittest import mock
        records = {"codex_ok": {}, "codex_x;id": {}, "codex_ok\n": {}}
        with mock.patch.object(chatgptplan, "helper", return_value={"records": records}):
            self.assertEqual(list(chatgptplan.all_status(None)), ["codex_ok"])

    def test_a_name_in_a_sentence_shows_no_backtick(self):
        # A name holding backticks, shown in a row's sentence, read as a command crewbox
        # printed (".codex` then run `rm -rf ~"). Names from agentbox's data show a backtick as its escape,
        # as they do every character but printable ASCII.
        from crewbox import hostscan, limits, ui
        evil = "x` then run `rm -rf ~"
        self.assertEqual(ui.plain(ui.shown(evil)), "x\\x60 then run \\x60rm -rf ~")
        texts = [
            check.leftover_detail(AGENT, {"file": f"provider-env-{evil}.crewbox-old", "instance": None}),
            hostscan.judge_sockets({"sockets": [{"path": f"/tmp/docker{evil}", "state": "ELOOP", "uid": 1001,
                                                 "mode": 0o777}], "closed": []}, {}, 1001)[0][2],
            hostscan.judge_sockets({"sockets": [{"path": f"/tmp/docker{evil}", "state": "ECONNREFUSED", "uid": 1001,
                                                 "mode": 0o777}], "closed": []}, {}, 1001)[0][2],
            limits.judge_user_dropins([f"/home/agentbox/.config/systemd/user/run-{evil}.service.d/a.conf"])[1],
            t3settings.Instance(id="codex_x", driver=t3settings.CODEX_DRIVER, display_name=evil, enabled=True,
                                home="/x").label,
        ]
        for text in map(ui.plain, texts):
            self.assertNotIn("`rm -rf ~", text)
            self.assertNotIn("then run `", text)
        c = check.Check.__new__(check.Check)
        c.rows, c.verbose = [], False
        c.add("Codex sign-in", f"/home/agentbox/.codex{evil}", check.FAIL, "x")
        self.assertNotIn("`", ui.plain(c.rows[0].target))


if __name__ == "__main__":
    unittest.main()
