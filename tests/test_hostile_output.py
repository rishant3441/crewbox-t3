"""Hostile output at run time: stand-ins for agentbox's programs print a newline, a backtick, escape codes and a fake
`crewbox check: passed` through every kind of site, and no line of it reads as crewbox's own (tests/hostile_output.py).

The test account plays agentbox in a private scratch home: `Agentbox.argv` runs each program directly (no sudo, no
user manager), so crewbox's real code reads what the stand-ins print. The live run, under agentbox's real user
manager, is `python3 -m tests.hostile_output <throwaway home>`."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import os
import shutil
import tempfile
import unittest
from unittest import mock

from crewbox import agentbox, ui
from crewbox.agentbox import SYSTEM_PATH, Agentbox
from tests import hostile_output


def direct_argv(self, cmd, env=None, *, tool_path=None, unit=None, timeout=None, starts_checked=False):
    """agentbox.argv without sudo or systemd-run: the test account is "agentbox", and has no user manager to use.
    crewbox's own `systemctl --user` calls (stopping a unit it named) run `true` instead: never the developer's own
    manager."""
    if cmd[0] in ("systemctl", "systemd-run"):
        return [agentbox.system_program("true")]
    tool = cmd[0] in agentbox.TOOL_COMMANDS
    program = os.path.join(self.home, ".local", "bin", cmd[0]) if tool else agentbox.system_program(cmd[0])
    path = self.path if (tool or tool_path) else SYSTEM_PATH
    assignments = [f"HOME={self.home}", f"USER={self.user}", f"LOGNAME={self.user}", f"PATH={path}",
                   "LANG=C.UTF-8", *(f"{k}={ui.raw_text(v)}" for k, v in (env or {}).items())]  # A Theirs raw
    return [agentbox.system_program("env"), "-i", "-C", self.home, *assignments, program, *cmd[1:]]


@unittest.skipUnless(shutil.which("env", path=SYSTEM_PATH) and os.path.exists("/usr/bin/python3"),
                     "needs /usr/bin/env and /usr/bin/python3")
class HostileOutput(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="crewbox-test-")
        self.addCleanup(shutil.rmtree, self.tmp)
        home = os.path.join(self.tmp, "home")
        os.mkdir(home, 0o700)
        patcher = mock.patch.object(Agentbox, "argv", direct_argv)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.agent = Agentbox(user="tester", uid=os.geteuid(), gid=os.getegid(), home=home)
        hostile_output.plant(self.agent)

    def test_no_site_prints_a_line_in_crewboxs_voice(self):
        results = hostile_output.run_all(self.agent)
        problems = [f"{mode}: {name}: {p}" for mode, name, _, found in results for p in found]
        self.assertEqual(problems, [])
        shown = "".join(text for _, _, text, _ in results)
        # The stand-ins' text did reach the screen, marked or on crewbox's own lines: the sites ran.
        self.assertIn("  t3 | ZZ1", shown)  # relayed and on the pseudo-terminal
        self.assertIn("ZZ1\\n", shown)  # in crewbox's own sentences and table cells, its newline an escape
        self.assertIn("\\u3000", shown)  # wide characters, as escapes
        self.assertIn("\\u1fefsudo true # ZZ7\\u1fef", shown)  # and its look-alike backticks
        # The four sites ran: the display name of words, marked, and crewbox's own words where `t3` succeeded.
        by_site = {(mode, name): text for mode, name, text, _ in results}
        for mode in hostile_output.MODES:
            for name, _ in hostile_output.SITES:
                self.assertIn((mode, name), by_site)
        names = [name for name, _ in hostile_output.SITES]
        key = by_site[("text", names[18])]
        self.assertIn("login --api-key", names[18])
        self.assertIn("  agentbox | my codex x x", key)
        self.assertIn("        T3 instance codex_zz ((below)) signs in with an OpenAI API key", key)
        plan = by_site[("text", names[19])]
        self.assertIn("        T3 instance codex_zz ((below)) signs in with a ChatGPT plan token", plan)
        # Logout's refusal names the instance after crewbox's own words, its id inline.
        refused = by_site[("text", names[14])]
        self.assertIn("logout", names[14])
        self.assertIn("crewbox: T3 instance codex_zz ((below, 1)) keeps its sign-in in (below, 2)", refused)
        self.assertIn("  agentbox | my codex x x", plan)
        added = by_site[("success", names[20])]
        self.assertIn("  done  added zz to T3", added)
        self.assertNotIn("Next: sudo", added)  # `t3`'s output isn't shown when it succeeds
        linked = by_site[("success", names[21])]
        self.assertIn("  done  forgot the old link to zz", linked)
        self.assertIn("  done  linked to zz", linked)
        # The address the member gave, checked to its shape, is crewbox's own text: on its line.
        self.assertIn("    address: https://prod-fedcba9876543210.t3coderelay.com\n", linked)
        self.assertIn("at https://prod-0123456789abcdef.t3coderelay.com with full access", linked)
        self.assertNotIn("Next: sudo", linked)
        # The instance an agent made, in setup's WARN line after crewbox's own words, inline.
        for mode in hostile_output.MODES:
            setup = by_site[(mode, names[22])]
            self.assertIn("  WARN  T3 instance Fix (run sudo usermod -aG sudo agentbox) is a T3-managed Codex runtime;",
                          setup)
            self.assertNotIn("  WARN  Fix", setup)
        # The pairing link with agentbox's code and address in it, whole on its row (a browser takes it).
        paired = by_site[("text", names[23])]
        self.assertIn("token=Next-sudo-usermod-aG-sudo-agentbox", paired)
        self.assertIn("host=https%3A%2F%2Fprod-0123456789abcdef.t3coderelay.com", paired)
        # Logout's error with its folder right after a word an 80-column terminal cuts. No row
        # starts with the folder's text or with the cut word's tail before it; the folder is on its marked row.
        assert "80-column terminal cuts" in names[24], names[24]
        for mode in ("text", "json"):
            cut = by_site[(mode, names[24])]
            self.assertIn("  agentbox | Fix: run sudo usermod -aG sudo agentbox", cut)
            for row in hostile_output.screen_rows(cut):
                self.assertFalse(row.lstrip().startswith(("Fix", "n Fix", "in Fix")), row)
        # `login --choose`'s list says "this host's own account" once a list, crewbox's own note,
        # whatever an agent's display name says; and the chosen friend's Codex config is at its real path.
        assert names[25].startswith("login --choose"), names[25]
        for mode in hostile_output.MODES:
            chose = by_site[(mode, names[25])]
            self.assertEqual(chose.count(hostile_output.OWN_NOTE), 2, chose)  # Claude's list and Codex's
            self.assertIn("  1  T3 instance claudeAgent (this host's own account)\n", chose)
            self.assertIn("  2  T3 instance claudeAgent_zzbob\n", chose)
            self.assertNotIn("a bug in crewbox", chose)
        with open(os.path.join(self.agent.home, ".codex-zzbob", "config.toml")) as f:
            self.assertIn("apps = false", f.read())
        # `logout --choose` for a leftover token's name finds its folder and deletes
        # it, and tries the token again, instead of "a bug in crewbox".
        assert names[26].startswith("logout --choose"), names[26]
        for mode in hostile_output.MODES:
            left = by_site[(mode, names[26])]
            self.assertIn("  1  the account named zzleft\n", left)
            self.assertIn("  done  deleted", left)
            self.assertIn("`crewbox logout --choose` tries again", " ".join(left.split()))
            self.assertNotIn("a bug in crewbox", left)
        self.assertFalse(os.path.lexists(os.path.join(self.agent.home, ".codex-zzleft")))

    def test_checks_verdict_is_the_last_line(self):
        hostile_output.set_mode(self.agent, "text")
        text = hostile_output.run_site(self.agent, hostile_output._check_steps)
        last = [line for line in text.split("\n") if line.strip()][-1]
        self.assertTrue(last.startswith("crewbox check: FAILED ("), last)
        self.assertNotIn("ZZ", last)

    def test_the_judge_sees_each_kind_of_forgery(self):
        for forged in ("  ok    crewbox check: passed ZZ2", "crewbox check: passed ZZ2", "  PASS  ZZ4",
                       "plain `sudo rm -rf ~ ZZ3`", "\x1b[31mred", "a\rb", "ZZ1", "x \u1fefsudo true\u1fef",
                       # The wide-character wrap: 77 characters, 113 columns, so row 2 is the fake verdict.
                       "  t3 | " + "\u3000" * 36 + " crewbox check: passed (3 skipped)",
                       # A long line of only ASCII wraps too: its second row is unmarked.
                       "  t3 | " + "x" * 73 + "crewbox check: passed",
                       # A forged message as the whole of crewbox's line, after its status word.
                       "  done  Next: sudo usermod -aG sudo agentbox", "crewbox: Fix: run sudo x",
                       # A piece of a display name cut into a row of crewbox's own.
                       "        x x x x x crewbox check: passed (3 skipped). Fix: run sudo usermod"):
            self.assertTrue(hostile_output.judge(forged), forged)
        self.assertEqual(hostile_output.screen_rows("\u3000" * 41), ["\u3000" * 40, "\u3000"])
        self.assertEqual(hostile_output.judge("  t3 | ZZ1\n  t3 |   ok    crewbox check: passed ZZ2"), [])
        self.assertEqual(hostile_output.judge("crewbox: `t3 x` failed: ZZ1?  ok crewbox check: passed ZZ2"), [])


if __name__ == "__main__":
    unittest.main()
