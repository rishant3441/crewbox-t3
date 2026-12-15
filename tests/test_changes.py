"""`crewbox changes`: every change crewbox makes, from the same code that makes them,
in the README for each tier, and undone by uninstall in the same order."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import argparse
import contextlib
import io
import os
import unittest
from unittest import mock

from crewbox import changes, cli, firewall, hidepid, jobs, limits, uninstall, wsl

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def context(tier, **kw):
    base = dict(tier=tier, uid=1001, member="alex", member_gid=1000, homes=["/home/alex", "/home/agentbox"],
                profile="/mnt/c/Users/alex", live=False)
    base.update(kw)
    return changes.Context(**base)


class Registry(unittest.TestCase):
    def test_the_command_exists(self):
        self.assertEqual(cli.COMMANDS[("changes",)], "changes")
        args = cli.build_parser().parse_args(["changes", "--tier", "laptop", "--markdown"])
        self.assertEqual((args.tier, args.markdown), ("laptop", True))
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            cli.build_parser().parse_args(["changes", "--tier", "desktop"])

    def test_every_row_says_what_where_notice_check_and_undo(self):
        for tier in changes.TIERS:
            rows = changes.registry(context(tier))
            self.assertEqual(len({c.key for c in rows}), len(rows))
            for c in rows:
                with self.subTest(tier=tier, key=c.key):
                    self.assertTrue(c.what and c.where and c.notice and c.check and c.undo)
                    self.assertIn(tier, c.tiers)
                    if c.kept:
                        self.assertTrue(c.note.startswith("kept on uninstall"), c.note)

    def test_laptop_only_rows(self):
        server = {c.key for c in changes.registry(context("server"))}
        laptop = {c.key for c in changes.registry(context("laptop"))}
        self.assertEqual(laptop - server, {"crewbox-ps", "wsl-lock", "wslconfig", "wsl-conf"})
        self.assertEqual(server - laptop, set())

    def test_uninstall_undoes_every_row_but_the_kept_ones_in_this_order(self):
        steps = [key for keys, _ in uninstall.STEPS for key in keys]
        for tier in changes.TIERS:
            rows = changes.registry(context(tier))
            undone = [c.key for c in rows if not c.kept]
            self.assertEqual(undone, [k for k in steps if k in undone], tier)
            self.assertEqual([c.kept for c in rows], sorted(c.kept for c in rows))  # the kept ones last
        self.assertEqual(set(steps), {c.key for t in changes.TIERS for c in changes.registry(context(t))
                                      if not c.kept})

    def test_paths_come_from_the_modules_that_write_them(self):
        for tier in changes.TIERS:
            on_wsl = tier == "laptop"
            where = " ".join(w for c in changes.registry(context(tier)) for w in c.where)
            undo = " ".join(u for c in changes.registry(context(tier)) for u in c.undo)
            files = [*firewall.wanted_files(1001, [], on_wsl), *limits.wanted_files(1001, on_wsl),
                     firewall.PUBLIC_STATE, jobs.CRON_DENY, jobs.AT_DENY, hidepid.DBUS_POLICY]
            if on_wsl:
                files += [*wsl.wanted_files(1000, 1001), *(hidepid.dropin_path(u) for u in hidepid.EXEMPT_SERVICES)]
            for path in files:
                with self.subTest(tier=tier, path=path):
                    self.assertIn(path, where)
            for unit in firewall.unit_names(on_wsl):
                self.assertIn(unit, undo)

    def test_the_readme_tables_are_generated(self):
        with open(os.path.join(ROOT, "README.md")) as f:
            readme = f.read()
        self.assertEqual(changes.update_readme(readme), readme,
                         "README.md's tables are stale: run `python3 -m crewbox.changes README.md`")
        self.assertIn("## What crewbox changes on your machine", readme)
        self.assertIn("`crewbox changes`", readme)

    def test_markdown_keeps_placeholders_visible(self):
        table = changes.markdown(changes.Context("laptop"))
        self.assertIn("root:&lt;your group&gt;", table)  # outside code: escaped
        self.assertIn("`<your home>`", table)  # inside code: as is
        self.assertNotIn("<your group>,", table.replace("`", "\n").split("\n")[0])
        for line in table.splitlines()[2:]:
            # five cells; a pipe escaped inside a code span (\\|) isn't one of the table's
            self.assertEqual(line.replace("\\|", "").count(" | "), 4, line[:80])

    def test_markdown_prints_the_readme_block_line_by_line(self):
        # It printed one line, its newlines as `?`.
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.dict(os.environ, {"COLUMNS": "80"}):
            changes.main(argparse.Namespace(tier="server", markdown=True))
        self.assertEqual(out.getvalue(), changes.readme_block("server") + "\n")

    def test_shown_in_a_terminal(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            changes.main(argparse.Namespace(tier="server", markdown=False))
        text = out.getvalue()
        self.assertIn("What crewbox changes on this machine (server tier)", text)
        self.assertIn("(kept on uninstall)", text)
        self.assertNotIn("[in place]", text)  # a tier asked for by name isn't this machine
        self.assertIn("server uninstall", text)

    def test_this_machine_says_whats_in_place(self):
        states = {}
        rows = changes.registry(context("server", live=True))
        # Nothing of crewbox's on this "machine": a real one may have it all (a test server did).
        with mock.patch.object(changes, "_run", return_value=""), \
                mock.patch.object(changes.os.path, "exists", return_value=False), \
                mock.patch.object(changes, "rootfile_text", return_value=None):
            for c in rows:
                states[c.key] = c.state()
        self.assertEqual(states["limits"], changes.NOT_IN_PLACE)
        self.assertTrue(all(isinstance(s, str) and s for s in states.values()))

    def test_summary(self):
        self.assertEqual(changes._summary({"a": True, "b": True}), changes.IN_PLACE)
        self.assertEqual(changes._summary({"a": False}), changes.NOT_IN_PLACE)
        self.assertEqual(changes._summary({"a": True, "b": False}), "partly: no b")


if __name__ == "__main__":
    unittest.main()
