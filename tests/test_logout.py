import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from crewbox import logout
from crewbox.ui import CrewboxError

HOME = "/home/agentbox"

SETTINGS = {
    "linkedEnvironmentsEnabled": True,
    "providerInstances": {
        "claudeAgent": {"driver": "claudeAgent", "environment": []},
        "claudeAgent_alex": {"driver": "claudeAgent", "displayName": "Claude (alex)", "enabled": True,
                             "config": {"homePath": f"{HOME}/.claude-alex"}},
        "codex_alex": {"driver": "codex", "displayName": "Codex (alex)", "enabled": True,
                       "config": {"setupMode": "existing", "homePath": f"{HOME}/.codex-alex"}},
        "claudeAgent_sam": {"driver": "claudeAgent", "displayName": "Claude (sam)",
                            "config": {"homePath": f"{HOME}/.claude-sam"}},
    },
}


def ids(targets):
    return sorted(t.id for t in targets)


class Targets(unittest.TestCase):
    def test_name_finds_both_providers(self):
        self.assertEqual(ids(logout.find_targets(SETTINGS, HOME, "alex")), ["claudeAgent_alex", "codex_alex"])
        self.assertEqual(ids(logout.find_targets(SETTINGS, HOME, "Alex")), ["claudeAgent_alex", "codex_alex"])
        self.assertEqual(ids(logout.find_targets(SETTINGS, HOME, "sam")), ["claudeAgent_sam"])

    def test_instance_id_works_too(self):
        self.assertEqual(ids(logout.find_targets(SETTINGS, HOME, "codex_alex")), ["codex_alex"])

    def test_unknown_name_is_nothing_to_remove(self):
        self.assertEqual(logout.find_targets(SETTINGS, HOME, "nobody"), [])

    def test_refuses_the_default_instances(self):
        for name in ("claudeAgent", "codex", "claude", "Claude", "CODEX", "claudeagent"):
            with self.subTest(name=name), self.assertRaises(CrewboxError) as caught:
                logout.find_targets(SETTINGS, HOME, name)
            self.assertIn("this host's own account", str(caught.exception))

    def test_refuses_the_defaults_when_settings_do_not_list_them(self):
        with self.assertRaises(CrewboxError):
            logout.find_targets({}, HOME, "codex")

    def test_refuses_an_empty_name(self):
        with self.assertRaises(CrewboxError):
            logout.find_targets(SETTINGS, HOME, "  ")

    def test_refuses_a_folder_crewbox_did_not_make(self):
        for home in (f"{HOME}/.claude", "/home/sam/.claude-alex", f"{HOME}/projects/.claude-alex",
                     f"{HOME}/.codex-alex", f"{HOME}/.claude-"):
            settings = {"providerInstances": {"claudeAgent_alex": {
                "driver": "claudeAgent", "config": {"homePath": home}}}}
            with self.subTest(home=home), self.assertRaises(CrewboxError) as caught:
                logout.find_targets(settings, HOME, "alex")
            self.assertIn("Nothing was removed", str(caught.exception))

    def test_refuses_an_instance_with_no_folder_of_its_own(self):
        settings = {"providerInstances": {"claudeAgent_alex": {"driver": "claudeAgent"}}}  # uses ~/.claude
        with self.assertRaises(CrewboxError):
            logout.find_targets(settings, HOME, "alex")

    def test_refuses_a_folder_another_instance_uses(self):
        settings = {"providerInstances": {
            "claudeAgent_alex": {"driver": "claudeAgent", "config": {"homePath": f"{HOME}/.claude-alex"}},
            "claudeAgent_alex2": {"driver": "claudeAgent", "config": {"homePath": f"{HOME}/.claude-alex"}},
        }}
        with self.assertRaises(CrewboxError) as caught:
            logout.find_targets(settings, HOME, "alex")
        self.assertIn("claudeAgent_alex2", str(caught.exception))

    def test_tilde_folders_count_as_agentbox_home(self):
        settings = {"providerInstances": {"codex_alex": {
            "driver": "codex", "config": {"homePath": "~/.codex-alex"}}}}
        self.assertEqual(ids(logout.find_targets(settings, HOME, "alex")), ["codex_alex"])


class Choose(unittest.TestCase):
    """`crewbox logout
    --choose` lists friends' accounts by number, so `check` and a retry point to it, not to `logout <name>`."""

    class Agent:
        home = HOME

    def choose(self, settings, answers, records=None):
        out = io.StringIO()
        with mock.patch.object(logout, "is_interactive", return_value=True), \
                mock.patch.object(logout.chatgptplan, "all_status", return_value=records or {}), \
                mock.patch("crewbox.ui.is_interactive", return_value=True), \
                mock.patch("builtins.input", side_effect=answers), contextlib.redirect_stdout(out):
            name = logout.choose(self.Agent(), settings)
        return name, out.getvalue()

    def test_friends_accounts_by_number(self):
        from crewbox.ui import Checked, checked
        records = {checked(logout.Theirs("codex_gone"), r".+"): {"present": True},
                   checked(logout.Theirs("codex_alex"), r".+"): {"present": True}}
        name, text = self.choose(SETTINGS, ["9", "x", "3"], records)
        self.assertEqual(name, "gone")
        self.assertIs(type(name), Checked)  # agentbox's (an id it may have written): never a word of crewbox's
        self.assertIn("1  the account named alex", text)
        self.assertIn("2  the account named sam", text)
        self.assertIn("3  the account named gone", text)
        self.assertNotIn("4  ", text)
        self.assertIn("Enter a number from 1 to 3", text)

    def test_only_names_logout_reaches(self):
        # An id an agent wrote that `--as` wouldn't make (`codex_Alex`, `a__b`, `x_`) can't be
        # removed by its name, so it isn't offered; nor is a typed superscript two a number.
        from crewbox.ui import checked
        settings = {"providerInstances": {
            "codex_Alex": {"driver": "codex", "config": {"homePath": f"{HOME}/.codex-Alex"}},
            "codex_a__b": {"driver": "codex", "config": {"homePath": f"{HOME}/.codex-a__b"}},
            "codex_x_": {"driver": "codex", "config": {"homePath": f"{HOME}/.codex-x_"}},
            "codex_bo_k": {"driver": "codex", "config": {"homePath": f"{HOME}/.codex-bo_k"}},
        }}
        records = {checked(logout.Theirs("codex_Gone"), r".+"): {"present": True}}
        name, text = self.choose(settings, ["\u00b2", "1"], records)
        self.assertEqual(name, "bo_k")
        self.assertNotIn("2  ", text)
        self.assertIn("Enter a number from 1 to 1", text)
        self.assertEqual(ids(logout.find_targets(settings, HOME, name)), ["codex_bo_k"])

    def test_no_friends_or_no_terminal(self):
        with self.assertRaises(CrewboxError):
            self.choose({"providerInstances": {"claudeAgent": {"driver": "claudeAgent"}}}, ["1"])
        with mock.patch.object(logout, "is_interactive", return_value=False), self.assertRaises(CrewboxError):
            logout.choose(self.Agent(), SETTINGS)

    def test_main_needs_a_name_or_choose(self):
        from argparse import Namespace
        with mock.patch.object(logout.Agentbox, "lookup"), self.assertRaises(CrewboxError) as caught:
            logout.main(Namespace(name=None, choose=False, yes=False, restart_now=False))
        self.assertIn("crewbox logout --choose", str(caught.exception))
        with mock.patch.object(logout.Agentbox, "lookup"), self.assertRaises(CrewboxError):
            logout.main(Namespace(name="alex", choose=True, yes=False, restart_now=False))

    def test_a_chosen_name_stays_agentboxs_in_what_follows(self):
        # its own review after step R: an id or a leftover folder made from a name `--choose` took from
        # agentbox's data is shown as agentbox's, not as crewbox's words; a typed name stays the member's own.
        from crewbox.ui import Checked, checked
        name = checked(logout.Theirs("fix_it"), r"[a-z0-9_]+")
        for path, want in zip(logout.leftover_folders(HOME, name), (f"{HOME}/.claude-fix_it", f"{HOME}/.codex-fix_it")):
            self.assertIs(type(path), Checked, path)
            # Its raw text is the path itself, for the system (an earlier test checked only the type
            # and the display form, and `path_join` had given the marked form as the path's text) ...
            self.assertEqual(str.__str__(path), want)
            # ... and on the screen it is agentbox's, in its marked form.
            self.assertTrue(f"{path}".startswith("\x0eagentbox\x1f"), repr(f"{path}"))
        self.assertIs(type(logout.t3settings.instance_id_for("codex", name)), Checked)
        self.assertEqual(logout.t3settings.instance_id_for("codex", name), "codex_fix_it")
        self.assertIs(type(logout.leftover_folders(HOME, "fix it")[0]), str)

    def test_a_retry_names_no_account(self):
        with mock.patch.object(logout.chatgptplan, "helper", return_value={"present": True, "deleted": False,
                                                                             "revoke_status": 500}), \
                contextlib.redirect_stdout(io.StringIO()):
            line = logout.revoke_plan(self.Agent(), "codex_alex")
        self.assertNotIn("logout alex", line)


@unittest.skipUnless(shutil.which("env", path="/usr/bin:/bin") and os.path.exists("/usr/bin/python3"),
                     "needs /usr/bin/env and /usr/bin/python3")
class ChooseLeftoverRealPaths(unittest.TestCase):
    """`crewbox logout --choose` for a name only a leftover ChatGPT plan token has,
    which is what `logout`'s own "`crewbox logout --choose` tries again" leads to once a revocation failed (the
    instance is gone by then). The leftover folders are built from the picked name (a Checked), and `path_join`
    gave their marked form as their text, so the look as agentbox stopped with "a bug in crewbox". Here crewbox's
    own helpers run for real, as this user, in the test's own home folder (`direct_argv`), after the real argument
    check (`agentbox._args`)."""

    def setUp(self):
        from crewbox.agentbox import Agentbox
        from tests.test_hostile_output import direct_argv
        self.home = tempfile.mkdtemp(prefix="crewbox-test-")
        self.addCleanup(shutil.rmtree, self.home, True)
        patcher = mock.patch.object(Agentbox, "argv", direct_argv)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.agent = Agentbox(user="tester", uid=os.geteuid(), gid=os.getegid(), home=self.home)
        self.folder = os.path.join(self.home, ".codex-zz")
        os.makedirs(self.folder, mode=0o700)
        with open(os.path.join(self.folder, "auth.json"), "w") as f:
            f.write("{}")
        self.calls = []

    def helper(self, revoked):
        def helper(agent, command, *args, **kwargs):
            self.calls.append((command, *args))
            return {"present": True, "deleted": revoked, "revoke_status": 200 if revoked else 500, "confirmed": True}
        return helper

    def test_the_retry_logout_points_to_removes_the_leftovers(self):
        from argparse import Namespace
        from crewbox import t3settings
        from crewbox.ui import Checked, their_data
        token = t3settings.checked_id(logout.Theirs("codex_zz"))
        out = io.StringIO()
        with mock.patch.object(logout.chatgptplan, "helper", self.helper(False)), contextlib.redirect_stdout(out):
            logout.revoke_plan(self.agent, token)  # the first try fails: the record stays
        self.assertIn("`crewbox logout --choose` tries again", out.getvalue())
        settings = their_data({"providerInstances": {"claudeAgent": {"driver": "claudeAgent"}}})  # codex_zz gone
        with mock.patch.object(logout.Agentbox, "lookup", return_value=self.agent), \
                mock.patch.object(logout.Agentbox, "require"), \
                mock.patch.object(logout.t3settings, "load", return_value=settings), \
                mock.patch.object(logout.chatgptplan, "all_status", return_value={token: {"present": True}}), \
                mock.patch.object(logout.chatgptplan, "helper", self.helper(True)), \
                mock.patch.object(logout, "is_interactive", return_value=True), \
                mock.patch("crewbox.ui.is_interactive", return_value=True), \
                mock.patch("builtins.input", side_effect=["1"]), contextlib.redirect_stdout(out):
            self.assertEqual(logout.main(Namespace(name=None, choose=True, yes=True, restart_now=False)), 0)
        self.assertNotIn("a bug in crewbox", out.getvalue())
        self.assertFalse(os.path.lexists(self.folder))  # found and deleted at its real path
        command, instance_id = self.calls[-1]
        self.assertEqual((command, str.__str__(instance_id)), ("revoke", "codex_zz"))
        self.assertIs(type(instance_id), Checked)  # still agentbox's on the screen


class Remove(unittest.TestCase):
    def test_removes_only_those_instances(self):
        new, changes = logout.remove_instances(SETTINGS, ["claudeAgent_alex", "codex_alex"])
        self.assertEqual(sorted(new["providerInstances"]), ["claudeAgent", "claudeAgent_sam"])
        self.assertTrue(new["linkedEnvironmentsEnabled"])
        self.assertEqual(len(changes), 2)
        self.assertIn("codex_alex", SETTINGS["providerInstances"], "input must not be mutated")

    def test_leftover_folders(self):
        self.assertEqual(logout.leftover_folders(HOME, "Alex K"),
                         [f"{HOME}/.claude-alex_k", f"{HOME}/.codex-alex_k"])


if __name__ == "__main__":
    unittest.main()


class DeleteFolder(unittest.TestCase):
    """The folder program, run here in-process so a file can vanish mid-delete."""

    def run_program(self, home, path):
        with mock.patch.object(sys, "argv", ["-c", home, path]), contextlib.redirect_stdout(io.StringIO()):
            try:
                exec(logout._DELETE_FOLDER, {"__name__": "__main__"})
            except SystemExit as stop:
                return stop.code
        return None

    def test_a_file_that_vanishes_meanwhile_counts_as_deleted(self):
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, True)
        folder = os.path.join(home, ".codex-s04itemp")
        os.makedirs(os.path.join(folder, "sqlite"))
        for name in ("queue_1.sqlite", "queue_1.sqlite-wal"):
            open(os.path.join(folder, "sqlite", name), "w").close()
        real_unlink = os.unlink

        def racing(name, *args, **kwargs):
            if str(name).endswith("-wal"):
                real_unlink(name, *args, **kwargs)  # Codex removed it first
                raise FileNotFoundError(2, "No such file or directory", name)
            return real_unlink(name, *args, **kwargs)
        with mock.patch.object(os, "unlink", racing):
            self.assertEqual(self.run_program(home, folder), 0)
        self.assertFalse(os.path.exists(folder))

    def test_other_errors_still_stop_it(self):
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, True)
        folder = os.path.join(home, ".codex-x")
        os.makedirs(folder)
        open(os.path.join(folder, "f"), "w").close()
        with mock.patch.object(os, "unlink", side_effect=PermissionError(13, "denied")):
            with self.assertRaises(PermissionError):
                self.run_program(home, folder)
