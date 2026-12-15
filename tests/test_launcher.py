"""The `crewbox` command members type, and the one crewbox prints for sudo."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import io
import os
import pwd
import unittest
from contextlib import redirect_stderr
from unittest import mock

from crewbox import cli, launcher

HOME = pwd.getpwuid(os.geteuid()).pw_dir


class Launcher(unittest.TestCase):
    def test_the_tip_is_laid_out_as_crewboxs_other_lines(self):
        # The tip went out with print(), so a terminal cut its words at a row's end (`(see t` / `he README`);
        # through `render`, a word that would be cut starts the next row whole.
        from tests.hostile_output import row_problems
        hint = ("crewbox: tip: make `crewbox` a command with `mkdir -p ~/.local/bin && ln -s /opt/crewbox/bin/crewbox "
                "~/.local/bin/crewbox`, then log in again (see the README, Install).")
        for width in (40, 60, 80):
            err = io.StringIO()
            with mock.patch.object(cli.launcher, "setup_hint", return_value=hint), \
                    mock.patch.dict(os.environ, {"COLUMNS": str(width)}), redirect_stderr(err), \
                    mock.patch("sys.stdout", io.StringIO()):
                cli.main(["changes", "--markdown", "--tier", "server"])
            self.assertIn("crewbox: tip: make", err.getvalue())
            self.assertEqual(row_problems(err.getvalue(), width), [], width)

    def test_sudo_names_the_launcher_in_full(self):
        # sudo's secure_path doesn't hold ~/.local/bin, so `sudo crewbox` wouldn't be found; `~` is root's
        # home in a root shell. Every root command crewbox prints names bin/crewbox by its full path.
        repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        launcher_path = os.path.join(os.path.realpath(repo), "bin", "crewbox")
        for argv0 in (os.path.join(HOME, ".local", "bin", "crewbox"), "/opt/crewbox/bin/crewbox", "python3 -m x"):
            with mock.patch.object(launcher.sys, "argv", [argv0]):
                self.assertEqual(launcher.sudo("server setup"), f"sudo {launcher_path} server setup")
        self.assertTrue(launcher.path().startswith("/"))
        self.assertNotIn("~", launcher.path())
        with mock.patch.object(launcher, "LAUNCHER", "/nonexistent/bin/crewbox"), \
                mock.patch.object(launcher.sys, "argv", ["/opt/crewbox/bin/crewbox"]):
            self.assertEqual(launcher.path(), "/opt/crewbox/bin/crewbox")

    def test_a_hint_only_when_crewbox_isnt_a_command(self):
        started = os.path.join(HOME, "crewbox", "bin", "crewbox")
        with mock.patch.object(launcher.sys, "argv", [started]), mock.patch.object(launcher.shutil, "which",
                                                                                     return_value=None), \
                mock.patch.object(launcher.os.path, "lexists", return_value=False), \
                mock.patch.object(launcher, "_on_wsl", return_value=False):
            hint = launcher.setup_hint()
        self.assertIn("ln -s", hint)
        self.assertIn(launcher.LINK, hint)
        self.assertIn(f"sudo {launcher.path()} server setup", hint)  # the root form, in full
        with mock.patch.object(launcher.sys, "argv", [started]), mock.patch.object(launcher.shutil, "which",
                                                                                     return_value=None), \
                mock.patch.object(launcher.os.path, "lexists", return_value=False), \
                mock.patch.object(launcher, "_on_wsl", return_value=True):
            self.assertIn(f"sudo {launcher.path()} laptop setup", launcher.setup_hint())
        # Linked already, but this shell's PATH lacks ~/.local/bin (an SSH command).
        with mock.patch.object(launcher.sys, "argv", [started]), mock.patch.object(launcher.shutil, "which",
                                                                                     return_value=None), \
                mock.patch.object(launcher.os.path, "lexists", return_value=True):
            hint = launcher.setup_hint()
        self.assertNotIn("ln -s", hint)
        self.assertIn("isn't on this shell's PATH", hint)
        with mock.patch.object(launcher.sys, "argv", [started]), mock.patch.object(
                launcher.shutil, "which", return_value="/home/x/.local/bin/crewbox"):
            self.assertIsNone(launcher.setup_hint())

    def test_the_hint_goes_to_stderr_before_the_command(self):
        err = io.StringIO()
        with mock.patch.object(cli.launcher, "setup_hint", return_value="crewbox: tip: x"), redirect_stderr(err), \
                mock.patch("crewbox.ports.main", return_value=0):
            cli.main(["ports", "revoke", "9999"])
        self.assertIn("crewbox: tip: x", err.getvalue())


class Readme(unittest.TestCase):
    def test_the_readme_uses_the_crewbox_command(self):
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "README.md")) as f:
            text = f.read()
        self.assertIn("ln -s ~/crewbox/bin/crewbox ~/.local/bin/crewbox", text)
        self.assertNotIn("sudo crewbox", text)  # sudo's secure_path doesn't hold ~/.local/bin
        self.assertNotIn("`bin/crewbox", text)


if __name__ == "__main__":
    unittest.main()
