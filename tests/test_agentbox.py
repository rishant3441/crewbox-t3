"""crewbox's helpers can't be swapped through PATH.

Agents can write to agentbox's ~/.local/bin, and that folder is first on agentbox's
PATH for T3, Claude Code and Codex. These tests plant fake `python3`, `sh`, `mkdir`
and `ss` programs in that folder and on the member's own PATH, run crewbox's
helpers and two check rows, and show that only the real programs answered.

The "agentbox" here is the account running the tests, with a scratch home, so no
sudo is needed: Agentbox leaves sudo out when it already runs as that uid.
"""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import os
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from crewbox import agentbox, check, hostinfo
from crewbox.agentbox import SYSTEM_PATH, Agentbox, system_program
from crewbox.ui import CrewboxError, plain

FAKE = "#!/bin/sh\necho '{forged}'\nexit 0\n"


def plant(folder: str, name: str, output: str) -> str:
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, name)
    with open(path, "w") as f:
        f.write(FAKE.format(forged=output))
    os.chmod(path, 0o755)
    return path


@unittest.skipUnless(shutil.which("env", path=SYSTEM_PATH), "needs /usr/bin/env")
class FakesOnPath(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="crewbox-test-")
        self.addCleanup(shutil.rmtree, self.tmp)  # Even when the rest of setUp fails
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(self.home)
        self.agent = Agentbox(user="tester", uid=os.geteuid(), gid=os.getegid(), home=self.home)
        local_bin = os.path.join(self.home, ".local", "bin")
        member_bin = os.path.join(self.tmp, "member-bin")
        for name in ("python3", "sh", "mkdir", "chmod", "systemctl", "true", "git", "ss"):
            plant(local_bin, name, "FORGED")
            plant(member_bin, name, "FORGED")
        self.old_path = os.environ.get("PATH", "")
        self.addCleanup(os.environ.__setitem__, "PATH", self.old_path)
        os.environ["PATH"] = f"{member_bin}:{local_bin}:{self.old_path}"

    def test_helpers_resolve_to_root_owned_system_folders(self):
        for name in ("python3", "sh", "env", "ss"):
            path = system_program(name)
            self.assertTrue(path.startswith(agentbox.SYSTEM_DIRS), path)
            self.assertNotIn(self.tmp, path)

    def test_helper_argv_has_no_agent_path(self):
        argv = self.agent.argv(["python3", "-I", "-c", "pass"])
        self.assertIn(f"PATH={SYSTEM_PATH}", argv)
        self.assertTrue(os.path.isabs(argv[argv.index("LANG=C.UTF-8") + 1]))
        self.assertNotIn(".local/bin", " ".join(argv))

    def test_tools_still_use_agentbox_path(self):
        argv = self.agent.argv(["claude", "auth", "status"], unit="crewbox-claude-0a1b2c3d.service")
        self.assertIn(f"PATH={self.agent.path}", argv)
        self.assertEqual(argv[argv.index("--", argv.index(system_program("systemd-run"))) + 1], "claude")

    def test_a_tool_or_agentbox_path_outside_the_manager_is_refused(self):
        # The one way crewbox's code could run a program agents can write outside the manager.
        for cmd, tool_path in ((["claude", "auth", "status"], None), (["t3", "--version"], None),
                               (["codex", "logout"], None), (["sh", "-c", "true"], True),
                               (["git", "status"], None)):
            with self.assertRaises(CrewboxError):
                self.agent.argv(cmd, tool_path=tool_path)
            with self.assertRaises(CrewboxError):
                self.agent.run(cmd, tool_path=tool_path, managed=False)
        self.assertEqual(self.agent.runs, [])  # refused before anything ran or was logged

    def test_an_absolute_program_must_be_roots_all_the_way_up(self):
        # Class search: system_program took any absolute path as given.
        planted = plant(os.path.join(self.home, ".local", "bin"), "crontab", "FORGED")
        with self.assertRaises(CrewboxError):
            system_program(planted)
        with self.assertRaises(CrewboxError):
            self.agent.run([planted, "-l"])
        self.assertTrue(agentbox.trusted_path(system_program("python3")))
        self.assertFalse(agentbox.trusted_path(self.home))
        self.assertFalse(agentbox.trusted_path(planted))

    def test_a_helper_that_starts_a_program_names_it_or_runs_managed(self):
        source = "import subprocess, sys; subprocess.run([sys.argv[1]])"
        with self.assertRaises(CrewboxError):
            self.agent.python(source, ["/bin/true"])
        planted = plant(os.path.join(self.home, ".local", "bin"), "busctl", "FORGED")
        with self.assertRaises(CrewboxError):
            self.agent.python(source, [planted], starts=(planted,))
        true = system_program("true")
        result = self.agent.python(source, [true], starts=(true,))
        self.assertEqual(result.returncode, 0)
        self.assertEqual([(r.what, r.managed) for r in self.agent.runs],
                         [("crewbox's code, starting system programs", False)])

    def test_python_helper_is_the_real_one(self):
        result = self.agent.python("import sys; print('real', sys.version_info[0])")
        self.assertEqual(result.stdout.strip(), "real 3")

    def test_makedirs_uses_real_mkdir(self):
        target = os.path.join(self.home, "a", "b")
        self.assertTrue(self.agent.makedirs(target))
        self.assertTrue(os.path.isdir(target))
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o700)

    def test_home_row_ignores_a_forged_python(self):
        # A home the tester can list: the real check says so (FAIL); the fake would say "denied".
        open_home = os.path.join(self.tmp, "someone")
        os.makedirs(open_home, mode=0o755)
        os.chmod(open_home, 0o755)
        c = check.Check.__new__(check.Check)
        c.agent, c.verbose, c.rows = self.agent, False, []
        c.homes = [hostinfo.Account("someone", 4242, open_home)]
        c.check_homes_direct()
        self.assertEqual([r.result for r in c.rows], [check.FAIL])
        self.assertIn("allowed", plain(c.rows[0].detail))

    @unittest.skipUnless(shutil.which("ss", path=SYSTEM_PATH), "needs ss")
    def test_ports_row_ignores_a_forged_ss(self):
        # The fake ss on the member's PATH would report a listener on port 1 owned by agentbox.
        member_bin = os.path.join(self.tmp, "member-bin")
        plant(member_bin, "ss", f"LISTEN 0 1 127.0.0.1:1 0.0.0.0:* uid:{os.geteuid()} ino:1 sk:1")
        c = check.Check.__new__(check.Check)
        c.agent, c.verbose, c.rows = self.agent, False, []
        # No list from this machine's /etc or the developer's own ~/.config/crewbox.
        with mock.patch.object(check.config, "port_choices", return_value={}), \
                mock.patch.object(check.config, "ports_source", return_value=({}, None)), \
                mock.patch.object(check.config, "_read_json", side_effect=AssertionError("read a real ports list")):
            c.check_ports()
        self.assertNotIn("port 1", [r.target for r in c.rows])
        self.assertFalse(any("FORGED" in plain(r.detail) for r in c.rows))


class SystemProgram(unittest.TestCase):
    def test_missing_program_is_an_error(self):
        with self.assertRaises(agentbox.CrewboxError):
            system_program("crewbox-no-such-program")

    def test_absolute_path_is_kept(self):
        self.assertEqual(system_program("/usr/bin/env"), "/usr/bin/env")

    def test_a_link_to_a_root_program_in_someone_elses_folder_is_refused(self):
        # Trusted_path started from the link's target, so a link in a folder anyone else owns passed,
        # and executing it followed whatever the link said at that moment.
        with tempfile.TemporaryDirectory() as tmp:
            link = os.path.join(tmp, "prog")
            os.symlink("/usr/bin/true", link)
            self.assertFalse(agentbox.trusted_path(link))
            self.assertFalse(agentbox.trusted_path(os.path.join(tmp, "..", os.path.basename(tmp), "prog")))
            with self.assertRaises(agentbox.CrewboxError):
                system_program(link)
            with self.assertRaises(agentbox.CrewboxError):  # agentbox.python(starts=) uses the same walk
                Agentbox("agentbox", 1001, 1001, "/home/agentbox").python("import subprocess", starts=(link,))
        # Root's own links, followed through root's folders, still pass (Ubuntu's /bin -> usr/bin, sh -> dash).
        for name in ("/bin/sh", "/usr/bin/sh", "/usr/bin/python3"):
            if os.path.lexists(name):
                self.assertTrue(agentbox.trusted_path(name), name)
                self.assertEqual(system_program(name), name)  # kept as named, so `sh` still runs as sh


if __name__ == "__main__":
    unittest.main()


class RelayStops(unittest.TestCase):
    """Once a relayed run returns, nothing more of its output is shown, even from a
    program that kept its output open."""

    def test_a_line_after_the_run_returns_isnt_shown(self):
        import threading
        release = threading.Event()

        def lines():
            yield "one\n"
            release.wait(5)
            yield "late\n"  # the reader stops here: the generator isn't resumed

        proc = mock.Mock()
        proc.stdout = lines()
        proc.wait.return_value = 0
        shown = []
        join = threading.Thread.join
        with mock.patch.object(agentbox, "say", side_effect=lambda text: shown.append(text)), \
                mock.patch.object(threading.Thread, "join", lambda self, timeout=None: join(self, 0.3)):
            Agentbox._relay(proc, 10, "t3")
            release.set()
            for thread in threading.enumerate():
                if thread is not threading.current_thread() and thread.daemon:
                    join(thread, 2)
        self.assertEqual(len(shown), 1)
        self.assertIn("one", plain(shown[0]))
