"""agentbox may not schedule cron or at jobs, and uninstall takes its line out again."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import contextlib
import io
import os
import pwd
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from crewbox import jobs
from crewbox.ui import CrewboxError


class Jobs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = self.tmp.name
        self.paths = {name: os.path.join(t, name) for name in ("cron.deny", "cron.allow", "at.deny", "at.allow")}
        os.makedirs(os.path.join(t, "crontabs"))
        os.makedirs(os.path.join(t, "atjobs"))
        self.at_installed = True
        self.calls = []
        for p in (mock.patch.object(jobs, "CRON_DENY", self.paths["cron.deny"]),
                  mock.patch.object(jobs, "CRON_ALLOW", self.paths["cron.allow"]),
                  mock.patch.object(jobs, "AT_DENY", self.paths["at.deny"]),
                  mock.patch.object(jobs, "AT_ALLOW", self.paths["at.allow"]),
                  mock.patch.object(jobs, "TOOLS", (("cron", self.paths["cron.deny"], self.paths["cron.allow"]),
                                                    ("at", self.paths["at.deny"], self.paths["at.allow"]))),
                  mock.patch.object(jobs, "CRONTABS", os.path.join(t, "crontabs")),
                  mock.patch.object(jobs, "AT_SPOOL", os.path.join(t, "atjobs")),
                  mock.patch.object(jobs, "installed", side_effect=lambda tool: tool == "cron" or self.at_installed),
                  mock.patch.object(jobs.pwd, "getpwnam", return_value=pwd.struct_passwd(
                      ("agentbox", "x", os.getuid(), os.getgid(), "", "/home/agentbox", "/bin/bash"))),
                  mock.patch.object(jobs, "_system", side_effect=self.system),
                  mock.patch("os.chown"),
                  mock.patch("crewbox.rootfile.os.chown")):
            p.start()
            self.addCleanup(p.stop)

    def system(self, argv):
        self.calls.append(argv)
        if argv[:2] == ["crontab", "-u"]:
            os.unlink(os.path.join(jobs.CRONTABS, argv[2]))
        return subprocess.CompletedProcess(argv, 0, "", "")

    def write(self, name, text, mode=0o644):
        with open(self.paths[name], "w") as f:
            f.write(text)
        os.chmod(self.paths[name], mode)

    def read(self, name):
        with open(self.paths[name]) as f:
            return f.read()

    def setup(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            did = jobs.setup("agentbox")
        return did, out.getvalue()

    def test_denied_in_both_then_already_done(self):
        self.write("at.deny", "daemon\nbin", mode=0o640)  # at's own list, with no line end at the end
        did, text = self.setup()
        self.assertTrue(did)
        self.assertEqual(self.read("cron.deny"), "agentbox\n")
        self.assertEqual(stat.S_IMODE(os.stat(self.paths["cron.deny"]).st_mode), 0o644)
        self.assertEqual(self.read("at.deny"), "daemon\nbin\nagentbox\n")
        self.assertEqual(stat.S_IMODE(os.stat(self.paths["at.deny"]).st_mode), 0o640)  # its mode stays
        self.assertIn("which ran before crewbox's locks at boot", text)
        did, text = self.setup()
        self.assertFalse(did)
        self.assertIn("(already done)", text)
        self.assertEqual(jobs.denied("cron", "agentbox"), (True, self.paths["cron.deny"]))

    def test_without_at_only_cron(self):
        self.at_installed = False
        self.setup()
        self.assertFalse(os.path.exists(self.paths["at.deny"]))

    def test_an_allow_file_decides(self):
        self.write("cron.allow", "sam\n")
        did, text = self.setup()
        self.assertFalse(os.path.exists(self.paths["cron.deny"]))
        self.assertIn("only the accounts in", text)
        self.assertEqual(jobs.denied("cron", "agentbox"), (True, self.paths["cron.allow"]))
        self.write("cron.allow", "sam\nagentbox\n")
        with self.assertRaises(CrewboxError) as caught, contextlib.redirect_stdout(io.StringIO()):
            jobs.setup("agentbox")
        self.assertIn("Take its line out", str(caught.exception))
        self.assertEqual(jobs.denied("cron", "agentbox"), (False, self.paths["cron.allow"]))

    def test_jobs_agentbox_already_has_are_removed(self):
        crontab = os.path.join(jobs.CRONTABS, "agentbox")
        with open(crontab, "w") as f:
            f.write("@reboot /tmp/x\n")
        at_job = os.path.join(jobs.AT_SPOOL, "a0000101abcdef")
        open(at_job, "w").close()
        did, text = self.setup()
        self.assertTrue(did)
        self.assertIn(["crontab", "-u", "agentbox", "-r"], self.calls)
        self.assertFalse(os.path.exists(crontab))
        self.assertFalse(os.path.exists(at_job))

    def test_uninstall_takes_only_its_line_and_keeps_the_file(self):
        self.write("at.deny", "daemon\nagentbox\nbin\n", mode=0o640)
        self.assertTrue(jobs.remove_line(self.paths["at.deny"], "agentbox"))
        self.assertEqual(self.read("at.deny"), "daemon\nbin\n")
        self.assertEqual(stat.S_IMODE(os.stat(self.paths["at.deny"]).st_mode), 0o640)
        self.write("cron.deny", "agentbox\n")
        self.assertTrue(jobs.remove_line(self.paths["cron.deny"], "agentbox"))
        self.assertEqual(self.read("cron.deny"), "")  # empty, not gone: no at.deny means root only
        self.assertFalse(jobs.remove_line(self.paths["cron.deny"], "agentbox"))
        self.assertFalse(jobs.remove_line(self.paths["cron.allow"], "agentbox"))

    def test_listed_needs_a_line_of_its_own(self):
        self.assertTrue(jobs.listed("daemon\n agentbox \n", "agentbox"))
        self.assertFalse(jobs.listed("agentbox2\n# agentbox\n", "agentbox"))
        self.assertFalse(jobs.listed(None, "agentbox"))


class Judge(unittest.TestCase):
    def test_rows(self):
        refused = "You (agentbox) are not allowed to use this program (crontab)\nSee crontab(1) for more information"
        self.assertEqual(jobs.judge("cron", refused, 1, True, "/etc/cron.deny", True)[0], "PASS")
        result, detail = jobs.judge("cron", "no crontab for agentbox", 1, False, "/etc/cron.deny", True)
        self.assertEqual(result, "FAIL")
        self.assertEqual(jobs.judge("cron", "no crontab for agentbox", 1, True, "/etc/cron.deny", True)[0], "WARN")
        self.assertEqual(jobs.judge("at", "", None, False, "/etc/at.deny", False)[0], "PASS")
        self.assertEqual(jobs.judge("at", "You do not have permission to use at.", 1, True, "/etc/at.deny",
                                    True)[0], "PASS")

    def test_a_job_already_spooled_fails_whatever_the_deny_file_says(self):
        # A job already in the spool runs at boot; the deny file doesn't stop it.
        refused = "You (agentbox) are not allowed to use this program (crontab)"
        result, detail = jobs.judge("cron", refused, 1, True, "/etc/cron.deny", True,
                                    ["/var/spool/cron/crontabs/agentbox"], True)
        self.assertEqual(result, "FAIL")
        self.assertIn("/var/spool/cron/crontabs/agentbox", detail)
        _, detail = jobs.judge("cron", refused, 1, True, "/etc/cron.deny", True, [], True)
        self.assertIn("none waiting in its spool", detail)
        result, detail = jobs.judge("cron", refused, 1, True, "/etc/cron.deny", True, None, False)
        self.assertEqual(result, "PASS")
        self.assertIn("only setup's own check (as root) sees jobs already there", detail)

    def test_spooled(self):
        with tempfile.TemporaryDirectory() as tmp:
            crontabs = os.path.join(tmp, "crontabs")
            os.mkdir(crontabs)
            with mock.patch.object(jobs, "CRONTABS", crontabs):
                self.assertEqual(jobs.spooled("cron", "agentbox"), [])
                open(os.path.join(crontabs, "agentbox"), "w").close()
                self.assertEqual(jobs.spooled("cron", "agentbox"), [os.path.join(crontabs, "agentbox")])
                os.chmod(crontabs, 0)
                try:
                    if not os.access(crontabs, os.R_OK | os.X_OK):  # root reads it anyway
                        self.assertIsNone(jobs.spooled("cron", "agentbox2"))
                finally:
                    os.chmod(crontabs, 0o700)


if __name__ == "__main__":
    unittest.main()
