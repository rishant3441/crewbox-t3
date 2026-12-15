"""Every program of agentbox's that crewbox runs goes through agentbox's user manager.

The argv tests need no manager; the live test runs only where this account can reach agentbox's manager
(the laptop and a test server, as the member), and is skipped elsewhere.
"""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock

from crewbox import agentbox, limits, sshd, ui
from crewbox.agentbox import Agentbox, unit_arg, unit_name
from crewbox.ui import CrewboxError, plain


def fake_agent(uid=None):
    uid = os.geteuid() + 1 if uid is None else uid
    return Agentbox("agentbox", uid, uid, "/home/agentbox")


class Argv(unittest.TestCase):
    def test_tools_and_tool_path_runs_are_managed_and_helpers_are_not(self):
        agent = fake_agent()
        self.assertTrue(agent.managed(["t3", "--version"], None))
        self.assertTrue(agent.managed(["claude", "auth", "status"], None))
        self.assertTrue(agent.managed(["codex", "login", "status"], None))
        self.assertTrue(agent.managed(["bash", "-c", "curl ... | bash"], True))  # the vendors' installers
        self.assertTrue(agent.managed(["sh", "-c", 'command -v "$1"', "sh", "t3"], True))  # has_command
        self.assertFalse(agent.managed(["python3", "-I", "-c", "pass"], None))
        self.assertFalse(agent.managed(["mkdir", "-p", "x"], None))

    def test_the_managed_command_line(self):
        agent = fake_agent()
        with mock.patch.object(agentbox, "system_program", side_effect=lambda n: "/usr/bin/" + n):
            argv = agent.argv(["t3", "auth", "pairing", "create", "--label", "a $HOME ${X} b"],
                              {"T3CODE_PORT": "3873"}, unit="crewbox-t3-0a1b2c3d.service", timeout=120)
        self.assertEqual(argv[:5], ["/usr/bin/sudo", "-u", "agentbox", "-H", "--"])
        run = argv.index("/usr/bin/systemd-run")
        # systemd-run itself needs agentbox's runtime dir to reach the manager ("Failed to connect to bus")
        self.assertIn("XDG_RUNTIME_DIR=/run/user/%d" % agent.uid, argv[:run])
        self.assertEqual(argv[run:run + 8], ["/usr/bin/systemd-run", "--user", "--wait", "--pipe", "--collect",
                                             "--quiet", "--unit=crewbox-t3-0a1b2c3d.service",
                                             "--description=crewbox: t3"])
        props = argv[run:argv.index("--", run)]
        self.assertIn("Type=oneshot", props)  # a signal death is a failure, not exit 0
        for prop in limits.unit_properties()[1::2]:
            self.assertIn(prop, props)
        self.assertIn("TimeoutStartSec=%d" % (120 + agentbox.UNIT_GRACE), props)
        self.assertIn("--working-directory=/home/agentbox", props)
        env = [props[i + 1] for i, p in enumerate(props) if p == "-E"]
        self.assertIn("T3CODE_PORT=3873", env)
        self.assertIn("HOME=/home/agentbox", env)
        self.assertTrue(any(e.startswith("PATH=/home/agentbox/.local/bin") for e in env))  # the tool's own PATH
        tail = argv[argv.index("--", run) + 1:]
        # The program by name (systemd-run resolves it with agentbox's PATH), every $ doubled (systemd expands
        # $NAME and ${NAME} in a unit's command line, $$ is a literal $).
        self.assertEqual(tail, ["t3", "auth", "pairing", "create", "--label", "a $$HOME $${X} b"])
        self.assertNotIn("a $HOME ${X} b", " ".join(argv))  # never in sudo's or the journal's view unescaped

    def test_an_unmanaged_run_is_as_before(self):
        agent = fake_agent()
        with mock.patch.object(agentbox, "system_program", side_effect=lambda n: "/usr/bin/" + n):
            argv = agent.argv(["python3", "-I", "-c", "print('$HOME')"])
        self.assertNotIn("/usr/bin/systemd-run", argv)
        self.assertEqual(argv[-4:], ["/usr/bin/python3", "-I", "-c", "print('$HOME')"])

    def test_the_printed_managed_command(self):
        # A fix or undo crewbox prints runs agentbox's program under its manager, never by plain sudo.
        text = agentbox.managed_command("agentbox", 1001, "/home/agentbox", "/home/agentbox/.local/bin/codex",
                                        ["logout", "$HOME"], {"CODEX_HOME": "/home/agentbox/.codex-a b"})
        self.assertEqual(text, "sudo -u agentbox XDG_RUNTIME_DIR=/run/user/1001 systemd-run --user --wait --pipe "
                               "--collect --quiet --working-directory=/home/agentbox "
                               "-E 'CODEX_HOME=/home/agentbox/.codex-a b' -- /home/agentbox/.local/bin/codex logout "
                               "'$$HOME'")
        self.assertIn("XDG_RUNTIME_DIR=/run/user/<uid>", agentbox.managed_command("agentbox", "<uid>", "/home/agentbox",
                                                                                  "/usr/bin/grep", ["x"]))

    def test_every_run_is_logged(self):
        agent = fake_agent()
        with mock.patch.object(agentbox, "system_program", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch.object(subprocess, "Popen") as popen:
            popen.return_value.communicate.return_value = ("", "")
            popen.return_value.returncode = 0
            agent.run(["t3", "--version"])
            agent.python("print(1)")
            agent.python("import subprocess", managed=True)
        self.assertEqual([(r.what, r.managed) for r in agent.runs],
                         [("t3", True), ("crewbox's code", False), ("crewbox's code, starting a program", True)])

    def test_unit_names_and_args(self):
        name = unit_name("/home/agentbox/.local/bin/claude")
        self.assertRegex(name, r"^crewbox-claude-[0-9a-f]{8}\.service$")
        self.assertNotEqual(name, unit_name("claude"))
        self.assertRegex(unit_name("../$weird name!"), r"^crewbox-weirdname-[0-9a-f]{8}\.service$")
        self.assertEqual(unit_arg("$1 $$ ${X} %h"), "$$1 $$$$ $${X} %h")


class WholeCommandGuard(unittest.TestCase):
    """Outside the manager the guard judges the whole command line, from a list of what's allowed."""

    def argv(self, cmd, **kw):
        with mock.patch.object(agentbox, "system_program", side_effect=lambda n: n if n.startswith("/") else "/usr/bin/" + n):
            return fake_agent().argv(cmd, **kw)

    def test_what_crewbox_runs_outside_is_allowed(self):
        for cmd in (["true"], ["rm", "-f", "--", "/home/agentbox/x"], ["mv", "-f", "--", "a", "b"],
                    ["chmod", "600", "/home/agentbox/t"], ["/usr/bin/crontab", "-l"], ["/usr/bin/atq"],
                    ["/usr/bin/sudo", "-n", "-l"], ["/usr/bin/passwd", "-S"],
                    ["systemctl", "--user", "is-active", "t3code.service"],
                    ["systemd-run", "--user", "--wait", "--", "/usr/bin/python3", "-I", "-c", "print(1)"],
                    ["sh", "-c", agentbox.MAKEDIRS_SCRIPT, "sh", "/home/agentbox/d", "700"],
                    ["python3", "-I", "-c", "print(1)"]):
            with self.subTest(cmd=cmd):
                self.assertTrue(self.argv(cmd))

    def test_wrappers_and_interpreters_are_refused(self):
        t3 = "/home/agentbox/.local/bin/t3"
        for cmd in (["env", t3], ["env", "-i", "PATH=/home/agentbox/.local/bin", "rm"], ["env", "-S", "t3 x"],
                    ["sh", "-c", f"{t3} --version"], ["bash", "-c", "true"], ["sh", "/home/agentbox/x.sh"],
                    ["xargs", t3], ["timeout", "5", t3], ["nice", "-n", "5", t3], ["nohup", t3],
                    ["sudo", "-u", "agentbox", t3], ["sudo", "-n", "true"], ["runuser", "-u", "agentbox", "--", t3],
                    ["python3", "-c", "print(1)"], ["python3", "/home/agentbox/x.py"], ["python3", "-I", "-m", "x"],
                    ["find", "/home/agentbox", "-exec", t3, ";"], ["awk", "BEGIN{system(\"t3\")}"],
                    ["systemd-run", "--wait", "--", t3], ["systemctl", "start", "x.service"],
                    ["crontab", "/home/agentbox/jobs"], ["passwd"], ["true", "x"]):
            with self.subTest(cmd=cmd):
                with self.assertRaises(CrewboxError) as caught:
                    self.argv(cmd)
                self.assertIn("crewbox refused to run it", str(caught.exception))
        # Under the manager anything runs: its limits hold for whatever it is.
        self.assertTrue(self.argv(["env", t3], unit="crewbox-env-1.service"))

    def test_a_helper_that_starts_programs_needs_python_to_have_checked_them(self):
        with self.assertRaises(CrewboxError):
            self.argv(["python3", "-I", "-c", "import subprocess; subprocess.run(['/usr/bin/true'])"])
        self.assertTrue(self.argv(["python3", "-I", "-c", "import subprocess"], starts_checked=True))


class Run(unittest.TestCase):
    """run(): the unit stopped by name on a timeout, a Ctrl-C, or when sudo dies of a signal."""

    def popen(self, returncode=0, stderr="", hang=False, output=""):
        proc = mock.Mock(returncode=returncode, stdout=io.StringIO(output, newline=None), stdin=None, stderr=None)
        calls = []

        def communicate(input=None, timeout=None):
            calls.append(timeout)
            if hang and len(calls) == 1:
                raise subprocess.TimeoutExpired("x", timeout)
            return "", stderr

        def wait(timeout=None):
            calls.append(timeout)
            if hang and len(calls) == 1:
                raise subprocess.TimeoutExpired("x", timeout)
            return returncode
        proc.communicate.side_effect = communicate
        proc.wait.side_effect = wait
        proc.calls = calls
        return proc

    def run_it(self, proc, **kwargs):
        agent = fake_agent()
        stops = []
        with mock.patch.object(agentbox.subprocess, "Popen", return_value=proc) as popen, \
                mock.patch.object(agentbox, "system_program", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch.object(agentbox.subprocess, "run",
                                  side_effect=lambda argv, **k: stops.append(argv) or subprocess.CompletedProcess(
                                      argv, 0, "", "")):
            try:
                result = agent.run(["t3", "--version"], **kwargs)
            except CrewboxError as exc:
                result = exc
        return result, popen.call_args, stops

    def test_a_captured_managed_run_gets_no_terminal(self):
        _, call, stops = self.run_it(self.popen())
        self.assertEqual(call.kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(stops, [])

    def test_a_timeout_stops_the_unit_by_name(self):
        result, call, stops = self.run_it(self.popen(hang=True), timeout=5)
        self.assertIsInstance(result, CrewboxError)
        unit = next(a for a in call.args[0] if a.startswith("--unit=")).split("=", 1)[1]
        self.assertEqual(len(stops), 1)
        self.assertIn(unit, stops[0])
        self.assertIn("stop", stops[0])

    def test_sudo_ended_by_a_signal_stops_the_unit(self):
        # Measured: with sudo's use_pty, a Ctrl-C reaches systemd-run, not crewbox; the unit ran on.
        _, call, stops = self.run_it(self.popen(returncode=-2), capture=False)
        unit = next(a for a in call.args[0] if a.startswith("--unit=")).split("=", 1)[1]
        self.assertEqual(len(stops), 1)
        self.assertIn(unit, stops[0])

    def test_output_is_shown_cleaned_not_handed_the_terminal(self):
        # agentbox's programs never write to the member's terminal themselves (an escape sequence could
        # rewrite it, or set its clipboard); crewbox shows their output, each control character as its escape.
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            _, call, _ = self.run_it(self.popen(output="fine\n\x1b]52;c;cm0gLXJmIH4=\x07evil\r\n"), capture=False)
        self.assertEqual(call.kwargs["stdout"], subprocess.PIPE)
        self.assertEqual(call.kwargs["stderr"], subprocess.STDOUT)
        self.assertEqual(call.kwargs["stdin"], subprocess.DEVNULL)  # Never the member's terminal
        # And each line is marked as the program's, so none can pass for one of crewbox's.
        self.assertEqual(out.getvalue(), "  t3 | fine\n  t3 | \\x1b]52;c;cm0gLXJmIH4=\\x07evil\n")
        self.assertNotIn("TERM", " ".join(call.args[0]))

    def test_only_crewboxs_own_true_gets_the_terminal(self):
        # No program of agentbox's writes to the member's terminal; `t3 up` runs on a pseudo-terminal.
        result, call, _ = self.run_it(self.popen(), capture=False, terminal=True)
        self.assertIsInstance(result, CrewboxError)
        self.assertIsNone(call)
        agent = fake_agent()
        with mock.patch.object(agentbox.subprocess, "Popen", return_value=self.popen()) as popen, \
                mock.patch.object(agentbox, "system_program", side_effect=lambda n: "/usr/bin/" + n):
            agent.run(["true"], capture=False, terminal=True)
        self.assertIsNone(popen.call_args.kwargs["stdout"])
        self.assertIsNone(popen.call_args.kwargs["stdin"])

    def test_stopping_never_waits_without_a_limit(self):
        # After SIGKILL, a process of agentbox's could keep the pipes open, so communicate() never ends.
        agent = fake_agent()
        proc = mock.Mock(stdin=None, stdout=mock.Mock(), stderr=mock.Mock())
        proc.communicate.side_effect = lambda input=None, timeout=None: (_ for _ in ()).throw(
            subprocess.TimeoutExpired("x", timeout)) if timeout is not None else self.fail("no limit")
        with mock.patch.object(agentbox.subprocess, "run"):
            agent._stop(proc, "crewbox-t3-x.service")
        proc.kill.assert_called_once()
        self.assertEqual(proc.wait.call_args.kwargs, {"timeout": 15})
        proc.stdout.close.assert_called_once()
        self.assertTrue(all(c.kwargs.get("timeout") for c in proc.communicate.call_args_list))

    def test_no_manager_is_said_plainly_and_nothing_runs_outside(self):
        result, _, stops = self.run_it(self.popen(returncode=1, stderr="Failed to connect to bus: No such file"))
        self.assertIsInstance(result, CrewboxError)
        self.assertIn("user manager isn't running", str(result))
        # Asked of the system's manager, never agentbox's (no `--user`), and as the member (no sudo).
        self.assertIn(["/usr/bin/systemctl", "is-active", f"user@{os.geteuid() + 1}.service"], stops)

    def test_agentboxs_own_file_written_back_may_hold_any_character(self):
        # Settings.json is written back with its non-ASCII kept; a character in the range crewbox tags its
        # display text with is agentbox's own there, not a display form, so the run goes ahead.
        result, call, _ = self.run_it(self.popen(), input='{"displayName": "\ue041\ue05a"}')
        self.assertNotIsInstance(result, CrewboxError)
        result, _, _ = self.run_it(self.popen(), input=f"x {ui.Theirs('y')}")
        self.assertIsInstance(result, CrewboxError)  # a display form, with its marks: refused as before

    def test_a_program_that_prints_the_managers_error_isnt_taken_for_it(self):
        # A program of agentbox's prints "Failed to connect to bus" on the stream systemd-run shares.
        agent = fake_agent()
        proc = self.popen(returncode=1, stderr="Failed to connect to bus: No such file or directory")
        asked = []

        def system_run(argv, **kwargs):
            asked.append(argv)
            return subprocess.CompletedProcess(argv, 0, "active\n" if "is-active" in argv else "", "")
        with mock.patch.object(agentbox.subprocess, "Popen", return_value=proc), \
                mock.patch.object(agentbox, "system_program", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch.object(agentbox.subprocess, "run", side_effect=system_run):
            result = agent.run(["t3", "--version"])
        self.assertEqual(result.returncode, 1)  # the program's own failure, its words as its own
        self.assertIn("Failed to connect to bus", plain(result.stderr))
        self.assertEqual(asked, [["/usr/bin/systemctl", "is-active", f"user@{agent.uid}.service"]])


def can_reach_agentbox_manager():
    try:
        agent = Agentbox.lookup()
    except CrewboxError:
        return False
    r = subprocess.run(["sudo", "-n", "-u", agent.user, "test", "-S", os.path.join(agent.runtime_dir, "bus")],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return r.returncode == 0


@unittest.skipUnless(os.environ.get("CREWBOX_LIVE") == "1" and can_reach_agentbox_manager(),
                     "live: set CREWBOX_LIVE=1 on a machine with agentbox and its manager")
class Live(unittest.TestCase):
    def test_a_managed_run_has_the_limits_and_keeps_dollars(self):
        agent = Agentbox.lookup()
        r = agent.run(["sh", "-c", 'printf "%s|" "$1"; grep -E "^(NoNewPrivs|Seccomp):" /proc/self/status; '
                       'cat /proc/self/cgroup', "sh", "$HOME ${X} $$"], tool_path=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.startswith("$HOME ${X} $$|"), r.stdout)
        self.assertIn("NoNewPrivs:\t1", r.stdout)
        self.assertIn("Seccomp:\t2", r.stdout)
        self.assertIn(f"/user@{agent.uid}.service/", r.stdout)
        probe = limits.parse_probe(agent.python(limits.PROBE, ["server"], managed=True, timeout=60).stdout)
        self.assertEqual(limits.judge_commands(probe, agent.uid)[1], "PASS")


class Sshd(unittest.TestCase):
    """The file, its checks, and that setup never reloads sshd."""

    def run_setup(self, tmp, outputs, present=True):
        calls = []

        def sshd_run(args):
            calls.append(args)
            code, out = outputs.get(args[0], (0, ""))
            return subprocess.CompletedProcess(args, code, out, "bad line" if code else "")
        with mock.patch.object(sshd, "CONF", os.path.join(tmp, "00-crewbox.conf")), \
                mock.patch.object(sshd, "installed", return_value=present), \
                mock.patch.object(sshd, "_sshd", side_effect=sshd_run), \
                mock.patch.object(sshd, "_root_owned", return_value=True), \
                mock.patch("crewbox.rootfile.os.chown"), contextlib.redirect_stdout(io.StringIO()) as out:
            try:
                result = sshd.setup("agentbox")
            except CrewboxError as exc:
                result = exc
            return result, calls, out.getvalue(), os.path.exists(os.path.join(tmp, "00-crewbox.conf"))

    def test_render(self):
        text = sshd.render("agentbox")
        self.assertTrue(text.endswith("\nDenyUsers agentbox\n"))
        self.assertIn("Undo: sudo rm /etc/ssh/sshd_config.d/00-crewbox.conf && sudo systemctl try-reload-or-restart ssh",
                      text)
        self.assertEqual(sshd.CONF, "/etc/ssh/sshd_config.d/00-crewbox.conf")  # sorts before 50-cloud-init.conf

    def test_written_checked_and_never_reloaded(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, calls, text, exists = self.run_setup(tmp, {"-T": (0, "port 22\ndenyusers agentbox\n")})
            self.assertTrue(result)
            self.assertTrue(exists)
            self.assertEqual([c[0] for c in calls], ["-t", "-T"])
            self.assertIn("doesn't reload sshd itself", text)
            for call in calls:
                self.assertNotIn("reload", call)
            result, calls, text, _ = self.run_setup(tmp, {})
            self.assertFalse(result)  # already in place
            self.assertEqual(calls, [])

    def test_a_rejected_file_is_taken_away(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, _, _, exists = self.run_setup(tmp, {"-t": (1, "")})
            self.assertIsInstance(result, CrewboxError)
            self.assertFalse(exists)
            result, _, _, exists = self.run_setup(tmp, {"-T": (0, "port 22\nallowusers sam\n")})
            self.assertIsInstance(result, CrewboxError)
            self.assertIn("doesn't refuse agentbox", str(result))
            self.assertFalse(exists)

    def test_no_sshd_no_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, calls, _, exists = self.run_setup(tmp, {}, present=False)
            self.assertFalse(result)
            self.assertFalse(exists)
            self.assertEqual(calls, [])

    def test_judges(self):
        self.assertEqual(sshd.judge_conf(None, False, False)[0], "SKIP")
        self.assertEqual(sshd.judge_conf(sshd.render(), True, True)[0], "PASS")
        # Measured: a test server's sshd started at boot, before setup wrote the file, and wasn't reloaded.
        result, detail = sshd.judge_conf(sshd.render(), True, True, started_us=5_000_000, written_us=9_000_000)
        self.assertEqual(result, "WARN")
        # `reload` fails on a unit that isn't running; try-reload-or-restart does nothing then.
        self.assertIn("sudo systemctl try-reload-or-restart ssh", detail)
        self.assertNotIn("systemctl reload", detail)
        self.assertEqual(sshd.judge_conf(sshd.render(), True, True, started_us=9_000_000, written_us=5_000_000)[0],
                         "PASS")
        self.assertEqual(sshd.judge_conf(None, False, True)[0], "FAIL")
        self.assertEqual(sshd.judge_conf(sshd.render(), False, True)[0], "FAIL")
        keys = "/home/agentbox/.ssh/authorized_keys"
        # As `Agentbox.stat` answers, its keys agentbox's text (`their_json`), never plain str.
        answer = lambda found: ui.their_json(json.dumps(found))  # noqa: E731
        result, detail = sshd.judge_keys([keys], answer({keys: {"mode": 0o600}}))
        self.assertEqual(result, "FAIL")
        # The file named by crewbox's own path; removed as agentbox: root would follow a folder on the way that an
        # agent made a link. The fix in words, with no path in the command (crewbox's rule).
        self.assertIn(f"agentbox has {keys}: with an SSH server", ui.plain(detail))
        self.assertIn("as agentbox, never as root", detail)
        self.assertIn("`sudo -u agentbox rm --` with the file's path after it", detail)
        # A file sshd's configuration names twice is named once.
        twice = sshd.key_files([("authorizedkeysfile", ".ssh/authorized_keys %h/.ssh/authorized_keys")],
                               "/home/agentbox")
        self.assertEqual(twice, [keys, keys])
        self.assertEqual(sshd.judge_keys(twice, answer({keys: {"mode": 0o600}})), (result, detail))
        self.assertEqual(sshd.judge_keys([keys], answer({keys: None}))[0], "PASS")
        # An answer that doesn't name a file crewbox asked about can't pass (fails closed).
        self.assertEqual(sshd.judge_keys([keys], answer({}))[0], "FAIL")
        self.assertEqual(sshd.judge_keys([], {}), ("PASS", "no authorized_keys file for agentbox where sshd looks "
                                                           "(nowhere)"))

    def test_sshd_decides_over_the_file(self):
        # As root, `sshd -T` decides; without the Include, or without sshd's unit, a warning.
        conf = sshd.render()
        result, detail = sshd.judge_conf(conf, True, True, settings={"denyusers": ["agentbox"]})
        self.assertEqual(result, "PASS")
        self.assertIn("`sshd -T` for a login as agentbox lists it", detail)
        result, detail = sshd.judge_conf(conf, True, True, settings={"allowusers": ["sam"]})
        self.assertEqual(result, "FAIL")
        self.assertIn("a Match block, or a file sshd reads first", detail)
        result, detail = sshd.judge_conf(conf, True, True, included=False)
        self.assertEqual(result, "WARN")
        self.assertIn("Include /etc/ssh/sshd_config.d/*.conf", detail)
        self.assertEqual(sshd.judge_conf(conf, True, True, unit_found=False)[0], "WARN")
        self.assertEqual(sshd.judge_conf(conf, True, True, included=None)[0], "PASS")  # couldn't read sshd_config

    def test_the_configuration_as_sshd_reads_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = os.path.join(tmp, "sshd_config.d")
            os.mkdir(folder)
            main = os.path.join(tmp, "sshd_config")
            ours = os.path.join(folder, "00-crewbox.conf")
            with open(ours, "w") as f:
                f.write(sshd.render())
            with open(os.path.join(folder, "50-other.conf"), "w") as f:
                f.write("AuthorizedKeysFile %h/.keys/%u /etc/ssh/keys/%%u\n")
            for text, included in ((f"Include {folder}/*.conf\nPort 22\n", True),
                                   (f"Port 22\nMatch User x\nInclude {folder}/*.conf\n", False),
                                   ("Port 22\n", False)):
                with open(main, "w") as f:
                    f.write(text)
                with mock.patch.object(sshd, "CONF", ours):
                    config, unread = sshd.read_config(main)
                    self.assertEqual(sshd.includes_folder(config), included, text)
                self.assertEqual(unread, [])
            with open(main, "w") as f:
                f.write(f"Include {folder}/*.conf\n")
            config, _ = sshd.read_config(main)
            self.assertEqual(sshd.key_files(config, "/home/agentbox"),
                             ["/home/agentbox/.keys/agentbox", "/etc/ssh/keys/%u"])
            self.assertEqual(sshd.key_files([], "/home/agentbox"),
                             ["/home/agentbox/.ssh/authorized_keys", "/home/agentbox/.ssh/authorized_keys2"])
            self.assertEqual(sshd.key_files([], "/home/agentbox", settings={"authorizedkeysfile": ["none"]}), [])
            self.assertEqual(sshd.read_config(os.path.join(tmp, "absent"))[1], [os.path.join(tmp, "absent")])
            # A Match block that moves the keys, in the file or an included one, is looked at as well.
            with open(os.path.join(folder, "60-match.conf"), "w") as f:
                f.write("Match Address 100.64.0.0/10\n    AuthorizedKeysFile /srv/keys/%u .ssh/other\n")
            with open(main, "w") as f:
                f.write(f"AuthorizedKeysFile .ssh/authorized_keys\nMatch User agentbox\n  AuthorizedKeysFile none\n"
                        f"Include {folder}/60-*.conf\n")
            config, _ = sshd.read_config(main)
            matched = sshd.matched_values("authorizedkeysfile", main)
            self.assertEqual(matched, ["none", "/srv/keys/%u", ".ssh/other"])
            self.assertEqual(sshd.key_files(config, "/home/agentbox", matched=matched),
                             ["/home/agentbox/.ssh/authorized_keys", "/srv/keys/agentbox", "/home/agentbox/.ssh/other"])
            # As root, sshd's own answer decides; the blocks aren't added.
            self.assertEqual(sshd.key_files(config, "/home/agentbox", settings={"authorizedkeysfile": [".ssh/a"]},
                                            matched=matched), ["/home/agentbox/.ssh/a"])


if __name__ == "__main__":
    unittest.main()
