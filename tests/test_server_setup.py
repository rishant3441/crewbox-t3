"""`crewbox server setup`: an existing agentbox is checked, Codex's installer can't
stop setup, a slow Connect address doesn't stop it, and "Next" lists only
what's left."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import contextlib
import io
import pwd
import subprocess
import unittest
from unittest import mock

from crewbox import server_setup, t3settings
from crewbox.ui import CrewboxError


def entry(uid=1001, gid=1001, home="/home/agentbox"):
    return pwd.struct_passwd(("agentbox", "x", uid, gid, "", home, "/bin/bash"))


class ExistingAccount(unittest.TestCase):
    def test_a_good_account_passes(self):
        self.assertEqual(server_setup.existing_account_problems(entry(), "agentbox", 1001, "L"), [])

    def test_each_problem_is_named_with_its_fix(self):
        problems = server_setup.existing_account_problems(entry(uid=998), "users", 0, "P")
        text = " ".join(what for what, _ in problems)
        self.assertIn("uid 998", text)
        self.assertIn("belongs to uid 0", text)
        self.assertIn("primary group is users", text)
        self.assertIn("has a password", text)
        fixes = [fix for _, fix in problems]
        self.assertIn("sudo passwd -l agentbox", fixes)

    def test_nobody_and_missing_home_and_empty_password(self):
        problems = server_setup.existing_account_problems(entry(uid=65534), "agentbox", None, "NP")
        text = " ".join(what for what, _ in problems)
        self.assertIn("65534", text)
        self.assertIn("doesn't exist", text)
        self.assertIn("empty password", text)

    def test_setup_refuses_and_changes_nothing(self):
        with mock.patch.object(server_setup.pwd, "getpwnam", return_value=entry()), \
                mock.patch.object(server_setup.grp, "getgrgid", return_value=mock.Mock(gr_name="agentbox")), \
                mock.patch.object(server_setup.os, "stat", return_value=mock.Mock(st_uid=1001)), \
                mock.patch.object(server_setup, "password_status", return_value="P"), \
                mock.patch.object(server_setup, "_root") as root:
            with self.assertRaises(CrewboxError) as caught:
                server_setup.create_agentbox()
        root.assert_not_called()
        self.assertNotIn("\n", str(caught.exception))
        self.assertIn("sudo passwd -l agentbox", caught.exception.lines)

    def test_a_home_crewbox_did_not_create_is_asked_about(self):
        member = mock.Mock(home="/home/me", name="me", uid=1000)
        with mock.patch.object(server_setup.pwd, "getpwnam", return_value=entry()), \
                mock.patch.object(server_setup, "_lock_home") as lock, \
                mock.patch.object(server_setup.hostinfo, "human_accounts", return_value=[]):
            server_setup.lock_homes(member, False, created=False)
            self.assertTrue(lock.call_args_list[0].kwargs["ask"])
            lock.reset_mock()
            server_setup.lock_homes(member, False, created=True)
            self.assertFalse(lock.call_args_list[0].kwargs["ask"])


class Order(unittest.TestCase):
    """On a fresh setup agentbox's manager first starts through its check, with the limits."""

    def test_lingering_only_after_the_firewall_and_the_drop_in(self):
        calls = []
        agent = mock.Mock(user="agentbox", uid=1001, home="/home/agentbox")

        def step(name, result=None):
            def record(*a, **k):
                calls.append(name)
                return result
            return record
        names = {"create_agentbox": ("create", True), "lock_homes": ("homes", None),
                 "confirm_no_privileged_group": ("groups", None), "enable_linger": ("linger", None),
                 "setup_limits": ("limits", False), "ensure_user_manager": ("manager", None),
                 "install_tools": ("install", None), "remote_access": ("connect", False),
                 "next_steps": ("next", [("crewbox login claude", "sign in")])}
        patches = [mock.patch.object(server_setup.os, "geteuid", return_value=0),
                   mock.patch.object(server_setup.hostinfo, "member_account", return_value=mock.Mock()),
                   mock.patch.object(server_setup.Agentbox, "lookup", return_value=agent),
                   mock.patch.object(server_setup, "Gate"),
                   mock.patch.object(server_setup.ports, "migrate", side_effect=step("ports")),
                   mock.patch.object(server_setup.firewall, "setup", side_effect=step("firewall")),
                   mock.patch.object(server_setup.firewall, "close_tailscaled", side_effect=step("tailscaled")),
                   mock.patch.object(server_setup.hidepid, "setup", side_effect=step("hidepid")),
                   mock.patch.object(server_setup.jobs, "setup", side_effect=step("jobs")),
                   mock.patch.object(server_setup.sshd, "setup", side_effect=step("sshd")),
                   mock.patch.object(server_setup.apply, "service_env", side_effect=step("env", False)),
                   mock.patch.object(server_setup.apply, "settings", side_effect=step("settings", False)),
                   mock.patch.object(server_setup.apply, "codex_configs", side_effect=step("codex")),
                   mock.patch.object(server_setup.apply, "run_check", side_effect=step("check", 0))]
        patches += [mock.patch.object(server_setup, name, side_effect=step(*what)) for name, what in names.items()]
        with contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            with contextlib.redirect_stdout(io.StringIO()):
                code = server_setup.main(mock.Mock(yes=True, restart_now=False, skip_check=False))
        self.assertEqual(code, 0)
        self.assertEqual(calls, ["create", "homes", "groups", "ports", "firewall", "tailscaled", "hidepid", "jobs",
                                 "sshd", "limits", "linger", "manager", "install", "env", "settings", "codex",
                                 "connect", "next", "check"])


class Installers(unittest.TestCase):
    def test_codex_installer_runs_without_questions(self):
        codex = [i for i in server_setup.INSTALLERS if i[1] == "codex"][0]
        self.assertEqual(codex[3], {"CODEX_NON_INTERACTIVE": "1"})
        agent = mock.Mock(user="agentbox")
        installed = []
        agent.has_command.side_effect = lambda c: c != "codex" or bool(installed)

        def run(cmd, **kwargs):
            if cmd[0] == "bash":
                installed.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        agent.run.side_effect = run
        with contextlib.redirect_stdout(io.StringIO()):
            server_setup.install_tools(agent)
        installer_calls = [c for c in agent.run.call_args_list if c.args[0][0] == "bash"]
        self.assertEqual(installer_calls[0].kwargs["env"], {"CODEX_NON_INTERACTIVE": "1"})


class SlowConnectAddress(unittest.TestCase):
    def run_up(self, status_after):
        agent = mock.Mock(user="agentbox")
        agent.run.return_value = subprocess.CompletedProcess([], 1, "", "")
        statuses = [{"service": {"installed": False}, "connect": {"enabled": False}}, status_after]
        with mock.patch.object(server_setup.apply, "t3_status", side_effect=statuses), \
                mock.patch.object(server_setup.apply, "wait_for_t3"), \
                mock.patch.object(server_setup, "is_interactive", return_value=True), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            started = server_setup.remote_access(agent, mock.Mock())
        return started, out.getvalue()

    def test_installed_and_connect_on_goes_on_with_a_warning(self):
        started, printed = self.run_up({"service": {"installed": True}, "connect": {"enabled": True}})
        self.assertTrue(started)
        self.assertIn("30 minutes", printed)

    def test_anything_else_still_stops(self):
        with self.assertRaises(CrewboxError):
            self.run_up({"service": {"installed": False}, "connect": {"enabled": True}})


class Limits(unittest.TestCase):
    """The drop-in, and a restart of agentbox's services when the running manager lacks it."""

    def run_limits(self, written, status):
        agent = mock.Mock(user="agentbox", uid=1001)
        out = io.StringIO()
        with mock.patch.object(server_setup.limits, "setup", return_value=written), \
                mock.patch.object(server_setup, "manager_status", return_value=status), \
                contextlib.redirect_stdout(out):
            return server_setup.setup_limits(agent, wsl=False), out.getvalue()

    def test_a_restart_when_written_or_when_the_manager_started_before_it(self):
        self.assertEqual(self.run_limits(True, "NoNewPrivs:\t0\n")[0], True)
        restart, text = self.run_limits(False, "NoNewPrivs:\t0\n")
        self.assertTrue(restart)  # an earlier run's restart was stopped: this run does it
        self.assertIn("started before the drop-in", text)
        self.assertEqual(self.run_limits(False, "NoNewPrivs:\t1\nSeccomp:\t2\n"), (False, ""))
        # An earlier server drop-in had no filter; a manager started under it is restarted
        restart, text = self.run_limits(False, "NoNewPrivs:\t1\nSeccomp:\t0\n")
        self.assertTrue(restart)
        self.assertIn("system call filter", text)
        self.assertEqual(self.run_limits(False, None), (False, ""))

    def test_restart_asks_the_gate_first_then_waits_for_t3(self):
        agent = mock.Mock(user="agentbox", uid=1001)
        gate = mock.Mock()
        order = []
        gate.clear.side_effect = lambda *a, **k: order.append("gate")
        with mock.patch.object(server_setup, "_root", side_effect=lambda cmd: order.append(" ".join(cmd))), \
                mock.patch.object(server_setup, "wait_for_user_manager", side_effect=lambda a: order.append("manager")), \
                mock.patch.object(server_setup.apply, "t3_status", return_value={"service": {"installed": True}}), \
                mock.patch.object(server_setup.apply, "wait_for_t3", side_effect=lambda a: order.append("t3")), \
                contextlib.redirect_stdout(io.StringIO()):
            server_setup.restart_services(agent, gate)
        self.assertEqual(order, ["gate", "systemctl restart user@1001.service", "manager", "t3"])
        self.assertTrue(gate.clear.call_args.kwargs["changed_already"])


class Next(unittest.TestCase):
    def steps(self, settings, evidence, has_project):
        agent = mock.Mock(home="/home/agentbox", user="agentbox", uid=1001)
        agent.path_in_home.side_effect = lambda *p: "/home/agentbox/" + "/".join(p)
        agent.python.return_value = subprocess.CompletedProcess([], 0, f"{has_project}\n", "")
        with mock.patch.object(server_setup.t3settings, "load", return_value=settings), \
                mock.patch.object(server_setup.providers, "sign_in_evidence",
                                  side_effect=lambda a, i: evidence.get(i.id, [])):
            return [command for command, _ in server_setup.next_steps(agent)]

    def test_a_fresh_host_gets_every_step(self):
        commands = self.steps({}, {}, False)
        # Codex stays installed but unused until the owner adds an API key: no `login codex` step.
        # An unapproved port is blocked and passes check, so no step asks for a choice.
        self.assertEqual(commands, ["crewbox login claude", "crewbox project add <owner>/<repo>", "crewbox pair"])
        self.assertNotIn("crewbox login codex", commands)

    def test_steps_already_done_are_left_out(self):
        evidence = {"claudeAgent": [f"{t3settings.TOKEN_VAR} is in T3's secret store"],
                    "codex": ["/home/agentbox/.codex/auth.json exists"]}
        self.assertEqual(self.steps({}, evidence, True), ["crewbox pair"])

    def test_a_full_claude_sign_in_still_needs_login(self):
        evidence = {"claudeAgent": ["/home/agentbox/.claude/.credentials.json exists"], "codex": ["x"]}
        self.assertEqual(self.steps({}, evidence, True)[0], "crewbox login claude")


if __name__ == "__main__":
    unittest.main()
