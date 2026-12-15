"""`crewbox laptop setup`: root through sudo or `wsl -u root`, a WSL that crewbox was measured on,
the steps in order, a WSL restart said and never done, and T3 Connect only after `check` passes."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import argparse
import contextlib
import io
import os
import pwd
import subprocess
import unittest
from unittest import mock

from crewbox import cli, hostinfo, laptop_setup
from crewbox.ui import CrewboxError


def args(**kw):
    base = dict(member=None, keep_awake=None, connect=False, yes=False, restart_now=False, skip_check=False)
    base.update(kw)
    return argparse.Namespace(**base)


def passwd(name, uid, gid=None, home=None):
    return pwd.struct_passwd((name, "x", uid, gid or uid, "", home or f"/home/{name}", "/bin/bash"))


class Commands(unittest.TestCase):
    def test_parser(self):
        parsed = cli.build_parser().parse_args(["laptop", "setup", "--keep-awake", "yes", "--member", "alex"])
        self.assertEqual((parsed.command, parsed.action, parsed.keep_awake, parsed.member),
                         ("laptop", "setup", "yes", "alex"))
        self.assertEqual(cli.COMMANDS[("laptop", "setup")], "laptop_setup")
        # WSLg is always turned off on a laptop; there's no choice to pass.
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            cli.build_parser().parse_args(["laptop", "setup", "--gui", "yes"])

    def test_both_root_commands(self):
        with mock.patch.object(laptop_setup.launcher, "path", return_value="/home/alex/crewbox/bin/crewbox"), \
                mock.patch.dict(os.environ, {"WSL_DISTRO_NAME": "Ubuntu-24.04"}):
            sudo, powershell = laptop_setup.root_commands("alex", "laptop setup --keep-awake no")
        self.assertEqual(sudo, "sudo /home/alex/crewbox/bin/crewbox laptop setup --keep-awake no")
        self.assertEqual(powershell, "wsl -d Ubuntu-24.04 -u root -- /home/alex/crewbox/bin/crewbox laptop setup "
                                     "--keep-awake no --member alex   (in PowerShell)")

    def test_flags_are_passed_on(self):
        self.assertEqual(laptop_setup.passed_flags(args(keep_awake="yes", yes=True)), " --keep-awake yes --yes")
        self.assertEqual(laptop_setup.passed_flags(args()), "")

    def test_without_root_it_prints_both_commands(self):
        with mock.patch.object(laptop_setup.os, "geteuid", return_value=1000), \
                mock.patch.object(laptop_setup.hostinfo, "member_account",
                                  return_value=hostinfo.Account("alex", 1000, "/home/alex")):
            with self.assertRaises(CrewboxError) as caught:
                laptop_setup.main(args(keep_awake="no"))
        # Each command is a line of its own (CrewboxError.lines), never a newline inside the message.
        self.assertNotIn("\n", str(caught.exception))
        text = "\n".join([str(caught.exception)] + caught.exception.lines) + "\n"
        self.assertIn("laptop setup --keep-awake no\n", text)
        self.assertIn("-u root --", text)
        self.assertIn("--member alex", text)


class Member(unittest.TestCase):
    def test_behind_sudo(self):
        with mock.patch.object(laptop_setup.os, "geteuid", return_value=0), \
                mock.patch.dict(os.environ, {"SUDO_USER": "alex"}), \
                mock.patch.object(laptop_setup.hostinfo, "member_account",
                                  return_value=hostinfo.Account("alex", 1000, "/home/alex")):
            self.assertEqual(laptop_setup.laptop_member(None).name, "alex")
            with self.assertRaises(CrewboxError):
                laptop_setup.laptop_member("sam")

    def test_wsl_u_root_names_the_member_or_uses_wsls_default_user(self):
        env = {k: v for k, v in os.environ.items() if k != "SUDO_USER"}
        users = {"alex": passwd("alex", 1000), "agentbox": passwd("agentbox", 1001), "root": passwd("root", 0)}
        with mock.patch.object(laptop_setup.os, "geteuid", return_value=0), mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(laptop_setup.pwd, "getpwnam", side_effect=lambda n: users[n]):
            self.assertEqual(laptop_setup.laptop_member("alex").uid, 1000)
            with mock.patch.object(laptop_setup.wsl, "_read", return_value="[user]\ndefault=alex\n"):
                self.assertEqual(laptop_setup.laptop_member(None).name, "alex")
            with mock.patch.object(laptop_setup.wsl, "_read", return_value=""):
                with self.assertRaises(CrewboxError) as caught:
                    laptop_setup.laptop_member(None)
            self.assertIn("--member", str(caught.exception))
            for name in ("agentbox", "root"):
                with self.assertRaises(CrewboxError):
                    laptop_setup.laptop_member(name)


class Preflight(unittest.TestCase):
    def run_preflight(self, wsl=True, init="systemd\n", wslconfig=None, live="nat"):
        real_open = open

        def fake_open(path, *a, **k):
            if path == "/proc/1/comm":
                return io.StringIO(init)
            return real_open(path, *a, **k)
        with mock.patch.object(laptop_setup.hostinfo, "is_wsl", return_value=wsl), \
                mock.patch("builtins.open", fake_open), \
                mock.patch.object(laptop_setup.wsl, "read_wslconfig", return_value=(wslconfig, "utf-8")), \
                mock.patch.object(laptop_setup.wsl, "live_networking_mode", return_value=live), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            laptop_setup.preflight("/mnt/c/Users/alex")
        return out.getvalue()

    def test_a_measured_wsl_passes(self):
        self.assertIn("NAT networking (wslinfo)", self.run_preflight(wslconfig="[wsl2]\nmemory=22GB\n"))
        self.assertIn("wslinfo didn't say", self.run_preflight(live=None))

    def test_mirrored_now_or_from_the_next_start_stops(self):
        # Wslinfo says what runs now; .wslconfig, what runs from the next start.
        for live, text in (("mirrored", None), (None, "[wsl2]\nnetworkingMode=mirrored\n"),
                           ("nat", "[wsl2]\nnetworkingMode=mirrored\n")):
            with self.subTest(live=live, text=text), self.assertRaises(CrewboxError) as caught:
                self.run_preflight(wslconfig=text, live=live)
            self.assertIn("Nothing was changed", str(caught.exception))

    def test_each_unmeasured_wsl_stops_before_any_change(self):
        with self.assertRaises(CrewboxError) as caught:
            self.run_preflight(wsl=False)
        self.assertIn("server setup", str(caught.exception))
        with self.assertRaises(CrewboxError) as caught:
            self.run_preflight(init="init\n")
        self.assertIn("systemd=true", str(caught.exception))
        with self.assertRaises(CrewboxError) as caught:
            self.run_preflight(wslconfig="[wsl2]\nnetworkingMode=mirrored\n", live=None)
        self.assertIn("mirrored", str(caught.exception))
        self.assertIn("Nothing was changed", str(caught.exception))


class Main(unittest.TestCase):
    """The whole run, every step mocked: order, the restart said (never done), and no check while one is due."""

    def run_main(self, restart, a=None, check_code=0, services=False):
        calls = []
        agent = mock.Mock(user="agentbox", uid=1001, home="/home/agentbox")

        def step(name, result=None):
            def record(*a, **k):
                calls.append(name)
                return result
            return record
        account = hostinfo.Account("alex", 1000, "/home/alex")
        patches = [
            mock.patch.object(laptop_setup.os, "geteuid", return_value=0),
            mock.patch.object(laptop_setup, "laptop_member", return_value=account),
            mock.patch.object(laptop_setup.wsl, "windows_profile", return_value="/mnt/c/Users/alex"),
            mock.patch.object(laptop_setup, "preflight", side_effect=step("preflight")),
            mock.patch.object(laptop_setup.pwd, "getpwnam", return_value=passwd("alex", 1000)),
            mock.patch.object(laptop_setup, "create_agentbox", side_effect=step("create", False)),
            mock.patch.object(laptop_setup, "lock_homes", side_effect=step("homes")),
            mock.patch.object(laptop_setup, "enable_linger", side_effect=step("linger")),
            mock.patch.object(laptop_setup, "confirm_no_privileged_group", side_effect=step("groups")),
            mock.patch.object(laptop_setup.Agentbox, "lookup", return_value=agent),
            mock.patch.object(laptop_setup, "ensure_user_manager", side_effect=step("manager")),
            mock.patch.object(laptop_setup.sshd, "setup", side_effect=step("sshd")),
            mock.patch.object(laptop_setup.wsl, "setup_automount", side_effect=step("automount", restart)),
            mock.patch.object(laptop_setup.wsl, "setup_lock", side_effect=step("lock", False)),
            mock.patch.object(laptop_setup.wsl, "setup_wslconfig", side_effect=step("wslconfig", False)),
            mock.patch.object(laptop_setup.ports, "migrate", side_effect=step("ports")),
            mock.patch.object(laptop_setup.firewall, "setup", side_effect=step("firewall")),
            mock.patch.object(laptop_setup.firewall, "close_tailscaled", side_effect=step("tailscaled")),
            mock.patch.object(laptop_setup.hidepid, "setup_wsl", side_effect=step("hidepid", False)),
            mock.patch.object(laptop_setup.hidepid, "setup", side_effect=AssertionError("server's hidepid step")),
            mock.patch.object(laptop_setup.jobs, "setup", side_effect=step("jobs")),
            mock.patch.object(laptop_setup, "setup_limits", side_effect=step("limits", services)),
            mock.patch.object(laptop_setup, "note_windows_addresses", side_effect=step("addresses")),
            mock.patch.object(laptop_setup, "restart_services", side_effect=step("restart services")),
            mock.patch.object(laptop_setup, "install_tools", side_effect=step("install")),
            mock.patch.object(laptop_setup, "Gate"),
            mock.patch.object(laptop_setup.apply, "service_env", side_effect=step("env", False)),
            mock.patch.object(laptop_setup.apply, "settings", side_effect=step("settings", False)),
            mock.patch.object(laptop_setup.apply, "codex_configs", side_effect=step("codex")),
            mock.patch.object(laptop_setup, "ensure_service", side_effect=step("service")),
            mock.patch.object(laptop_setup, "remote_access", side_effect=step("connect", True)),
            mock.patch.object(laptop_setup, "next_steps", return_value=[("crewbox login claude", "sign in"),
                                                                        ("crewbox pair", "pair")]),
            mock.patch.object(laptop_setup.apply, "run_check", side_effect=step("check", check_code)),
        ]
        with contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            firewall_setup = laptop_setup.firewall.setup
            env_mock = laptop_setup.apply.service_env
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = laptop_setup.main(a or args())
            fw_kwargs = getattr(firewall_setup, "call_args", None)
            env_args = getattr(env_mock, "call_args", None)
        return code, calls, out.getvalue(), fw_kwargs, env_args

    def test_order_and_check_at_the_end(self):
        code, calls, text, fw, env = self.run_main(restart=False)
        self.assertEqual(code, 0)
        # agentbox's manager is started (if down) only once the firewall and the lock are in place, and
        # before anything runs under it; the sshd file with the other root files.
        # Lingering, which starts the manager on a fresh setup, comes only after the drop-in is written,
        # so its first start goes through both checks with the limits.
        self.assertEqual(calls, ["preflight", "create", "homes", "groups", "automount", "lock",
                                 "wslconfig", "ports", "firewall", "tailscaled", "hidepid", "jobs", "sshd", "limits",
                                 "linger", "manager", "addresses", "install", "env", "settings", "codex", "service",
                                 "check"])
        self.assertNotIn("connect", calls)  # T3 Connect waits for a passing check
        self.assertEqual(fw.kwargs, {"wsl": True})
        self.assertEqual(env.args[1], {"DO_NOT_TRACK": "1", "T3CODE_PORT": "3873", "T3CODE_LAN": "false"})
        self.assertIn("laptop setup --connect", text)
        self.assertLess(text.index("crewbox login claude"), text.index("crewbox pair"))

    def test_new_limits_restart_agentboxs_services_not_wsl(self):
        # A new drop-in counts once agentbox's user manager restarts; that is not a WSL restart.
        code, calls, text, _, _ = self.run_main(restart=False, services=True)
        self.assertEqual(code, 0)
        self.assertEqual(calls[-3:], ["service", "restart services", "check"])
        self.assertNotIn("wsl --shutdown", text)

    def test_a_restart_is_said_never_done(self):
        code, calls, text, _, _ = self.run_main(restart=True)
        self.assertEqual(code, 0)
        self.assertNotIn("check", calls)
        self.assertIn("wsl --shutdown", text)
        self.assertIn("a training run too", text)

    def test_connect_only_after_check_passes(self):
        code, calls, text, _, _ = self.run_main(restart=False, a=args(connect=True), check_code=1)
        self.assertEqual(code, 1)
        self.assertEqual(calls, ["preflight", "check"])
        self.assertIn("T3 Connect stays off", text)
        code, calls, _, _, _ = self.run_main(restart=False, a=args(connect=True), check_code=0)
        self.assertEqual(code, 0)
        self.assertEqual(calls, ["preflight", "check", "connect"])


class Service(unittest.TestCase):
    def test_installs_the_service_without_connect(self):
        agent = mock.Mock(user="agentbox")
        agent.run.return_value = subprocess.CompletedProcess([], 0, "", "")
        with mock.patch.object(laptop_setup.apply, "t3_status", return_value={"service": {"installed": False}}), \
                mock.patch.object(laptop_setup.apply, "wait_for_t3"), contextlib.redirect_stdout(io.StringIO()):
            laptop_setup.ensure_service(agent)
        argv = agent.run.call_args.args[0]
        self.assertEqual(argv, ["t3", "service", "install"])
        self.assertNotIn("--connect", argv)

    def test_an_installed_service_is_left(self):
        agent = mock.Mock(user="agentbox")
        with mock.patch.object(laptop_setup.apply, "t3_status",
                               return_value={"service": {"installed": True, "installedVersion": "0.1.15"}}), \
                mock.patch.object(laptop_setup.apply, "t3_service_active", return_value=True), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            laptop_setup.ensure_service(agent)
        agent.run.assert_not_called()
        self.assertIn("t3@0.1.15", out.getvalue())


if __name__ == "__main__":
    unittest.main()
