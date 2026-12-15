"""`sudo crewbox ports approve <port> reach|blocked <note>`, `revoke` and `apply`."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import argparse
import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from crewbox import cli, config, firewall, ports
from crewbox.hostinfo import Account
from crewbox.ui import CrewboxError


class Approve(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.me = Account("member", os.getuid(), os.path.join(self.tmp.name, "home"))  # owns the old list
        os.makedirs(self.me.home)
        self.rules = os.path.join(self.tmp.name, "etc", "crewbox", "firewall.nft")
        self.root = True
        self.setup_calls = []
        self.agentbox = mock.Mock(pw_uid=1001, pw_dir="/home/agentbox")
        geteuid = lambda: 0 if self.root else 1000  # noqa: E731
        for patcher in (mock.patch.object(ports.hostinfo, "member_account", return_value=self.me),
                        mock.patch.object(config, "SYSTEM_DIR", os.path.dirname(self.rules)),
                        mock.patch.object(config, "PORTS_PATH", os.path.join(os.path.dirname(self.rules),
                                                                             "ports.json")),
                        mock.patch.object(config.os, "geteuid", side_effect=geteuid),
                        mock.patch.object(ports.os, "geteuid", side_effect=geteuid),
                        mock.patch.object(config.os, "chown"),
                        mock.patch.object(firewall, "RULES", self.rules),
                        mock.patch.object(ports.pwd, "getpwnam", return_value=self.agentbox),
                        mock.patch.object(ports.firewall, "setup", side_effect=self.setup_calls.append),
                        mock.patch.object(ports.launcher, "path", return_value="/home/member/crewbox/bin/crewbox")):
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            args = cli.build_parser().parse_args(["ports", *argv])
            ports.main(args)
        return out.getvalue()

    def test_parser_takes_the_choice(self):
        args = cli.build_parser().parse_args(["ports", "approve", "22", "blocked", "sshd"])
        self.assertEqual((args.port, args.agents, args.note), (22, "blocked", "sshd"))
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            cli.build_parser().parse_args(["ports", "approve", "22", "sshd"])  # the old form: no choice
        self.assertEqual(cli.COMMANDS[("ports", "apply")], "ports")

    def test_without_sudo_it_prints_the_root_command(self):
        self.root = False
        with self.assertRaises(CrewboxError) as caught:
            self.run_cli("approve", "8888", "reach", "web notebook")
        self.assertIn("sudo /home/member/crewbox/bin/crewbox ports approve 8888 reach 'web notebook'",
                      str(caught.exception))
        with self.assertRaises(CrewboxError) as caught:
            self.run_cli("revoke", "8888")
        self.assertIn("sudo /home/member/crewbox/bin/crewbox ports revoke 8888", str(caught.exception))
        self.assertFalse(os.path.exists(config.PORTS_PATH))

    def test_before_the_firewall_is_installed(self):
        with mock.patch("crewbox.launcher._on_wsl", return_value=False):
            text = self.run_cli("approve", "8888", "reach", "notebook")
        self.assertIn("will  approve port 8888: notebook; agents may reach", text)
        self.assertIn("sudo /home/member/crewbox/bin/crewbox server setup", text)
        self.assertEqual(config.port_choices(), {8888: ("notebook", "reach")})
        self.assertEqual(self.setup_calls, [])

    def test_a_change_loads_the_firewall_in_the_same_run(self):
        os.makedirs(os.path.dirname(self.rules), exist_ok=True)
        with open(self.rules, "w") as f:
            f.write(firewall.render(1001, [53]))
        self.run_cli("approve", "8888", "reach", "notebook")
        self.assertEqual(self.setup_calls, [1001])
        text = self.run_cli("approve", "8888", "reach", "notebook")
        self.assertIn("port 8888 is approved: notebook; agents may reach (already done)", text)
        text = self.run_cli("revoke", "8888")
        self.assertIn("will  take port 8888 (notebook; agents may reach) off the approved list", text)
        self.assertEqual(self.setup_calls, [1001, 1001, 1001])
        with open(config.PORTS_PATH) as f:
            self.assertEqual(json.load(f), {"ports": {}})

    def test_the_first_root_run_moves_a_members_old_list(self):
        legacy = config.legacy_ports_path(self.me)
        os.makedirs(os.path.dirname(legacy))
        with open(legacy, "w") as f:
            json.dump({"ports": {"22": {"note": "sshd", "agents": "blocked"}}}, f)
        text = self.run_cli("approve", "53", "reach", "systemd-resolved stub")
        self.assertIn("moved the approved ports from", text)
        self.assertIn("is no longer read", text)
        self.assertEqual(config.port_choices(), {22: ("sshd", "blocked"), 53: ("systemd-resolved stub", "reach")})

    def test_revoke_of_an_unknown_port(self):
        self.assertIn("not on the approved list", self.run_cli("revoke", "9999"))

    def test_bad_port_and_empty_note(self):
        with self.assertRaises(CrewboxError):
            ports.approve(argparse.Namespace(port=70000, agents="reach", note="x"))
        with self.assertRaises(CrewboxError):
            ports.approve(argparse.Namespace(port=80, agents="reach", note="  "))


class Apply(unittest.TestCase):
    def test_needs_root(self):
        with mock.patch.object(ports.os, "geteuid", return_value=1000), self.assertRaises(CrewboxError) as caught:
            ports.apply(argparse.Namespace(action="apply"))
        self.assertIn("ports apply", str(caught.exception))

    def test_as_root_it_moves_the_list_then_runs_the_firewall_step(self):
        agent = mock.Mock(pw_uid=1001, pw_dir="/home/agentbox")
        me = Account("member", 1000, "/home/member")
        with mock.patch.object(ports.os, "geteuid", return_value=0), \
                mock.patch.object(ports.pwd, "getpwnam", return_value=agent), \
                mock.patch.object(ports.hostinfo, "member_account", return_value=me), \
                mock.patch.object(ports, "migrate") as migrate, \
                mock.patch.object(ports.firewall, "setup") as setup:
            ports.apply(argparse.Namespace(action="apply"))
        migrate.assert_called_once_with(me)
        setup.assert_called_once_with(1001)


if __name__ == "__main__":
    unittest.main()
