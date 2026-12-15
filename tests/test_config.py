"""The host's approved ports, kept in /etc/crewbox where only root changes them."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import json
import os
import stat
import tempfile
import unittest
from unittest import mock

from crewbox import config
from crewbox.hostinfo import Account


class Ports(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.member = Account("member", os.geteuid(), os.path.join(self.tmp.name, "home"))
        os.makedirs(self.member.home)
        self.etc = os.path.join(self.tmp.name, "etc", "crewbox")
        self.root = False
        for patcher in (mock.patch.object(config, "member_account", return_value=self.member),
                        mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": os.path.join(self.tmp.name, "xdg")}),
                        mock.patch.object(config, "SYSTEM_DIR", self.etc),
                        mock.patch.object(config, "PORTS_PATH", os.path.join(self.etc, "ports.json")),
                        mock.patch.object(config.os, "geteuid", side_effect=lambda: 0 if self.root else 1000),
                        mock.patch.object(config.os, "chown")):
            patcher.start()
            self.addCleanup(patcher.stop)

    def legacy(self, data):
        # As the member, XDG_CONFIG_HOME; under sudo, the member's ~/.config.
        path = config.legacy_ports_path(self.member)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(data if isinstance(data, str) else json.dumps(data))
        return path

    def test_changes_need_root(self):
        with self.assertRaises(config.CrewboxError) as caught:
            config.approve_port(22, "sshd")
        self.assertIn("sudo", str(caught.exception))
        with self.assertRaises(config.CrewboxError):
            config.revoke_port(22)

    def test_approve_list_and_reapprove(self):
        self.root = True
        self.assertEqual(config.approved_ports(), {})
        what, path = config.approve_port(8888, "notebook", by="member")
        self.assertEqual(what, "added")
        self.assertEqual(path, config.PORTS_PATH)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644)
        config.approve_port(22, "sshd")
        self.assertEqual(config.approved_ports(), {22: "sshd", 8888: "notebook"})
        self.assertEqual(config.approve_port(22, "sshd")[0], "unchanged")
        self.assertEqual(config.approve_port(22, "openssh")[0], "updated")
        self.assertEqual(config.approved_ports()[22], "openssh")
        with open(path) as f:
            text = f.read()
        self.assertLess(text.index('"22"'), text.index('"8888"'))
        self.assertEqual(json.loads(text)["ports"]["8888"]["by"], "member")
        # Every member reads the same list, root or not.
        self.root = False
        self.assertEqual(config.approved_ports(), {22: "openssh", 8888: "notebook"})

    def test_revoke(self):
        self.root = True
        config.approve_port(46209, "cloudflared")
        config.approve_port(22, "sshd")
        self.assertEqual(config.revoke_port(46209)[0], "cloudflared")
        self.assertEqual(config.approved_ports(), {22: "sshd"})
        self.assertIsNone(config.revoke_port(46209)[0])  # already gone: nothing to do
        self.assertEqual(config.approved_ports(), {22: "sshd"})

    def test_each_port_is_reachable_or_blocked(self):
        # A choice per port; blocked is the default.
        self.root = True
        config.approve_port(22, "sshd")
        config.approve_port(53, "systemd-resolved", config.REACH)
        config.approve_port(8888, "notebook", config.BLOCKED)
        self.assertEqual(config.port_choices(), {22: ("sshd", "blocked"), 53: ("systemd-resolved", "reach"),
                                                 8888: ("notebook", "blocked")})
        self.assertEqual(config.reach_ports(), [53])
        self.assertEqual(config.approve_port(53, "systemd-resolved", config.REACH)[0], "unchanged")
        self.assertEqual(config.approve_port(53, "systemd-resolved", config.BLOCKED)[0], "updated")
        self.assertEqual(config.reach_ports(), [])
        with self.assertRaises(config.CrewboxError):
            config.approve_port(80, "web", "maybe")

    def test_a_member_falls_back_on_the_old_list_until_a_root_run(self):
        legacy = self.legacy({"ports": {"22": {"note": "sshd", "approved": "x"}, "53": {"note": "dns",
                                                                                      "agents": "reach"},
                                        "80": {"note": "web", "agents": "sure"}}})
        self.assertEqual(config.ports_source()[1], legacy)
        self.assertEqual(config.port_choices(), {22: ("sshd", "blocked"), 53: ("dns", "reach"),
                                                 80: ("web", "blocked")})
        self.assertEqual(config.reach_ports(), [53])
        # Root never reads a member's file except to move it.
        self.root = True
        self.assertEqual(config.ports_source(), ({}, None))

    def test_the_first_root_run_moves_the_old_list(self):
        self.root = True
        legacy = self.legacy({"ports": {"22": {"note": "sshd", "agents": "blocked"}, "x": {}, "53": "odd",
                                        "53000": {"note": "dns", "agents": "reach"}}})
        self.assertEqual(config.migrate_ports(self.member), ("moved", legacy))
        with open(config.PORTS_PATH) as f:
            moved = json.load(f)["ports"]
        self.assertEqual(moved, {"22": {"note": "sshd", "agents": "blocked"},
                                 "53000": {"note": "dns", "agents": "reach"},
                                 "53": {"note": "", "agents": "blocked"}})
        self.assertTrue(os.path.exists(legacy))  # left for its owner to delete
        self.assertEqual(config.migrate_ports(self.member), ("stale", legacy))  # the host's list wins from now on
        self.root = False
        self.assertEqual(config.ports_source()[1], config.PORTS_PATH)
        self.assertEqual(config.reach_ports(), [53000])

    def test_nothing_to_move(self):
        self.root = True
        self.assertIsNone(config.migrate_ports(self.member))

    def test_root_reads_the_old_list_safely(self):
        # A link or a pipe in the member's config can't make root read another file or hang.
        target = os.path.join(self.tmp.name, "secret")
        with open(target, "w") as f:
            f.write('{"ports": {"22": {"note": "x", "agents": "reach"}}}')
        self.root = True
        legacy = config.legacy_ports_path(self.member)
        os.makedirs(os.path.dirname(legacy))
        os.symlink(target, legacy)
        with self.assertRaises(config.CrewboxError):
            config.migrate_ports(self.member)
        os.unlink(legacy)
        os.mkfifo(legacy)
        with self.assertRaises(config.CrewboxError) as caught:
            config.migrate_ports(self.member)
        self.assertIn("not a regular file", str(caught.exception))
        os.unlink(legacy)
        self.legacy("{}")
        with self.assertRaises(config.CrewboxError) as caught:
            config.migrate_ports(Account("other", self.member.uid + 1, self.member.home))
        self.assertIn("belongs to uid", str(caught.exception))
        self.assertFalse(os.path.exists(config.PORTS_PATH))

    def test_the_list_must_be_roots_alone(self):
        self.assertIn("missing", config.ports_file_problem())
        self.root = True
        config.approve_port(22, "sshd")
        # In the test the files are the tester's, which is what a real problem looks like.
        problem = config.ports_file_problem()
        if os.geteuid() != 0:
            self.assertIn("not root's alone", problem)


if __name__ == "__main__":
    unittest.main()
