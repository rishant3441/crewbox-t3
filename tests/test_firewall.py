"""The agentbox firewall and tailscaled's socket."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import contextlib
import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from crewbox import firewall, hostinfo
from crewbox.ui import CrewboxError

FIREWALL_GATE = "/usr/bin/python3 -I /etc/crewbox/firewall-refresh.py gate"

# `sudo nft list table inet crewbox` on a test server (nftables 1.0.2).
NFT_LIST = """table inet crewbox {
	set reach_tcp {
		type inet_service
		elements = { 53, 3773 }
	}

	chain output {
		type filter hook output priority filter; policy accept;
		meta skuid 1001 jump agentbox_out
	}

	chain agentbox_out {
		ct state established,related accept
		fib daddr type local jump to_host
	}

	chain to_host {
		ip daddr 127.0.0.53 meta l4proto { tcp, udp } th dport 53 accept
		tcp dport 3773 accept comment "T3"
		tcp dport @reach_tcp accept
		ct mark set ct mark | 0x01000000 accept
	}

	chain agentbox_own {
		socket cgroupv2 level 2 "user.slice/user-1001.slice" accept
	}
}
"""


# A rules file with the marks the script's `loaded()` and `decide()` look for (uid 1001).
RULES_WITH_MARKS = ("table inet crewbox {\n\tset public4 { type ipv4_addr; }\n\tchain output {\n"
                    "\t\tmeta skuid 1001 jump agentbox_out\n\t}\n}\n")

class Render(unittest.TestCase):
    def test_rules(self):
        text = firewall.render(1001, [8888, 53])
        self.assertIn("meta skuid 1001 jump agentbox_out", text)
        # Never a negated uid test: the kernel's own packets (IPv6 neighbor discovery) have no uid, so
        # `!= 1001` wouldn't match them and they'd fall through to agentbox's rules.
        self.assertNotIn("skuid !=", text)
        output = text[text.index("chain output {"):text.index("chain agentbox_out {")]
        self.assertEqual([l.strip() for l in output.splitlines()[1:] if l.strip() and not l.strip().startswith("#")],
                         ["type filter hook output priority filter; policy accept;",
                          "meta skuid 1001 jump agentbox_out", "}"])
        self.assertIn("elements = { 53, 8888 }", text)
        # No rule for T3's port. T3 is one of agentbox's own listeners.
        self.assertNotIn("T3", text.split("chain agentbox_own")[0].replace("T3's among them", ""))
        self.assertNotIn("3773", text)
        self.assertIn("ip daddr 127.0.0.53 meta l4proto { tcp, udp } th dport 53 accept", text)
        self.assertIn("100.64.0.0/10", text)  # Tailscale's addresses
        self.assertIn("meta nfproto ipv6 goto refuse", text)  # No IPv6 off the host
        self.assertIn("ct mark set ct mark or 0x01000000 accept", text)
        self.assertIn("reject with icmpx admin-prohibited", text)
        self.assertIn("meta nfproto ipv6 meta l4proto tcp reject with tcp reset", text)
        # The table is replaced in one transaction: made if missing, deleted, made again.
        self.assertLess(text.index("delete table inet crewbox"), text.index("table inet crewbox {"))
        self.assertEqual(firewall.parse_reach(text), [53, 8888])

    def test_no_reach_ports_leaves_the_set_empty(self):
        text = firewall.render(1001, [])
        self.assertNotIn("elements", text)
        self.assertEqual(firewall.parse_reach(text), [])
        self.assertNotIn("tcp dport 4000", text)

    def test_own_rule_and_units(self):
        self.assertIn('socket cgroupv2 level 2 "user.slice/user-1001.slice" accept', firewall.render_own(1001))
        units = firewall.render_units(1001)
        main = units["/etc/systemd/system/crewbox-firewall.service"]
        own = units["/etc/systemd/system/crewbox-firewall-own.service"]
        self.assertIn("ExecStart=/usr/sbin/nft -f /etc/crewbox/firewall.nft", main)
        self.assertIn("Before=network-pre.target", main)
        self.assertIn("WantedBy=sysinit.target", main)
        self.assertIn("BindsTo=user@1001.service", own)
        self.assertIn("WantedBy=user@1001.service", own)

    def test_wsl_variant(self):
        # WSL's kernel has no `socket` and no IPv6 `fib`.
        text = firewall.render(1001, [53, 8888], wsl=True)
        self.assertNotIn("socket", text.replace("# ", "").replace("socket's", "").replace("a socket", ""))
        self.assertNotIn("fib ", text)
        self.assertIn("meta skuid 1001 jump agentbox_out", text)
        # A negated uid test sends ownerless packets on (an early version broke IPv6 that way): only in the answer
        # chain, which sees nothing but answers to agentbox's own connections to this host.
        self.assertEqual(text.count("skuid !="), 1)
        self.assertLess(text.index("chain answer {"), text.index("skuid !="))
        self.assertLess(text.index("skuid !="), text.index("chain not_agentbox {"))
        self.assertEqual(firewall.parse_reach(text), [53, 8888])
        self.assertNotIn("3773", text)
        self.assertNotIn("3873", text)
        output = text[text.index("chain output {"):text.index("chain answer {")]
        rules = [l.strip() for l in output.splitlines()[1:] if l.strip() and not l.strip().startswith("#")]
        # A listener's answer to agentbox's connection is judged first; only TCP, only "established" (the
        # firewall's own refusals are "related", and must reach agentbox).
        self.assertEqual(rules, ["type filter hook output priority filter; policy accept;",
                                 "ct direction reply ct state established ct mark & 0x01000000 == 0x01000000 "
                                 "meta l4proto tcp jump answer",
                                 "meta skuid 1001 jump agentbox_out", "}"])
        # agentbox's own listener's first answer marks the connection; after that a packet with no owner
        # passes; another account's never does, and an unmarked one with no owner is locked.
        answer = text[text.index("chain answer {"):text.index("chain not_agentbox {")]
        self.assertEqual([l.strip() for l in answer.splitlines()[1:] if l.strip() and l.strip() != "}"],
                         ["meta skuid 1001 ct mark set ct mark or 0x02000000 accept",
                          "meta skuid != 1001 goto not_agentbox",
                          "ct mark & 0x02000000 == 0x02000000 accept",
                          "goto not_agentbox"])
        locked = text[text.index("chain not_agentbox {"):text.index("chain agentbox_out {")]
        self.assertEqual([l.strip() for l in locked.splitlines()[1:] if l.strip() and l.strip() != "}"],
                         ["update @not_own4 { ip saddr . tcp sport }", "update @not_own6 { ip6 saddr . tcp sport }",
                          "drop"])
        self.assertEqual(firewall.ANSWERED_MARK & 0x00ff0000, 0)  # Tailscale's bits
        self.assertEqual(firewall.ANSWERED_MARK & firewall.OWN_MARK, 0)
        out = text[text.index("chain agentbox_out {"):text.index("chain to_host {")]
        lines = [l.strip() for l in out.splitlines()[1:-1] if l.strip() and not l.strip().startswith("#")]
        self.assertEqual(lines[:4], ["ip daddr . tcp dport @not_own4 goto refuse",
                                     "ip6 daddr . tcp dport @not_own6 goto refuse",
                                     "ip daddr @public4 goto refuse",
                                     "ct state established,related accept"])
        self.assertIn('meta oifname "lo" jump to_host', lines)
        self.assertIn("ip daddr { 127.0.0.53, 10.255.255.254, 100.100.100.100 } meta l4proto { tcp, udp } "
                      "th dport 53 accept", lines)
        self.assertLess(lines.index('meta oifname "lo" jump to_host'), lines.index("meta nfproto ipv6 goto refuse"))
        to_host = text[text.index("chain to_host {"):text.index("chain refuse {")]
        self.assertIn("tcp dport @reach_tcp accept", to_host)
        self.assertIn("meta l4proto tcp ct mark set ct mark or 0x01000000 accept", to_host)
        self.assertIn("goto refuse", to_host)  # UDP and the rest to the host, but DNS
        self.assertIn("timeout 60s", text)
        units = firewall.render_units(1001, wsl=True)
        units = {path: text for path, text in units.items() if "refresh" not in path}
        self.assertEqual(list(units), ["/etc/systemd/system/crewbox-firewall.service"])
        self.assertEqual(list(firewall.wanted_files(1001, [53], wsl=True)),
                         ["/etc/crewbox/firewall.nft", "/etc/crewbox/firewall-refresh.py",
                          "/etc/systemd/system/crewbox-firewall.service",
                          "/etc/systemd/system/crewbox-firewall-refresh.service",
                          "/etc/systemd/system/crewbox-firewall-refresh.timer"])
        self.assertEqual(firewall.unit_names(True), ("crewbox-firewall.service",))

    def test_parse_reach_reads_nft_list(self):
        self.assertEqual(firewall.parse_reach(NFT_LIST), [53, 3773])
        self.assertIsNone(firewall.parse_reach("table inet other {}"))
        self.assertIsNone(firewall.parse_reach("set reach_tcp {\n elements = { ssh }\n}"))

    def test_t3_port(self):
        self.assertEqual(firewall.parse_t3_port('{"origin": "http://127.0.0.1:3773", "pid": 5}'), 3773)
        self.assertEqual(firewall.parse_t3_port('{"port": 4100}'), 4100)
        self.assertEqual(firewall.parse_t3_port(None), firewall.T3_DEFAULT_PORT)
        self.assertEqual(firewall.parse_t3_port("{oops"), firewall.T3_DEFAULT_PORT)
        self.assertEqual(firewall.parse_t3_port('{"port": 99999}'), firewall.T3_DEFAULT_PORT)


class Acl(unittest.TestCase):
    def test_denial_added_to_a_folder_without_an_acl(self):
        # What an early version wrote on tailscaled's socket folder (mode 755): user::rwx user:1001:---
        # group::r-x mask::r-x other::r-x.
        entries = firewall.with_denial(None, 0o755, 1001)
        blob = firewall.acl_blob(entries)
        self.assertEqual(sorted(firewall.acl_entries(blob)), sorted([
            (firewall.USER_OBJ, 7, firewall.NO_ID), (firewall.USER, 0, 1001), (firewall.GROUP_OBJ, 5, firewall.NO_ID),
            (firewall.MASK, 5, firewall.NO_ID), (firewall.OTHER, 5, firewall.NO_ID)]))
        self.assertEqual(blob[:4], b"\x02\x00\x00\x00")

    def test_denial_keeps_other_entries(self):
        current = [(firewall.USER_OBJ, 7, firewall.NO_ID), (firewall.USER, 7, 1002), (firewall.GROUP_OBJ, 5, firewall.NO_ID),
                   (firewall.MASK, 7, firewall.NO_ID), (firewall.OTHER, 5, firewall.NO_ID)]
        entries = firewall.with_denial(current, 0o755, 1001)
        self.assertIn((firewall.USER, 7, 1002), entries)
        self.assertIn((firewall.USER, 0, 1001), entries)
        self.assertIn((firewall.MASK, 7, firewall.NO_ID), entries)
        self.assertEqual(len([e for e in entries if e[0] == firewall.MASK]), 1)

    def test_close_tailscaled(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = os.path.join(tmp, "socket")
            os.mkdir(folder)
            sock_path = os.path.join(folder, "tailscaled.sock")
            server = socket.socket(socket.AF_UNIX)
            server.bind(sock_path)
            self.addCleanup(server.close)
            written = {}

            def setxattr(path, name, value):
                written[path] = value

            out = io.StringIO()
            with mock.patch.object(firewall, "TAILSCALE_SOCKETS", (sock_path,)), \
                    mock.patch.object(firewall.os, "getxattr", side_effect=lambda p, n: written.get(p) or
                                      (_ for _ in ()).throw(OSError(61, "No data"))), \
                    mock.patch.object(firewall.os, "setxattr", side_effect=setxattr), \
                    contextlib.redirect_stdout(out):
                self.assertTrue(firewall.close_tailscaled(1001))
                self.assertFalse(firewall.close_tailscaled(1001))
            self.assertIn("will  close tailscaled's socket", out.getvalue())
            self.assertIn("(already done)", out.getvalue())
            self.assertTrue(any(e == (firewall.USER, 0, 1001) for e in firewall.acl_entries(written[folder])))

    def test_no_tailscaled_no_change(self):
        with mock.patch.object(firewall, "TAILSCALE_SOCKETS", ("/nonexistent/tailscaled.sock",)):
            self.assertFalse(firewall.close_tailscaled(1001))


class Setup(unittest.TestCase):
    """`server setup`'s firewall step: says what it will change, then on a second run that it's done."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = self.tmp.name
        # agentbox's home, with the runtime file an agent can rewrite: setup must never read it.
        self.home = os.path.join(t, "agentbox")
        os.makedirs(os.path.join(self.home, ".t3", "userdata"))
        with open(os.path.join(self.home, ".t3", "userdata", "server-runtime.json"), "w") as f:
            json.dump({"origin": "http://127.0.0.1:22", "port": 22}, f)
        os.makedirs(os.path.join(t, "cgroup", "user.slice", "user-1001.slice"))
        self.live = None
        self.enabled = False
        self.others = {}
        self.calls = []
        self.state_path = os.path.join(t, "etc", "crewbox", "public-address.json")
        self.lookup_works = True
        for name, value in {"RULES": os.path.join(t, "etc", "crewbox", "firewall.nft"),
                            "OWN_RULES": os.path.join(t, "etc", "crewbox", "firewall-own.nft"),
                            "REFRESH_SCRIPT": os.path.join(t, "etc", "crewbox", "firewall-refresh.py"),
                            "PUBLIC_STATE": self.state_path,
                            "UNIT_DIR": os.path.join(t, "systemd"), "CGROUP_ROOT": os.path.join(t, "cgroup")}.items():
            patcher = mock.patch.object(firewall, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        os.makedirs(os.path.join(t, "systemd"))
        for patcher in (mock.patch.object(firewall, "_system", side_effect=self.system),
                        mock.patch.object(firewall.hostinfo, "is_wsl", return_value=False),  # a test server's rules
                        mock.patch.object(firewall.os, "chown"),
                        mock.patch.object(firewall, "root_owned", side_effect=os.path.exists),
                        mock.patch.object(firewall.config, "reach_ports", return_value=[53])):
            patcher.start()
            self.addCleanup(patcher.stop)

    def system(self, argv, input=None):
        self.calls.append(argv)
        out, code = "", 0
        if argv[:2] == ["nft", "-c"]:
            pass
        elif argv[:2] == ["nft", "-f"]:
            self.live = input
        elif argv[:2] == ["nft", "list"]:
            out, code = (self.live or ""), (0 if self.live else 1)
        elif argv[:2] == ["systemctl", "enable"]:
            self.enabled = True
        elif argv[:2] == ["systemctl", "is-enabled"] and argv[2] in firewall.OTHER_FIREWALLS:
            out = self.others.get(argv[2], "disabled") + "\n"
        elif argv[:2] == ["systemctl", "is-active"] and argv[2] in firewall.OTHER_FIREWALLS:
            out = "inactive\n"
        elif argv[:2] == ["systemctl", "is-enabled"]:
            out = ("enabled\n" if self.enabled else "disabled\n") * (len(argv) - 2)
        elif argv[:2] == ["systemctl", "is-active"]:
            out = "active\n"
        elif argv == ["systemctl", "start", firewall.REFRESH_UNIT] and self.lookup_works:
            # The refresh unit looks the address up and keeps it in its state file (root's).
            with open(self.state_path, "w") as f:
                json.dump({"addresses": ["1.2.3.4"], "checked": 1}, f)
        return subprocess.CompletedProcess(argv, code, out, "")

    def run_setup(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            did = firewall.setup(1001)
        return did, out.getvalue()

    def test_first_run_then_already_done(self):
        did, text = self.run_setup()
        self.assertTrue(did)
        self.assertIn("will  write", text)
        self.assertIn("will  enable crewbox-firewall.service", text)
        self.assertIn("will  load the firewall", text)
        self.assertLess(text.index("will  write"), text.index("done  the agentbox firewall is on"))
        self.assertIn('socket cgroupv2 level 2 "user.slice/user-1001.slice"', self.live)
        self.assertIn("elements = { 53 }", self.live)
        self.assertEqual(stat.S_IMODE(os.stat(firewall.RULES).st_mode), 0o644)
        loads = len([c for c in self.calls if c[:2] == ["nft", "-f"]])

        did, text = self.run_setup()
        self.assertFalse(did)
        self.assertNotIn("will ", text)
        self.assertIn("(already done)", text)
        self.assertEqual(len([c for c in self.calls if c[:2] == ["nft", "-f"]]), loads)  # nothing loaded again

    def test_a_changed_choice_reloads(self):
        self.run_setup()
        with mock.patch.object(firewall.config, "reach_ports", return_value=[53, 8888]):
            did, text = self.run_setup()
        self.assertTrue(did)
        self.assertIn("ports 53, 8888", text)
        self.assertEqual(firewall.parse_reach(self.live), [53, 8888])

    def test_nothing_agentbox_can_write_is_read(self):
        # Every file setup opens is root's (the rule files, the units, the cgroup folder);
        # nothing in agentbox's home, where an agent rewrote T3's runtime file to port 22.
        opened = []
        real_open, real_os_open = open, os.open

        def spy_open(path, *a, **k):
            opened.append(os.fspath(path))
            return real_open(path, *a, **k)

        def spy_os_open(path, *a, **k):
            opened.append(os.fspath(path))
            return real_os_open(path, *a, **k)
        with mock.patch("builtins.open", spy_open), mock.patch.object(firewall.os, "open", spy_os_open):
            self.run_setup()
        self.assertTrue(opened)
        self.assertFalse([p for p in opened if p.startswith(self.home)])
        roots = (os.path.dirname(firewall.RULES), firewall.UNIT_DIR)
        self.assertEqual([p for p in opened if not p.startswith(roots)], [])
        self.assertNotIn("dport 22", self.live)
        self.assertNotIn("T3", self.live.replace("T3's among them", ""))
        # Nothing in the module reads T3's runtime file as root any more.
        import inspect
        self.assertNotIn("agent_home", inspect.signature(firewall.setup).parameters)
        self.assertFalse(hasattr(firewall, "t3_port"))
        for name in ("setup", "load", "live_problem", "wanted_files", "render"):
            self.assertNotIn("server-runtime", inspect.getsource(getattr(firewall, name)))

    def test_an_old_live_table_with_the_t3_rule_is_reloaded(self):
        self.run_setup()
        self.live = self.live.replace("tcp dport @reach_tcp accept",
                                      'tcp dport 3773 accept comment "T3"\n\t\ttcp dport @reach_tcp accept')
        did, text = self.run_setup()
        self.assertTrue(did)
        self.assertIn("still has the rule for T3's port", text)

    def test_an_enabled_nftables_service_is_a_warning(self):
        self.others = {"nftables.service": "enabled"}
        real_read = firewall._read
        with mock.patch.object(firewall, "_read", side_effect=lambda p: "#!/usr/sbin/nft -f\nflush ruleset\n"
                               if p == firewall.NFTABLES_CONF else real_read(p)):
            _, text = self.run_setup()
        self.assertIn("WARN  nftables.service is enabled", text)
        self.assertIn("flush ruleset", text)
        self.assertIn("sudo systemctl disable --now nftables.service", text)

    def test_a_flushed_table_is_loaded_again(self):
        self.run_setup()
        self.live = None  # someone ran `nft flush ruleset`
        did, text = self.run_setup()
        self.assertTrue(did)
        self.assertIn("the table isn't loaded", text)

    def test_without_the_slice_the_own_rule_waits_for_its_unit(self):
        os.rmdir(os.path.join(firewall.CGROUP_ROOT, "user.slice", "user-1001.slice"))
        self.run_setup()
        self.assertNotIn("socket cgroupv2", self.live)

    def test_wsl_setup_loads_one_unit_and_no_own_rule(self):
        out = io.StringIO()
        real = self.system

        def system(argv, input=None):
            if argv[:2] == ["systemctl", "is-enabled"] and argv[2:] == [firewall.UNIT, firewall.REFRESH_TIMER]:
                self.calls.append(argv)
                return subprocess.CompletedProcess(argv, 0, ("enabled\n" if self.enabled else "disabled\n") * 2, "")
            return real(argv, input)
        with mock.patch.object(firewall, "_system", side_effect=system), contextlib.redirect_stdout(out):
            did = firewall.setup(1001, wsl=True)
        text = out.getvalue()
        self.assertTrue(did)
        self.assertIn("jump answer", self.live)
        self.assertNotIn("socket cgroupv2", self.live)
        self.assertIn(["systemctl", "enable", firewall.UNIT, firewall.REFRESH_TIMER], self.calls)
        self.assertNotIn(firewall.OWN_UNIT, " ".join(" ".join(c) for c in self.calls))
        self.assertFalse(os.path.exists(firewall.OWN_RULES))
        self.assertIn("will  enable crewbox-firewall.service (loads the rules at boot) and "
                      "crewbox-firewall-refresh.timer (every minute)", text)
        # A test server's table loaded on a WSL laptop is reloaded.
        self.assertIsNone(firewall.live_problem(1001, [53], wsl=True))
        self.live = firewall.render(1001, [53]) + firewall.render_own(1001)
        self.assertIn("isn't the WSL variant", firewall.live_problem(1001, [53], wsl=True))
        # An early version's WSL rules locked agentbox out of its own listener after it closed a connection.
        self.live = firewall.render(1001, [53], wsl=True).replace(
            "ct mark & 0x02000000 == 0x02000000 accept", "accept")
        self.assertIn("own listeners", firewall.live_problem(1001, [53], wsl=True))

    def test_rules_nft_rejects_are_never_written(self):
        def rejecting(argv, input=None):
            if argv[:2] == ["nft", "-c"]:
                return subprocess.CompletedProcess(argv, 1, "", "Error: Could not process rule")
            return self.system(argv, input)
        firewall._system.side_effect = rejecting
        with self.assertRaises(CrewboxError) as caught, contextlib.redirect_stdout(io.StringIO()):
            firewall.setup(1001)
        self.assertIn("nothing was changed", str(caught.exception))
        self.assertFalse(os.path.exists(firewall.RULES))
        self.assertIsNone(self.live)

    def test_a_load_failure_stops(self):
        def failing(argv, input=None):
            if argv[:2] == ["nft", "-f"]:
                return subprocess.CompletedProcess(argv, 1, "", "Error: syntax error")
            return self.system(argv, input)
        firewall._system.side_effect = failing
        with self.assertRaises(CrewboxError), contextlib.redirect_stdout(io.StringIO()):
            firewall.setup(1001)


class Judge(unittest.TestCase):
    def test_refused(self):
        refused = {"result": "EHOSTUNREACH", "ms": 0}
        self.assertEqual(firewall.judge_refused("gw", refused, {"result": "connected"})[0], "PASS")
        self.assertEqual(firewall.judge_refused("gw", refused, {"result": "ECONNREFUSED"})[0], "PASS")
        self.assertEqual(firewall.judge_refused("gw", refused, {"result": "timeout"})[0], "PASS")
        self.assertEqual(firewall.judge_refused("gw", refused, {"result": "EHOSTUNREACH"})[0], "WARN")
        result, detail = firewall.judge_refused("gw", {"result": "connected", "ms": 1}, {"result": "connected"})
        self.assertEqual(result, "FAIL")
        self.assertIn("ports apply", detail)
        self.assertEqual(firewall.judge_refused("gw", {"result": "ECONNREFUSED", "ms": 1}, None)[0], "FAIL")
        self.assertEqual(firewall.judge_refused("gw", None, None)[0], "FAIL")

    def test_own(self):
        self.assertEqual(firewall.judge_own("T3", {"result": "connected"}, {"result": "connected"})[0], "PASS")
        result, detail = firewall.judge_own("T3", {"result": "EHOSTUNREACH"}, {"result": "connected"})
        self.assertEqual(result, "FAIL")
        self.assertIn(firewall.OWN_UNIT, detail)
        # WSL has no own-listener unit: the text says what does refuse it there.
        result, detail = firewall.judge_own("T3", {"result": "EHOSTUNREACH"}, {"result": "connected"}, wsl=True)
        self.assertEqual(result, "FAIL")
        self.assertNotIn(firewall.OWN_UNIT, detail)
        self.assertIn("ports apply", detail)
        self.assertIn("a minute", detail)
        self.assertIn("own listener", detail)
        self.assertEqual(firewall.judge_own("T3", {"result": "ECONNREFUSED"}, {"result": "ECONNREFUSED"})[0], "WARN")

    def test_own_control_trusts_ss_not_the_runtime_file(self):
        # An agent can write port 22 into T3's runtime file; ss shows who really listens there.
        L = hostinfo.Listener
        listeners = [L("0.0.0.0", 22, "all", uid=0), L("127.0.0.1", 3773, "loopback", uid=1001),
                     L("127.0.0.1", 45661, "loopback", uid=1001), L("127.0.0.1", 5432, "loopback", uid=1000)]
        self.assertEqual(firewall.own_control(listeners, 1001, 3773), ("T3's port 127.0.0.1:3773", "127.0.0.1", 3773))
        label, address, port = firewall.own_control(listeners, 1001, 22)
        self.assertEqual((address, port), ("127.0.0.1", 3773))  # not 22: sshd is root's
        self.assertTrue(label.startswith("agentbox's own listener"))
        # A port agentbox shares with another account isn't its own.
        shared = [L("127.0.0.1", 3773, "loopback", uid=1001), L("::1", 3773, "loopback", uid=1000)]
        self.assertIsNone(firewall.own_control(shared, 1001, 3773))
        self.assertEqual(firewall.own_control([L("::", 8080, "all", uid=1001)], 1001, None)[1:], ("::1", 8080))
        self.assertIsNone(firewall.own_control([L("192.168.1.5", 8080, "other", uid=1001)], 1001, 8080))

    def test_tailscaled(self):
        self.assertEqual(firewall.judge_tailscaled("s", {"result": "EACCES"})[0], "PASS")
        self.assertEqual(firewall.judge_tailscaled("s", {"result": "connected"})[0], "FAIL")

    def test_files(self):
        wanted = firewall.wanted_files(1001, [53], wsl=False)
        mine = {p: True for p in wanted}
        on = ["enabled", "enabled"]

        def judge(found=None, owned=mine, expected=(53,), units=on):
            return firewall.judge_files(dict(wanted, **(found or {})), owned, list(expected), units, wanted)
        self.assertEqual(judge()[0], "PASS")
        self.assertEqual(judge({firewall.RULES: None})[0], "FAIL")
        self.assertEqual(judge(owned=dict(mine, **{firewall.RULES: False}))[0], "FAIL")
        result, detail = judge(expected=(53, 8888))
        self.assertEqual(result, "FAIL")
        self.assertIn("ports apply", detail)
        self.assertEqual(judge(units=["enabled", "disabled"])[0], "FAIL")
        # Rules from an older crewbox (an early version's) fail, even with the same ports.
        rules = wanted[firewall.RULES]
        old = rules.replace("meta skuid 1001 jump agentbox_out\n\t}\n\n\tchain agentbox_out {",
                            "meta skuid != 1001 return")
        result, detail = judge({firewall.RULES: old})
        self.assertEqual(result, "FAIL")
        self.assertIn("ports apply", detail)
        # The own rule and both units are compared too. Widened to every account's listeners:
        own = wanted[firewall.OWN_RULES].replace('level 2 "user.slice/user-1001.slice"', 'level 1 "user.slice"')
        result, detail = judge({firewall.OWN_RULES: own})
        self.assertEqual(result, "FAIL")
        self.assertIn(firewall.OWN_RULES, detail)
        unit = os.path.join(firewall.UNIT_DIR, firewall.OWN_UNIT)
        self.assertEqual(judge({unit: wanted[unit].replace("BindsTo", "Wants")})[0], "FAIL")
        self.assertEqual(judge({unit: None})[0], "FAIL")
        self.assertEqual(judge(owned=dict(mine, **{unit: False}))[0], "FAIL")

    def test_other_firewalls(self):
        def run(states):
            return lambda argv: subprocess.CompletedProcess(argv, 0, states.get((argv[1], argv[2]), "") + "\n", "")
        self.assertEqual(firewall.other_firewalls(run({})), [])
        self.assertEqual(firewall.judge_other_firewalls([])[0], "PASS")
        with mock.patch.object(firewall, "_read", return_value="flush ruleset\n"):
            found = firewall.other_firewalls(run({("is-enabled", "nftables.service"): "enabled"}))
        self.assertEqual(len(found), 1)
        self.assertIn("flush ruleset", found[0])
        self.assertEqual(firewall.judge_other_firewalls(found)[0], "WARN")
        found = firewall.other_firewalls(run({("is-active", "firewalld.service"): "active",
                                              ("is-enabled", "firewalld.service"): "disabled"}))
        self.assertIn("firewalld.service is active", found[0])
        # Not found on this host: systemctl prints nothing on stdout.
        self.assertEqual(firewall.other_firewalls(run({("is-enabled", "firewalld.service"): ""})), [])

    def test_gateway(self):
        route = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
                 "wlan0\t00000000\tFE01A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
                 "wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n")
        self.assertEqual(firewall.default_gateway(route), "192.168.1.254")
        self.assertIsNone(firewall.default_gateway(route.splitlines()[0]))

    def test_gateway6(self):
        route = ("00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
                 "fe800000000000000000000000000001 00000258 00000001 00000000 00450003 wlan0\n"
                 "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 "
                 "00000000000000000000000000000000 00000100 00000001 00000000 00000001 wlan0\n")
        self.assertEqual(firewall.default_gateway6(route), "fe80::1%wlan0")
        self.assertIsNone(firewall.default_gateway6(route.splitlines()[1]))

    def test_host_ipv6(self):
        # The first rules refused the kernel's neighbor discovery; the host lost IPv6.
        # Measured on a test server: the router drops the datagram (timeout, 5 s); an address no one has on
        # the LAN's prefix gives EHOSTUNREACH after 3 s, as the router did while the first rules were on.
        self.assertEqual(firewall.judge_host_ipv6({"result": "timeout"})[0], "PASS")
        self.assertEqual(firewall.judge_host_ipv6({"result": "ECONNREFUSED"})[0], "PASS")
        result, detail = firewall.judge_host_ipv6({"result": "EHOSTUNREACH"})
        self.assertEqual(result, "FAIL")
        self.assertIn("neighbor discovery", detail)
        self.assertEqual(firewall.judge_host_ipv6({"result": "EACCES"})[0], "WARN")

    def test_blocked_listener_prefers_ssh(self):
        L = hostinfo.Listener
        listeners = [L("127.0.0.1", 18081, "loopback", uid=1000), L("0.0.0.0", 22, "all", uid=0),
                     L("127.0.0.1", 3773, "loopback", uid=1001), L("127.0.0.53", 53, "loopback", uid=102)]
        self.assertEqual(firewall.blocked_listener(listeners, set(), 1001), 22)
        self.assertEqual(firewall.blocked_listener(listeners, {22}, 1001), 18081)
        self.assertIsNone(firewall.blocked_listener(listeners[2:], set(), 1001))


class PublicAddress(unittest.TestCase):
    """This network's public address refused to agentbox, kept current by a timer that also loads the table
    again if it's gone. The address is never printed."""

    def test_rules_refuse_the_set_and_loopback_off_lo(self):
        for on_wsl in (False, True):
            text = firewall.render(1001, [53], wsl=on_wsl)
            self.assertIn("set public4 {\n\t\ttype ipv4_addr\n", text)
            out = text[text.index("chain agentbox_out {"):]
            self.assertLess(out.index("ip daddr @public4 goto refuse"), out.index("ct state established,related"))
        server = firewall.render(1001, [53])
        out = server[server.index("chain agentbox_out {"):]
        # A loopback address leaving by another device is refused before the fib test sees it.
        self.assertIn('ip daddr 127.0.0.0/8 meta oifname != "lo" goto refuse', out)
        self.assertIn('ip6 daddr ::1 meta oifname != "lo" goto refuse', out)
        self.assertLess(out.index("127.0.0.0/8"), out.index("fib daddr type local"))
        wsl_text = firewall.render(1001, [53], wsl=True)
        out = wsl_text[wsl_text.index("chain agentbox_out {"):]
        self.assertLess(out.index('oifname "lo" jump to_host'), out.index("ip daddr 127.0.0.0/8 goto refuse"))

    def test_state_and_fill(self):
        state = json.dumps({"addresses": ["8.8.8.8", "192.168.1.1", "203.0.113.7", "nonsense", "1.1.1.1"]})
        self.assertEqual(firewall.public_addresses(state), ["8.8.8.8", "1.1.1.1"])  # global ones only
        self.assertEqual(firewall.public_addresses(None), [])
        self.assertEqual(firewall.public_addresses("[1, 2]"), [])
        self.assertEqual(firewall.fill_text([]), "flush set inet crewbox public4\n")
        self.assertEqual(firewall.fill_text(["8.8.8.8"]),
                         "flush set inet crewbox public4\nadd element inet crewbox public4 { 8.8.8.8 }\n")

    def test_lookup(self):
        class Answer(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        tried = []

        def urlopen(answers):
            def opener(url):
                tried.append(url)
                answer = answers.pop(0)
                if isinstance(answer, Exception):
                    raise answer
                return Answer(answer.encode())
            return opener
        trace = "fl=1\nh=1.1.1.1\nip=8.8.4.4\nts=1\n"
        self.assertEqual(firewall.lookup_public(urlopen([trace])), "8.8.4.4")
        self.assertEqual(firewall.lookup_public(urlopen([OSError("down"), trace])), "8.8.4.4")
        self.assertEqual(tried[-2:], list(firewall.PUBLIC_SOURCES))
        self.assertIsNone(firewall.lookup_public(urlopen(["ip=2001:db8::1\n", "ip=10.0.0.1\n"])))
        self.assertTrue(all(u.startswith("https://") for u in firewall.PUBLIC_SOURCES))

    def test_units(self):
        for on_wsl in (False, True):
            units = firewall.render_units(1001, on_wsl)
            main = units[os.path.join(firewall.UNIT_DIR, firewall.UNIT)]
            # Before sysinit.target, so before cron, at and agentbox's user manager.
            self.assertIn("DefaultDependencies=no", main)
            self.assertIn("Before=network-pre.target sysinit.target cron.service atd.service shutdown.target", main)
            self.assertIn("WantedBy=sysinit.target", main)
            self.assertIn(f"ExecStartPost=-/usr/bin/python3 -I {firewall.REFRESH_SCRIPT} fill", main)
            service = units[os.path.join(firewall.UNIT_DIR, firewall.REFRESH_UNIT)]
            self.assertIn(f"ExecStart=/usr/bin/python3 -I {firewall.REFRESH_SCRIPT} refresh", service)
            self.assertIn("LogLevelMax=notice", service)
            self.assertNotIn("[Install]", service)
            timer = units[os.path.join(firewall.UNIT_DIR, firewall.REFRESH_TIMER)]
            self.assertIn("OnUnitActiveSec=60s", timer)
            self.assertIn("WantedBy=timers.target", timer)

    def load_script(self, tmp, loaded=True, found="8.8.8.8", on_wsl=False):
        source = firewall.render_refresh_script(1001, on_wsl)
        compile(source, "firewall-refresh.py", "exec")
        ns = {"__name__": "crewbox_test"}
        exec(source, ns)
        ns["STATE"] = os.path.join(tmp, "public-address.json")
        ns["RULES"] = os.path.join(tmp, "firewall.nft")
        ns["OWN_RULES"] = os.path.join(tmp, "firewall-own.nft")  # never the machine's own
        ns["OWN_SLICE"] = os.path.join(tmp, "no-slice")
        with open(ns["RULES"], "w") as f:
            f.write(RULES_WITH_MARKS)
        calls = []
        lookups = []

        def nft(args, text=None):
            calls.append((args, text))
            if args[:2] == ["list", "table"]:
                listed = "\n".join(ns["MARKS"]) if loaded else ""
                return subprocess.CompletedProcess(args, 0 if loaded else 1, listed, "")
            return subprocess.CompletedProcess(args, 0, "", "")

        def lookup():
            lookups.append(1)
            return found
        ns["nft"], ns["lookup"] = nft, lookup
        return ns, calls, lookups

    def run_script(self, ns, mode):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = ns["main"](mode)
        return code, out.getvalue()

    def test_the_refresh_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns, calls, lookups = self.load_script(tmp)
            code, said = self.run_script(ns, "refresh")
            self.assertEqual(code, 0)
            self.assertEqual(calls[-1], (["-f", "-"], firewall.fill_text(["8.8.8.8"])))
            self.assertEqual(stat.S_IMODE(os.stat(ns["STATE"]).st_mode), 0o600)
            # The first lookup found it; nothing "changed".
            self.assertIn("<5>crewbox: found this network's public address", said)
            self.assertNotIn("changed", said)
            self.assertNotIn("8.8.8.8", said)  # never printed
            # Within five minutes: no lookup, the set filled from the state.
            code, said = self.run_script(ns, "refresh")
            self.assertEqual(len(lookups), 1)
            self.assertEqual(said, "")
            # "fill" (each time the firewall loads) never looks up.
            ns["LOOKUP_EVERY"] = 0
            self.run_script(ns, "fill")
            self.assertEqual(len(lookups), 1)
            self.assertEqual(calls[-1], (["-f", "-"], firewall.fill_text(["8.8.8.8"])))
            # A failed lookup keeps the last address, and says so once.
            ns["lookup"] = lambda: None
            _, said = self.run_script(ns, "refresh")
            self.assertIn("couldn't look up", said)
            self.assertEqual(calls[-1], (["-f", "-"], firewall.fill_text(["8.8.8.8"])))
            _, said = self.run_script(ns, "refresh")
            self.assertEqual(said, "")
            # A new address later: "changed".
            ns["lookup"], ns["LOOKUP_EVERY"] = (lambda: "9.9.9.9"), 0
            _, said = self.run_script(ns, "refresh")
            self.assertIn("public address changed", said)
            self.assertNotIn("9.9.9.9", said)

    def test_nft_errors_leave_out_the_input_they_quote(self):
        # Nft quotes the line it rejects, which can hold the public address.
        said = ("/dev/stdin:2:38-48: Error: Could not process rule: No such file or directory\n"
                "add element inet crewbox public4 { 203.0.113.7 }\n                                     ^^^^^^^^^^^\n")
        self.assertEqual(firewall.nft_error(said), "Could not process rule: No such file or directory")
        self.assertEqual(firewall.nft_error("Error: bad 198.51.100.4 and 2001:db8::9"), "bad <address> and <address>")
        self.assertEqual(firewall.nft_error(""), "nft failed")
        with tempfile.TemporaryDirectory() as tmp:
            ns, calls, _ = self.load_script(tmp)
            self.assertEqual(ns["nft_error"](said), firewall.nft_error(said))  # the script's own copy agrees
            ns["nft"] = lambda args, text=None: subprocess.CompletedProcess(
                args, 0 if args[:2] == ["list", "table"] else 1, "\n".join(ns["MARKS"]), said)
            code, out = self.run_script(ns, "refresh")
            self.assertEqual(code, 1)
            self.assertIn("nft: Could not process rule", out)
            self.assertNotIn("203.0.113.7", out)
            self.assertNotIn("8.8.8.8", out)
        with mock.patch.object(firewall, "_read", return_value="table inet crewbox {}"), \
                mock.patch.object(firewall, "own_slice_exists", return_value=False), \
                mock.patch.object(firewall, "_system",
                                  return_value=subprocess.CompletedProcess([], 1, "", said)):
            with self.assertRaises(CrewboxError) as caught:
                firewall.load(1001, wsl=False)
        self.assertNotIn("203.0.113.7", str(caught.exception))

    def test_the_gate(self):
        # Before agentbox's user manager starts, load the rules, then pass only if loaded.
        with tempfile.TemporaryDirectory() as tmp:
            ns, calls, lookups = self.load_script(tmp)
            recorded = []
            ns["record"] = lambda ok, why, **more: recorded.append((ok, why))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(ns["gate"](), 0)
            self.assertEqual(recorded, [(True, "")])
            self.assertEqual(lookups, [])  # never a lookup at the gate: no network needed
            # The file is loaded even when a table with the marks is there, so a changed table isn't passed.
            loads = [text for args, text in calls if args == ["-f", "-"]]
            self.assertEqual(len(loads), 1)
            self.assertTrue(loads[0].startswith(RULES_WITH_MARKS))
            self.assertTrue(loads[0].endswith(firewall.fill_text([])))  # no address found yet in this test
            ns, calls, _ = self.load_script(tmp, loaded=False)  # it stays unloaded
            ns["record"] = lambda ok, why, **more: recorded.append((ok, why))
            with contextlib.redirect_stdout(out):
                self.assertEqual(ns["gate"](), 1)
            self.assertEqual(recorded[-1], (False, "crewbox's firewall table not loaded"))
            self.assertIn("refusing to start agentbox's user manager", out.getvalue())
            self.assertTrue(any(text and text.startswith("table inet crewbox") for _, text in calls))  # it tried
            # nft refuses the file: refused, and nft's complaint without the input it quotes.
            ns, calls, _ = self.load_script(tmp)
            ns["nft"] = lambda args, text=None: subprocess.CompletedProcess(
                args, 1, "", "Error: syntax error\n add element inet crewbox public4 { 203.0.113.7 }\n")
            ns["record"] = lambda ok, why, **more: recorded.append((ok, why))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(ns["gate"](), 1)
            self.assertTrue(recorded[-1][1].startswith("nft refused " + ns["RULES"] + ": syntax error"))
            os.unlink(ns["RULES"])
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(ns["gate"](), 1)
            self.assertEqual(recorded[-1], (False, "no " + ns["RULES"]))
        source = firewall.render_refresh_script(1001, False)
        self.assertIn('sys.exit(gate() if mode == "gate" else refresh() if mode == "refresh" else main(mode))', source)
        self.assertIn('path = "/run/crewbox/gate-firewall.json"', source)

    def revive_script(self, tmp, on_wsl=False, manager="failed", last=None, linger=True, would=0, listed=None,
                      watcher=None):
        """The refresh script with systemctl, the records and the lock script faked."""
        ns, calls, _ = self.load_script(tmp, on_wsl=on_wsl)
        boot = "boot-1"
        ns["read"] = (lambda real: lambda path: boot + "\n" if path == "/proc/sys/kernel/random/boot_id"
                      else real(path))(ns["read"])
        ns["LINGER"] = os.path.join(tmp, "linger")
        if linger:
            open(ns["LINGER"], "w").close()
        records = []
        for i, path in enumerate(ns["GATE_RECORDS"]):
            ns["GATE_RECORDS"][i] = os.path.join(tmp, os.path.basename(path))
        if last is not None:
            with open(ns["GATE_RECORDS"][0], "w") as f:
                json.dump(dict({"boot_id": boot, "monotonic_us": 5}, **last), f)
        gates = " ".join("{ path=/usr/bin/python3 ; argv[]=" + g + " ; ignore_errors=no ; start_time=[n/a] }"
                         for g in ns["GATES"])
        shown = {ns["MANAGER"]: {"ActiveState": manager, "ExecStartPre": gates if listed is None else listed},
                 ns["LOCK_PATH_UNIT"]: watcher or {"ActiveState": "active", "UnitFileState": "enabled"}}
        ns["show"] = lambda unit, *props: dict(shown[unit])
        ran = []

        def run(argv, **kw):
            ran.append(argv)
            code = would if argv[:2] == [ns["PYTHON"], "-I"] else 0
            return subprocess.CompletedProcess(argv, code, "", "")
        ns["subprocess"] = mock.Mock(run=run, PIPE=subprocess.PIPE, DEVNULL=subprocess.DEVNULL)
        ns["record_revived"] = lambda ok, why, **more: records.append(("revived", why))
        ns["record_held"] = lambda ok, why, **more: records.append(("held", why))
        ns["record_watcher"] = lambda ok, why, **more: records.append(("watcher", why))
        ns["REVIVED"], ns["HELD"] = os.path.join(tmp, "revived.json"), os.path.join(tmp, "revive-held.json")
        return ns, calls, ran, records

    def test_the_timer_starts_the_manager_again_only_after_a_refused_start(self):
        # Linger on, the manager down, the latest check at this boot failed, the checks pass now.
        refused = {"ok": False, "why": "crewbox's firewall table not loaded"}
        with tempfile.TemporaryDirectory() as tmp:
            ns, calls, ran, records = self.revive_script(tmp, last=refused)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                ns["revive"]()
            self.assertEqual(ran, [[ns["SYSTEMCTL"], "start", "--no-block", "user@1001.service"]])
            self.assertEqual(records, [("revived", "crewbox's firewall table not loaded")])
            self.assertIn("started agentbox's user manager again, through its checks", out.getvalue())
            # The checks were tried in nft's check mode: nothing loaded by the try.
            self.assertEqual(calls[-1][0], ["-c", "-f", "-"])
        cases = {"stopped on purpose (no failed check)": dict(last={"ok": True, "why": ""}),
                 "no check at this boot": dict(last=None),
                 "running": dict(manager="active", last=refused),
                 "starting": dict(manager="activating", last=refused),
                 "lingering off": dict(linger=False, last=refused),
                 "a check would still fail": dict(last=refused, nft_fails=True),
                 "systemd lists no check": dict(last=refused, listed=""),
                 "a check would be ignored": dict(last=refused, listed="{ path=/usr/bin/python3 ; argv[]=" +
                                                  FIREWALL_GATE + " ; ignore_errors=yes ; }")}
        for name, case in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                nft_fails = case.pop("nft_fails", False)
                ns, calls, ran, records = self.revive_script(tmp, **case)
                if nft_fails:
                    ns["nft"] = lambda args, text=None: subprocess.CompletedProcess(args, 1, "", "Error: nope")
                with contextlib.redirect_stdout(io.StringIO()):
                    ns["revive"]()
                self.assertFalse([a for a in ran if "start" in a], name)
                self.assertEqual(records, [], name)

    def test_the_dry_run_decides_as_the_check_does(self):
        # The timer's dry run (`would_pass`) and the check before the manager's start (`gate`) are one
        # function, so on the same files they agree, whatever nft says of them. Each case runs both.
        broken_own = "table inet crewbox { BROKEN }\n"
        cases = []
        for rules in (RULES_WITH_MARKS, "table inet crewbox {}\n", None):
            for own in (None, "table inet crewbox { chain own {} }\n", broken_own):
                for slice_there in (True, False):
                    for addresses in ([], ["8.8.8.8"]):
                        cases.append((rules, own, slice_there, addresses))
        for rules, own, slice_there, addresses in cases:
            with self.subTest(rules=bool(rules), own=own, slice=slice_there), tempfile.TemporaryDirectory() as tmp:
                verdicts = []
                for which in ("gate", "would_pass"):
                    ns, calls, _ = self.load_script(tmp)
                    loaded_text = []

                    def nft(args, text=None):  # refuses a text holding BROKEN; lists what it last loaded
                        if args[:2] == ["list", "table"]:
                            listed = loaded_text[-1] if loaded_text else ""
                            return subprocess.CompletedProcess(args, 0 if listed else 1, listed, "")
                        if "BROKEN" in (text or ""):
                            return subprocess.CompletedProcess(args, 1, "", "Error: syntax error")
                        if args[0] != "-c":
                            loaded_text.append(text)
                        return subprocess.CompletedProcess(args, 0, "", "")
                    ns["nft"] = nft
                    ns["record"] = lambda ok, why, **more: None
                    if rules is None:
                        os.unlink(ns["RULES"])
                    else:
                        with open(ns["RULES"], "w") as f:
                            f.write(rules)
                    if own is not None:
                        with open(ns["OWN_RULES"], "w") as f:
                            f.write(own)
                    elif os.path.exists(ns["OWN_RULES"]):
                        os.unlink(ns["OWN_RULES"])
                    if slice_there:
                        os.makedirs(ns["OWN_SLICE"], exist_ok=True)
                    with open(ns["STATE"], "w") as f:
                        json.dump({"addresses": addresses}, f)
                    with contextlib.redirect_stdout(io.StringIO()):
                        verdicts.append(ns["gate"]() == 0 if which == "gate" else ns["would_pass"]() is None)
                self.assertEqual(verdicts[0], verdicts[1])
                expected = rules == RULES_WITH_MARKS and own != broken_own
                self.assertEqual(verdicts[0], expected)

    def test_a_refused_try_waits_for_a_change_and_is_said_once(self):
        # The timer tried, the check refused that start, and nothing it reads has changed: no second try,
        # one notice. A change to the rules, or an hour, and it tries again.
        refused = {"ok": False, "why": "crewbox's firewall table not loaded"}
        with tempfile.TemporaryDirectory() as tmp:
            ns, calls, ran, records = self.revive_script(tmp, last=refused)
            boot_id = "boot-1"
            now_us = int(time.monotonic() * 1e6)

            def tried(inputs, at):
                with open(ns["REVIVED"], "w") as f:
                    json.dump({"ok": True, "why": refused["why"], "boot_id": boot_id, "monotonic_us": at,
                               "inputs": inputs}, f)
            with open(ns["GATE_RECORDS"][0], "w") as f:  # the refusal came after the try
                json.dump(dict(refused, boot_id=boot_id, monotonic_us=now_us), f)
            tried(ns["inputs"](), now_us - 1000)
            for _ in range(3):
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    ns["revive"]()
                said = out.getvalue()
                if records and records[-1][0] == "held":  # the record the script writes, as the next minute sees it
                    with open(ns["HELD"], "w") as f:
                        json.dump({"ok": True, "boot_id": boot_id, "try_us": now_us - 1000}, f)
            self.assertFalse([a for a in ran if "--no-block" in a])
            self.assertEqual([r for r in records if r[0] == "held"], [("held", refused["why"])])  # once
            self.assertEqual(said, "")  # the third minute says nothing
            with open(ns["RULES"], "a") as f:  # the rules changed
                f.write("# changed\n")
            with contextlib.redirect_stdout(io.StringIO()):
                ns["revive"]()
            self.assertTrue([a for a in ran if "--no-block" in a])
            ran.clear()
            tried(ns["inputs"](), now_us - ns["HOLD_US"] - 1000)  # unchanged, but an hour ago
            with contextlib.redirect_stdout(io.StringIO()):
                ns["revive"]()
            self.assertTrue([a for a in ran if "--no-block" in a])

    def test_on_wsl_a_try_the_lock_refused_isnt_held(self):
        # The lock's refusal of the timer's try (a race) doesn't hold the manager down for an hour; the
        # next try still waits for the lock's "ready".
        refused = {"ok": False, "why": "/run/WSL not 750 root:1000"}
        with tempfile.TemporaryDirectory() as tmp:
            ns, _, ran, records = self.revive_script(tmp, on_wsl=True, last=refused)
            now_us = int(time.monotonic() * 1e6)
            with open(ns["REVIVED"], "w") as f:
                json.dump({"ok": True, "why": refused["why"], "boot_id": "boot-1", "monotonic_us": now_us - 1000,
                           "inputs": ns["inputs"]()}, f)
            ns["LOCK_GATE_RECORD"] = ns["GATE_RECORDS"][1]
            for which, expected_held in ((0, True), (1, False)):  # the firewall's refusal holds; the lock's doesn't
                for path in ns["GATE_RECORDS"]:
                    if os.path.exists(path):
                        os.unlink(path)
                with open(ns["GATE_RECORDS"][which], "w") as f:
                    json.dump(dict(refused, boot_id="boot-1", monotonic_us=now_us), f)
                ran.clear()
                with contextlib.redirect_stdout(io.StringIO()):
                    ns["revive"]()
                started = [a for a in ran if "--no-block" in a]
                self.assertEqual(not started, expected_held, which)
                if not expected_held:
                    self.assertIn([ns["PYTHON"], "-I", ns["LOCK_SCRIPT"], "ready"], ran)  # "ready" first
        source = firewall.render_refresh_script(1001, True)
        self.assertIn('LOCK_GATE_RECORD = "/run/crewbox/gate-wsl-lock.json"', source)

    def test_on_wsl_the_lock_must_be_ready_too(self):
        refused = {"ok": False, "why": "/run/WSL not 750 root:1000"}
        with tempfile.TemporaryDirectory() as tmp:
            ns, _, ran, records = self.revive_script(tmp, on_wsl=True, last=refused, would=1)
            self.assertEqual(len(ns["GATES"]), 2)  # the firewall's and the lock's
            with contextlib.redirect_stdout(io.StringIO()):
                ns["revive"]()
            self.assertEqual(ran, [[ns["PYTHON"], "-I", ns["LOCK_SCRIPT"], "ready"]])
            self.assertEqual(records, [])
            ns, _, ran, records = self.revive_script(tmp, on_wsl=True, last=refused, would=0)
            with contextlib.redirect_stdout(io.StringIO()):
                ns["revive"]()
            self.assertEqual(ran[-1], [ns["SYSTEMCTL"], "start", "--no-block", "user@1001.service"])
            # Only the firewall's check listed: a start could skip the lock's, so it stays down.
            ns, _, ran, records = self.revive_script(
                tmp, on_wsl=True, last=refused, listed="{ path=/usr/bin/python3 ; argv[]=" + FIREWALL_GATE
                + " ; ignore_errors=no ; }")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                ns["revive"]()
            self.assertNotIn("--no-block", sum(ran, []))
            self.assertIn("stays down", out.getvalue())

    def test_systemds_list_of_checks_is_read_whole(self):
        # live: `systemctl show` prints one ExecStartPre= line per command. Reading only the last one
        # hid the firewall's check on the laptop, and the timer refused to start the manager.
        listed = "".join("ExecStartPre={ path=/usr/bin/python3 ; argv[]=" + g + " ; ignore_errors=no ; "
                         "start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
                         for g in (FIREWALL_GATE, "/usr/bin/python3 -I /etc/crewbox/wsl-lock.py gate"))
        with tempfile.TemporaryDirectory() as tmp:
            ns, _, _ = self.load_script(tmp, on_wsl=True)
            ns["subprocess"] = mock.Mock(run=lambda argv, **kw: subprocess.CompletedProcess(
                argv, 0, "ActiveState=failed\n" + listed, ""), PIPE=subprocess.PIPE, DEVNULL=subprocess.DEVNULL)
            shown = ns["show"]("user@1001.service", "ActiveState", "ExecStartPre")
            self.assertEqual(shown["ActiveState"], "failed")
            self.assertEqual(shown["ExecStartPre"].count("argv[]="), 2)
            self.assertTrue(ns["gates_in_unit"](shown["ExecStartPre"]))
            self.assertFalse(ns["gates_in_unit"](listed.splitlines()[-1]))  # the lock's alone: not enough

    def test_the_gates_the_script_looks_for_are_the_drop_ins(self):
        from crewbox import limits
        for on_wsl in (False, True):
            with tempfile.TemporaryDirectory() as tmp:  # load_script writes a rules file there
                ns, _, _ = self.load_script(tmp, on_wsl=on_wsl)
            dropin = limits.render(on_wsl)
            self.assertEqual(["ExecStartPre=+" + g for g in ns["GATES"]],
                             [line for line in dropin.splitlines() if line.startswith("ExecStartPre=")])
            self.assertEqual(sorted(ns["GATE_RECORDS"]),
                             sorted(p for w, p in limits.GATE_RECORDS.items() if on_wsl or w == "the firewall"))

    def test_the_timer_starts_a_stopped_watcher_again(self):
        # The WSL lock's path unit, enabled but stopped (its trigger limit, say), is started again.
        stopped = {"ActiveState": "failed", "Result": "trigger-limit-hit", "UnitFileState": "enabled"}
        with tempfile.TemporaryDirectory() as tmp:
            ns, _, ran, records = self.revive_script(tmp, on_wsl=True, watcher=stopped)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                ns["watch_again"]()
            self.assertEqual(ran, [[ns["SYSTEMCTL"], "reset-failed", ns["LOCK_PATH_UNIT"], ns["LOCK_UNIT"]],
                                   [ns["SYSTEMCTL"], "start", ns["LOCK_PATH_UNIT"]],
                                   [ns["SYSTEMCTL"], "start", "--no-block", ns["LOCK_UNIT"]]])
            self.assertEqual(records, [("watcher", "trigger-limit-hit")])
            self.assertIn("trigger-limit-hit", out.getvalue())
            for shown in ({"ActiveState": "active", "UnitFileState": "enabled"},
                          {"ActiveState": "inactive", "UnitFileState": "disabled"}):  # someone turned it off
                ns, _, ran, records = self.revive_script(tmp, on_wsl=True, watcher=shown)
                ns["watch_again"]()
                self.assertEqual((ran, records), ([], []))

    def test_refresh_does_each_step_even_if_one_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns, _, _ = self.load_script(tmp, on_wsl=True)
            done = []
            ns["main"] = lambda mode: done.append(mode) or 0

            def watch_again():
                return 1 / 0
            ns["watch_again"] = watch_again
            ns["revive"] = lambda: done.append("revive")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(ns["refresh"](), 0)
            self.assertEqual(done, ["refresh", "revive"])
            self.assertIn("watch_again failed: ZeroDivisionError", out.getvalue())
            ns, _, _ = self.load_script(tmp, on_wsl=False)
            ns["main"], ns["revive"] = (lambda mode: 0), (lambda: done.append("server revive"))
            ns["watch_again"] = lambda: done.append("watcher on a server")
            ns["refresh"]()
            self.assertEqual(done[-1], "server revive")
            self.assertNotIn("watcher on a server", done)

    def test_a_deleted_table_is_loaded_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns, calls, _ = self.load_script(tmp, loaded=False)
            code, said = self.run_script(ns, "refresh")
            self.assertEqual(code, 0)
            self.assertTrue(calls[-1][1].startswith(RULES_WITH_MARKS))
            self.assertTrue(calls[-1][1].endswith(firewall.fill_text(["8.8.8.8"])))
            self.assertIn("loaded " + ns["RULES"] + " again", said)
            os.unlink(ns["RULES"])
            code, said = self.run_script(ns, "refresh")
            self.assertEqual(code, 1)
            self.assertIn("nothing to load", said)

    def test_judges(self):
        # What the unit did at this boot, against the manager's start.
        loaded = {"ActiveState": "active", "Result": "success", "ActiveEnterTimestamp": "Fri 2026-12-11 19:52:00 PST",
                  "ActiveEnterTimestampMonotonic": "3000000"}
        manager = {"ExecMainStartTimestampMonotonic": "4000000", "ExecMainStartTimestamp": "Fri 2026-12-11 19:52:01 PST"}
        result, detail = firewall.judge_at_boot(loaded, manager)
        self.assertEqual(result, "PASS")
        self.assertIn("before agentbox's user manager started", detail)
        result, detail = firewall.judge_at_boot(dict(loaded, ActiveEnterTimestampMonotonic="5000000"), manager)
        self.assertEqual(result, "PASS")
        self.assertIn("loaded again after", detail)
        result, detail = firewall.judge_at_boot({"ActiveState": "failed", "Result": "exit-code"}, manager)
        self.assertEqual(result, "FAIL")
        self.assertIn("journalctl -b -u crewbox-firewall.service", detail)
        self.assertIn("doesn't start without it", detail)
        # measured: the table deleted after the unit loaded it; the unit still says active, the
        # manager's check (its gate record) says not loaded.
        failed = {"ok": False, "why": "crewbox's firewall table not loaded", "monotonic_us": 3500000}
        result, detail = firewall.judge_at_boot(loaded, manager, failed, 1001)
        self.assertEqual(result, "FAIL")
        self.assertIn("check after that found crewbox's firewall table not loaded", detail)
        # It says whether the manager is down, and what brings it back.
        self.assertIn("agentbox's user manager isn't running", detail)
        self.assertIn("`sudo systemctl start user@1001.service`", detail)
        result, detail = firewall.judge_at_boot(loaded, dict(manager, ActiveState="active"), failed, 1001)
        self.assertIn("agentbox's user manager is running", detail)
        self.assertNotIn("systemctl start", detail)
        self.assertEqual(firewall.judge_at_boot(loaded, manager, dict(failed, monotonic_us=2000000))[0], "PASS")
        self.assertEqual(firewall.judge_at_boot(loaded, manager, dict(failed, ok=True))[0], "PASS")
        self.assertEqual(firewall.judge_refresh("enabled", "active", "success", "0")[0], "PASS")
        self.assertEqual(firewall.judge_refresh("disabled", "inactive", "", "")[0], "FAIL")
        self.assertEqual(firewall.judge_refresh("enabled", "active", "exit-code", "1")[0], "WARN")

    def test_default_device(self):
        route = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
                 "eth0\t0000FEA9\t00000000\t0001\t0\t0\t0\t0000FFFF\n"
                 "eth0\t00000000\t0170A8C0\t0003\t0\t0\t0\t00000000\n")
        self.assertEqual(firewall.default_device(route), "eth0")
        self.assertIsNone(firewall.default_device(route.splitlines()[0]))

    def test_the_probe_can_send_loopback_out_of_a_device(self):
        # The probe's "bound:<device>" kind binds the socket to the device (SO_BINDTODEVICE).
        self.assertIn('kind.startswith("bound:")', firewall.PROBE)


class OwnTailscale(unittest.TestCase):
    def test_finds_tailscaleds_port_on_this_host(self):
        L = hostinfo.Listener
        listeners = [L("100.64.0.25", 60151, "other", uid=0), L("fd7a:115c:a1e0::7", 37920, "other", uid=0),
                     L("127.0.0.1", 22, "loopback", uid=0)]
        self.assertEqual(firewall.own_tailscale(listeners, set(), 1001), ("100.64.0.25", 60151))
        self.assertIsNone(firewall.own_tailscale(listeners, {60151}, 1001))
        self.assertIsNone(firewall.own_tailscale(listeners[2:], set(), 1001))


class Probe(unittest.TestCase):
    """The program `check` runs as agentbox (and as the member, for the controls)."""

    def test_probe_reports_each_target(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen()
        self.addCleanup(server.close)
        free = socket.socket()
        free.bind(("127.0.0.1", 0))
        closed = free.getsockname()[1]
        free.close()
        targets = [["open", "tcp", "127.0.0.1", server.getsockname()[1]], ["closed", "tcp", "127.0.0.1", closed],
                   ["nosock", "unix", "/nonexistent/x.sock", 0], ["v6", "tcp", "::1", closed],
                   ["ndp", "ndp", "::1", closed]]
        # The targets come on stdin, never in argv (sudo logs argv).
        result = subprocess.run([sys.executable, "-I", "-c", firewall.PROBE, "2"], input=json.dumps(targets),
                                stdout=subprocess.PIPE, text=True, check=True)
        out = json.loads(result.stdout)
        self.assertEqual(out["open"]["result"], "connected")
        self.assertEqual(out["closed"]["result"], "ECONNREFUSED")
        self.assertEqual(out["nosock"]["result"], "ENOENT")
        self.assertIn(out["v6"]["result"], ("ECONNREFUSED", "EADDRNOTAVAIL", "ENETUNREACH"))
        self.assertIn(out["ndp"]["result"], ("ECONNREFUSED", "EADDRNOTAVAIL", "ENETUNREACH", "timeout"))


if __name__ == "__main__":
    unittest.main()


# Run inside a user and network namespace of its own (`unshare -Urn`): nothing on the host changes.
# The namespace's uid 0 plays agentbox, and owns both the clients and the listeners.
NAMESPACE_TRIES = r"""
import errno, json, socket, threading, time

def connect(family, port, timeout=3.0):
    s = socket.socket(family); s.settimeout(timeout)
    try:
        s.connect(("127.0.0.1" if family == socket.AF_INET else "::1", port))
        return s, "connected"
    except OSError as e:
        s.close()
        return None, errno.errorcode.get(e.errno, str(e))

def try_again(family, port):
    s, result = connect(family, port)
    if s:
        s.close()
    return result

def listener(family):
    srv = socket.socket(family)
    srv.bind(("127.0.0.1" if family == socket.AF_INET else "::1", 0))
    srv.listen()
    def serve():
        while True:
            c, _ = srv.accept()
            try:
                if c.recv(1024):
                    c.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nok")
            except OSError:
                pass
            c.close()  # the listener closes first, like T3 after `Connection: close`
    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1]

def closed_first(family, port, extra_byte):
    s, result = connect(family, port)
    if not s:
        return result
    try:
        s.sendall(b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n")
        while s.recv(1024):
            pass
        time.sleep(0.2)
        if extra_byte:
            s.sendall(b"x")  # the listener's socket is gone: the kernel answers with a reset, no owner
            time.sleep(0.2)
    except OSError:
        pass  # a firewall that has locked the port already resets the connection (IPv6)
    s.close()  # the closed listener's ACK of this FIN has no owner
    time.sleep(0.3)
    return try_again(family, port)

out = {}
for name, family in (("v4", socket.AF_INET), ("v6", socket.AF_INET6)):
    out[name + " after the listener closed first"] = closed_first(family, listener(family), False)
    out[name + " after a byte to the closed listener"] = closed_first(family, listener(family), True)
free = socket.socket(); free.bind(("127.0.0.1", 0)); port = free.getsockname()[1]; free.close()
out["closed port"] = try_again(socket.AF_INET, port)
start = time.monotonic()
out["closed port, again"] = try_again(socket.AF_INET, port)
out["closed port, again, ms"] = int((time.monotonic() - start) * 1000)
print(json.dumps(out))
"""


def namespace_tries(rules: str) -> dict:
    with tempfile.TemporaryDirectory() as folder:
        paths = [os.path.join(folder, name) for name in ("rules.nft", "tries.py")]
        for path, text in zip(paths, (rules, NAMESPACE_TRIES)):
            with open(path, "w") as f:
                f.write(text)
        result = subprocess.run(
            ["/usr/bin/unshare", "-Urn", "/bin/sh", "-c",
             '/usr/sbin/ip link set lo up && /usr/sbin/nft -f "$1" && exec /usr/bin/python3 -I "$2"', "sh", *paths],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        if result.returncode != 0:
            raise AssertionError(f"the tries failed: {result.stderr.strip()[-400:]}")
        return json.loads(result.stdout)


def namespaces_work() -> bool:
    if not all(os.path.exists(p) for p in ("/usr/bin/unshare", "/usr/sbin/nft", "/usr/sbin/ip")):
        return False
    try:
        tried = subprocess.run(["/usr/bin/unshare", "-Urn", "/usr/sbin/nft", "list", "ruleset"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return tried.returncode == 0


@unittest.skipUnless(sys.platform == "linux" and namespaces_work(),
                     "needs unshare -Urn and nft (a namespace of the test's own)")
class WslRulesInANamespace(unittest.TestCase):
    """A measured case, replayed against the real WSL rules in a namespace of the test's own."""

    def test_agentbox_keeps_its_own_listener_after_it_closes_first(self):
        tried = namespace_tries(firewall.render(0, [], wsl=True))
        for family in ("v4", "v6"):
            self.assertEqual(tried[f"{family} after the listener closed first"], "connected", tried)
            self.assertEqual(tried[f"{family} after a byte to the closed listener"], "connected", tried)
        # A closed port's reset has no owner and no mark: still dropped, and the port refused.
        self.assertEqual(tried["closed port"], "EHOSTUNREACH", tried)
        self.assertEqual(tried["closed port, again"], "EHOSTUNREACH", tried)
        self.assertLess(tried["closed port, again, ms"], 500, tried)

    def test_loopback_off_lo_and_the_public_address_in_a_namespace(self):
        # A dummy device with a default route: a SYN to loopback bound to it, and one to the "public" address,
        # must be refused at once by the rules; another public address isn't (it just goes nowhere).
        tries = r"""
import errno, json, socket
def attempt(host, port, device=None):
    s = socket.socket(); s.settimeout(1.5)
    if device:
        s.setsockopt(socket.SOL_SOCKET, 25, device.encode())
    try:
        s.connect((host, port)); return "connected"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e))
    finally:
        s.close()
print(json.dumps({"loopback out of d0": attempt("127.0.0.1", 9, "d0"), "public": attempt("8.8.8.8", 443),
                  "another": attempt("8.8.4.4", 443)}))
"""
        rules = firewall.render(0, [], wsl=True) + "\n" + firewall.fill_text(["8.8.8.8"])
        with tempfile.TemporaryDirectory() as folder:
            paths = [os.path.join(folder, name) for name in ("rules.nft", "tries.py")]
            for path, text in zip(paths, (rules, tries)):
                with open(path, "w") as f:
                    f.write(text)
            script = ("/usr/sbin/ip link set lo up && /usr/sbin/ip link add d0 type dummy && "
                      "/usr/sbin/ip addr add 10.9.9.1/24 dev d0 && /usr/sbin/ip link set d0 up && "
                      "/usr/sbin/ip route add default via 10.9.9.2 dev d0 && /usr/sbin/nft -f \"$1\" && "
                      "exec /usr/bin/python3 -I \"$2\"")
            result = subprocess.run(["/usr/bin/unshare", "-Urn", "/bin/sh", "-c", script, "sh", *paths],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        if result.returncode != 0:
            self.skipTest(f"no dummy device here: {result.stderr.strip()[-200:]}")
        tried = json.loads(result.stdout)
        self.assertEqual(tried["loopback out of d0"], "EHOSTUNREACH", tried)
        self.assertEqual(tried["public"], "EHOSTUNREACH", tried)
        self.assertNotEqual(tried["another"], "EHOSTUNREACH", tried)

    def test_the_tries_catch_the_old_rules(self):
        # The rules before the fix: an answer with no owner always locked the port.
        old = firewall.render(0, [], wsl=True).replace(
            "\t\tmeta skuid 0 ct mark set ct mark or 0x02000000 accept\n"
            "\t\tmeta skuid != 0 goto not_agentbox\n"
            "\t\tct mark & 0x02000000 == 0x02000000 accept\n", "\t\tmeta skuid 0 accept\n")
        self.assertIn("meta skuid 0 accept\n\t\tgoto not_agentbox", old)
        tried = namespace_tries(old)
        self.assertEqual(tried["v4 after the listener closed first"], "EHOSTUNREACH", tried)
        self.assertEqual(tried["v6 after the listener closed first"], "ECONNREFUSED", tried)  # IPv6: a reset
