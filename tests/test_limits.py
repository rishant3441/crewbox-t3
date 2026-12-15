"""What systemd forbids agentbox's services, and when they may start: the drop-in, setup, the probe, its rows, and the checks before the manager starts."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import contextlib
import io
import json
import os
import platform
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from crewbox import hostinfo, limits


class DropIn(unittest.TestCase):
    def test_both_tiers_get_every_limit_and_the_checks_before_start(self):
        server, laptop = limits.render(False), limits.render(True)
        for text in (server, laptop):
            self.assertIn("[Service]\n", text)
            for name, value in limits.LIMITS:  # The server gets the laptop's vsock block, and the io_uring
                self.assertIn(f"\n{name}={value}\n", text)
            self.assertIn("\nWants=crewbox-firewall.service\n", text)
            self.assertIn("\nExecStartPre=+/usr/bin/python3 -I /etc/crewbox/firewall-refresh.py gate\n", text)
            self.assertNotIn("Requires=", text.replace("Requires= would", ""))  # Never Requires=
            self.assertNotIn("Requisite=", text)
            self.assertNotIn("BindsTo=", text)
        self.assertIn("\nExecStartPre=+/usr/bin/python3 -I /etc/crewbox/wsl-lock.py gate\n", laptop)
        self.assertNotIn("wsl-lock.py", server)
        self.assertIn("\nAfter=crewbox-firewall.service crewbox-wsl-lock.service crewbox-wsl-lock-tailscale.service\n",
                      laptop)
        self.assertIn("\nAfter=crewbox-firewall.service\n", server)
        self.assertIn("\nSystemCallErrorNumber=EPERM\n", server)  # an errno, not a kill
        self.assertNotIn("$", server + laptop)
        self.assertEqual(limits.dropin_path(1001),
                         "/etc/systemd/system/user@1001.service.d/crewbox-agentbox.conf")
        self.assertEqual(limits.old_dropins(1001), ["/etc/systemd/system/user@1001.service.d/crewbox-no-vsock.conf"])

    def test_unit_properties_are_the_drop_ins_limits(self):
        props = limits.unit_properties()
        self.assertEqual(props[::2], ["-p"] * len(limits.LIMITS))
        self.assertEqual(props[1::2], [f"{n}={v}" for n, v in limits.LIMITS])
        self.assertIn("SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register", props)

    def run_setup(self, folder, wsl):
        calls = []
        out = io.StringIO()
        with mock.patch.object(limits, "UNIT_DIR", folder), mock.patch("crewbox.rootfile.os.chown"), \
                contextlib.redirect_stdout(out):
            did = limits.setup(1001, wsl, root_owned=os.path.exists, system=calls.append)
        return did, calls, out.getvalue()

    def test_setup_writes_it_replaces_the_old_one_and_then_is_done(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(limits, "UNIT_DIR", tmp):
                old = limits.old_dropins(1001)[0]
                path = limits.dropin_path(1001)
            os.makedirs(os.path.dirname(old))
            with open(old, "w") as f:
                f.write("[Service]\nRestrictAddressFamilies=~AF_VSOCK\n")
            did, calls, text = self.run_setup(tmp, True)
            self.assertTrue(did)
            self.assertEqual(calls, [["systemctl", "daemon-reload"]])
            self.assertFalse(os.path.exists(old))
            with open(path) as f:
                self.assertEqual(f.read(), limits.render(True))
            self.assertIn("takes effect when agentbox's services restart", text)
            self.assertIn("no io_uring", text)
            did, calls, text = self.run_setup(tmp, True)
            self.assertFalse(did)
            self.assertEqual(calls, [])
            did, _, _ = self.run_setup(tmp, False)  # the server's text differs: written again
            self.assertTrue(did)


class Judge(unittest.TestCase):
    # Measured on a laptop (WSL 2.6.3.0, systemd 255): unfiltered, then under systemd-run --user
    # with the drop-in's limits (io_uring_setup EPERM).
    OPEN = {"NoNewPrivs": "0", "Seccomp": "0", "io_uring": "opened, vsock opened", "vsock": "opened",
            "vsock32": "opened"}
    CLOSED = {"NoNewPrivs": "1", "Seccomp": "2", "io_uring": "EPERM", "vsock": "EAFNOSUPPORT",
              "vsock32": "killed by SIGSYS", "cgroup": "/user.slice/user-1001.slice/user@1001.service/app.slice/x"}
    # An earlier drop-in: everything but io_uring.
    SESSION_05F = dict(CLOSED, io_uring="opened, vsock opened")
    # The first drop-in alone: 64-bit vsock refused, the 32-bit call opened it.
    SESSION_05 = {"NoNewPrivs": "0", "Seccomp": "2", "vsock": "EAFNOSUPPORT", "vsock32": "opened"}
    SERVER = {"NoNewPrivs": "1", "Seccomp": "2", "io_uring": "EPERM", "cgroup": CLOSED["cgroup"]}

    def rows(self, probe, wsl=True, listeners=None):
        return {t: r for t, r, _ in limits.judge(probe, wsl, listeners)}

    def test_rows(self):
        self.assertEqual(self.rows(self.CLOSED), {"no new privileges": "PASS", "io_uring": "PASS", "vsock": "PASS",
                                                  "vsock by 32-bit calls": "PASS"})
        self.assertEqual(self.rows(self.OPEN), {"no new privileges": "FAIL", "io_uring": "FAIL", "vsock": "FAIL",
                                                "vsock by 32-bit calls": "FAIL"})
        self.assertEqual(self.rows(self.SESSION_05F)["io_uring"], "FAIL")
        self.assertEqual(self.rows(self.SESSION_05)["vsock by 32-bit calls"], "FAIL")
        self.assertEqual(self.rows(None), {"no new privileges": "FAIL"})
        self.assertEqual(self.rows(dict(self.CLOSED, vsock32="error OSError"))["vsock by 32-bit calls"], "WARN")
        self.assertEqual(self.rows(dict(self.CLOSED, vsock32="not tried (aarch64)"))["vsock by 32-bit calls"], "SKIP")
        self.assertEqual(self.rows(dict(self.CLOSED, io_uring="ENOSYS"))["io_uring"], "PASS")  # a kernel without it
        self.assertEqual(self.rows(dict(self.CLOSED, io_uring="not tried (OSError)"))["io_uring"], "WARN")

    def test_server_rows_judge_the_filter_and_list_listeners_without_a_vsock_socket(self):
        # On a server the probe makes no vsock socket; the filter and the listeners stand in.
        self.assertEqual(self.rows(self.SERVER, wsl=False), {"no new privileges": "PASS", "io_uring": "PASS",
                                                             "vsock": "PASS"})
        rows = {t: (r, d) for t, r, d in limits.judge(self.SERVER, False, ["v_str LISTEN 0 0 1:5000 *:*"])}
        self.assertIn("1 vsock listener(s): v_str LISTEN", rows["vsock"][1])
        self.assertIn("module isn't loaded", {t: d for t, _, d in limits.judge(self.SERVER, False, None)}["vsock"])
        self.assertIn("no vsock listeners", {t: d for t, _, d in limits.judge(self.SERVER, False, [])}["vsock"])
        before = dict(self.SERVER, Seccomp="0", io_uring="opened")  # an earlier server drop-in: NNP only
        self.assertEqual(self.rows(before, wsl=False), {"no new privileges": "PASS", "io_uring": "FAIL",
                                                        "vsock": "FAIL"})

    def test_commands_crewbox_runs(self):
        # The probe run the way crewbox runs T3, Claude Code and Codex.
        target, result, detail = limits.judge_commands(self.CLOSED, 1001)
        self.assertEqual((target, result), ("commands crewbox runs", "PASS"))
        self.assertIn("NoNewPrivs: 1", detail)
        outside = dict(self.CLOSED, NoNewPrivs="0", Seccomp="0", io_uring="opened",
                       cgroup="/user.slice/user-1000.slice/session-3.scope")
        _, result, detail = limits.judge_commands(outside, 1001)
        self.assertEqual(result, "FAIL")
        self.assertIn("agentbox's user manager", detail)
        self.assertEqual(limits.judge_commands(dict(self.CLOSED, cgroup="/user.slice/user@1002.service/x"), 1001)[1],
                         "FAIL")
        self.assertEqual(limits.judge_commands(None, 1001)[1], "FAIL")

    def test_parse_probe(self):
        self.assertEqual(limits.parse_probe('noise\n{"NoNewPrivs": "1"}\n'), {"NoNewPrivs": "1"})
        self.assertIsNone(limits.parse_probe(""))
        self.assertIsNone(limits.parse_probe("[1]"))
        self.assertEqual(limits.probe_args(True), ["wsl"])
        self.assertEqual(limits.probe_args(False), ["server"])

    @unittest.skipUnless(platform.machine() == "x86_64" and hostinfo.is_wsl(),
                         "the laptop probe makes vsock sockets: run it only where vsock is WSL's own")
    def test_probe_runs_unfiltered(self):
        # As whoever runs the tests, outside any filter: it must answer every key judge reads, and not crash.
        result = subprocess.run(["python3", "-I", "-c", limits.PROBE, "wsl"], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout)
        self.assertEqual(set(out), {"NoNewPrivs", "Seccomp", "cgroup", "io_uring", "vsock", "vsock32"})
        self.assertNotIn("killed", out["vsock32"])

    def test_probe_on_a_server_makes_no_vsock_socket(self):
        # Run in this process with socket.socket watched; io_uring_setup is tried, never its socket
        # operation, and no AF_VSOCK socket is made in any way.
        import socket as socket_module
        made = []
        real = socket_module.socket

        def watched(family=-1, *args, **kwargs):
            made.append(family)
            return real(family, *args, **kwargs)
        out = io.StringIO()
        with mock.patch.object(socket_module, "socket", watched), mock.patch.object(sys, "argv", ["-c", "server"]), \
                contextlib.redirect_stdout(out):
            exec(compile(limits.PROBE, "probe", "exec"), {"__name__": "__main__"})
        found = json.loads(out.getvalue())
        self.assertEqual(set(found), {"NoNewPrivs", "Seccomp", "cgroup", "io_uring"})
        self.assertNotIn(40, made)
        self.assertNotIn("vsock", found["io_uring"])


class Manager(unittest.TestCase):
    """The manager started only after its checks passed at this boot, or says why it didn't."""
    BOOT = "1b2c"

    def shown(self, state="active", began=1_000_000, result="success"):
        return {"ActiveState": state, "Result": result, "InactiveExitTimestampMonotonic": str(began),
                "ExecMainStartTimestamp": "Fri 2026-12-11 22:00:00 PST"}

    def rec(self, ok=True, at=1_000_500, boot=BOOT, why=""):
        return {"ok": ok, "why": why, "boot_id": boot, "monotonic_us": at, "time": 0}

    def judge(self, shown, records, wsl=False):
        return limits.judge_manager(shown, records, self.BOOT, wsl, 1001)

    def test_passed_checks(self):
        target, result, detail = self.judge(self.shown(), {"the firewall": self.rec()})
        self.assertEqual((target, result), ("started only once protected", "PASS"))
        self.assertIn("the firewall loaded", detail)
        _, result, detail = self.judge(self.shown(), {"the firewall": self.rec(), "WSL's lock": self.rec()}, wsl=True)
        self.assertEqual(result, "PASS")
        self.assertIn("WSL's lock in place", detail)

    def test_a_manager_started_before_its_checks_warns(self):
        for records in ({}, {"the firewall": self.rec(boot="other")}, {"the firewall": self.rec(at=500)}):
            self.assertEqual(self.judge(self.shown(), records)[1], "WARN", records)
        # the laptop's second check missing
        self.assertEqual(self.judge(self.shown(), {"the firewall": self.rec()}, wsl=True)[1], "WARN")

    def test_a_failed_check_says_plainly_why_the_manager_is_down(self):
        _, result, detail = self.judge(self.shown("failed", result="exit-code"),
                                       {"the firewall": self.rec(ok=False, why="crewbox's firewall table not loaded")})
        self.assertEqual(result, "FAIL")
        self.assertIn("isn't running", detail)
        self.assertIn("crewbox's firewall table not loaded", detail)
        self.assertIn("sudo systemctl start user@1001.service", detail)
        self.assertIn("journalctl -b -u crewbox-firewall.service", detail)
        _, _, detail = self.judge(self.shown("failed"), {"the firewall": self.rec(),
                                                          "WSL's lock": self.rec(ok=False, why="/run/WSL not 750")},
                                  wsl=True)
        self.assertIn("crewbox-wsl-lock.service", detail)

    def test_running_after_a_refused_check_fails(self):
        # A drop-in that re-lists a check with `-` lets the start go on after it refused.
        _, result, detail = self.judge(self.shown(), {"the firewall": self.rec(ok=False, why="nft refused it")})
        self.assertEqual(result, "FAIL")
        self.assertIn("the start went on regardless", detail)
        self.assertIn("nft refused it", detail)

    def test_systemds_own_list_of_checks_decides(self):
        # Systemd's ExecStartPre= lacks a check, or would ignore its failure.
        def listed(*lines):
            return "\n".join("{ path=/usr/bin/python3 ; argv[]=" + line + " ; ignore_errors=" + ignore
                             + " ; start_time=[n/a] }" for line, ignore in lines)
        firewall_gate = " ".join(limits.gates(False)[0][1])
        lock_gate = " ".join(limits.gates(True)[1][1])
        for wsl, shown_list, ok in ((False, listed((firewall_gate, "no")), True),
                                    (False, listed((firewall_gate, "yes")), False),
                                    (False, "", False),
                                    (True, listed((firewall_gate, "no"), (lock_gate, "no")), True),
                                    (True, listed((firewall_gate, "no")), False),
                                    (True, listed((firewall_gate, "no"), (lock_gate, "yes")), False)):
            shown = dict(self.shown(), ExecStartPre=shown_list)
            records = {"the firewall": self.rec(), "WSL's lock": self.rec()}
            _, result, detail = self.judge(shown, records, wsl=wsl)
            self.assertEqual(result == "PASS", ok, (wsl, shown_list))
            if not ok:
                self.assertIn("lets it fail", detail)

    def test_the_timer_is_promised_only_with_lingering(self):
        # The refresh timer starts the manager again only when lingering is on.
        refused = {"the firewall": self.rec(ok=False, why="nft refused it")}
        on = limits.judge_manager(self.shown("failed"), refused, self.BOOT, False, 1001, linger=True)[2]
        off = limits.judge_manager(self.shown("failed"), refused, self.BOOT, False, 1001, linger=False)[2]
        self.assertIn("the refresh timer then starts the manager again", on)
        self.assertNotIn("the refresh timer then starts", off)
        self.assertIn("lingering is off", off)
        from crewbox import firewall
        manager = {"ActiveState": "failed"}
        shown = {"ActiveState": "failed", "Result": "exit-code"}
        self.assertIn("starts it again within a minute", firewall.judge_at_boot(shown, manager, None, 1001, True)[1])
        self.assertIn("lingering is off", firewall.judge_at_boot(shown, manager, None, 1001, False)[1])
        self.assertIn("lingering is off", firewall.judge_refresh("enabled", "active", "success", "0", False)[1])
        self.assertNotIn("lingering is off", firewall.judge_refresh("enabled", "active", "success", "0", True)[1])

    def test_down_without_a_check_failing(self):
        _, result, detail = self.judge(self.shown("inactive", began=0, result="success"), {})
        self.assertEqual(result, "FAIL")
        self.assertIn("isn't running (inactive)", detail)

    def test_the_record_written_by_the_root_scripts(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = limits.gate_record_source("the firewall").replace(limits.GATE_DIR, tmp)
            namespace = {"os": os}
            exec(compile(source, "record", "exec"), namespace)
            namespace["record"](False, "crewbox's firewall table not loaded")
            path = os.path.join(tmp, "gate-firewall.json")
            with open(path) as f:
                data = json.load(f)
            self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o644")  # the member's check reads it
            with open("/proc/sys/kernel/random/boot_id") as f:
                self.assertEqual(data["boot_id"], f.read().strip())
            self.assertFalse(data["ok"])

            def read(p):  # this test's folder only, never the machine's /run
                mine = os.path.join(tmp, os.path.basename(p))
                if not os.path.exists(mine):
                    return None
                with open(mine) as f:
                    return f.read()
            records = limits.read_gate_records(read)
            self.assertFalse(records["the firewall"]["ok"])
            self.assertIsNone(records["WSL's lock"])


class Running(unittest.TestCase):
    def test_what_the_running_manager_lacks(self):
        status = "Name:\tsystemd\nNoNewPrivs:\t{}\nSeccomp:\t{}\n"
        self.assertEqual(limits.running_without(status.format(1, 2), True), [])
        self.assertEqual(limits.running_without(status.format(1, 2), False), [])
        # A server's manager needs its filter too now
        self.assertEqual(limits.running_without(status.format(1, 0), False), ["its system call filter"])
        self.assertEqual(limits.running_without(status.format(0, 0), True),
                         ["no new privileges", "its system call filter"])
        self.assertEqual(limits.running_without(None, True), [])  # not running: it starts with the drop-in


class Ptrace(unittest.TestCase):
    """The row fails at 0 or without Yama and says how to set 1; setup changes nothing."""

    def test_zero_and_no_yama_fail_with_the_fix(self):
        for value, present in (("0\n", True), (None, False)):
            target, result, detail = limits.judge_ptrace(value, present)
            self.assertEqual((target, result), ("ptrace_scope", "FAIL"))
            self.assertIn("agents aren't confined", detail)
        detail = limits.judge_ptrace("0\n", True)[2]
        self.assertIn("`sudo sysctl -w kernel.yama.ptrace_scope=1`", detail)
        self.assertIn("`kernel.yama.ptrace_scope = 1`", detail)
        self.assertIn("/etc/sysctl.d/", detail)
        self.assertIn("no Yama", limits.judge_ptrace(None, False)[2])

    def test_one_to_three_pass_and_anything_else_fails(self):
        for value in ("1\n", "2", "3"):
            self.assertEqual(limits.judge_ptrace(value, True)[1], "PASS", value)
        for value in ("", "4", "x"):
            self.assertEqual(limits.judge_ptrace(value, True)[1], "FAIL", value)
        self.assertEqual(limits.judge_ptrace(None, True)[1], "FAIL")  # there, but unreadable

    def test_setup_and_changes_leave_it_alone(self):
        from crewbox import changes
        for tier in changes.TIERS:
            self.assertNotIn("ptrace", changes.readme_block(tier))
        import glob
        for path in glob.glob(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "crewbox",
                                           "*.py")):
            with open(path) as f:
                text = f.read()
            self.assertNotIn("sysctl\", \"-w", text, path)  # nothing runs `sysctl -w`
            self.assertNotIn("open(limits.PTRACE_SCOPE, \"w", text, path)


if __name__ == "__main__":
    unittest.main()
