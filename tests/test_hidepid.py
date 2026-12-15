"""Other accounts' processes hidden from agentbox."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import contextlib
import io
import json
import os
import pwd
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from unittest import mock

from crewbox import hidepid
from crewbox.ui import CrewboxError, plain

FSTAB = """# /etc/fstab: static file system information.
/dev/disk/by-uuid/abc / ext4 defaults 0 1
/swap.img	none	swap	sw	0	0
"""
MOUNTINFO_OFF = "22 28 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw\n"
# A test server after the remount (gid=0 is the kernel's default, so it isn't shown).
MOUNTINFO_ON = "22 28 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw,hidepid=invisible\n"


class Parse(unittest.TestCase):
    def test_hides(self):
        self.assertTrue(hidepid.hides("rw,hidepid=invisible,gid=0"))
        self.assertTrue(hidepid.hides("rw,hidepid=2"))
        self.assertFalse(hidepid.hides("rw,hidepid=noaccess"))
        self.assertFalse(hidepid.hides("rw"))

    def test_proc_options(self):
        self.assertEqual(hidepid.proc_options(MOUNTINFO_ON), "rw,nosuid,nodev,noexec,relatime,rw,hidepid=invisible")
        self.assertIsNone(hidepid.proc_options("1 2 0:1 / / rw - ext4 /dev/sda rw\n"))

    def test_fstab_proc(self):
        self.assertIsNone(hidepid.fstab_proc(FSTAB))
        self.assertIsNone(hidepid.fstab_proc("# proc /proc proc hidepid=2 0 0\n"))
        self.assertEqual(hidepid.fstab_proc(FSTAB + hidepid.FSTAB_LINE + "\n")[3], hidepid.PROC_OPTIONS)

    def test_dbus_policy(self):
        root = ET.fromstring(hidepid.render_dbus_policy("agentbox").split("\n", 2)[2])
        policy = root.find("policy")
        self.assertEqual(policy.get("user"), "agentbox")
        denies = policy.findall("deny")
        # dbus-daemon 1.12 refuses a rule that names a member without an interface or a path.
        for deny in denies:
            self.assertTrue(deny.get("send_interface") or deny.get("send_path"))
            self.assertEqual(deny.get("send_destination"), "org.freedesktop.systemd1")
        members = {(d.get("send_interface"), d.get("send_member")) for d in denies}
        self.assertIn(("org.freedesktop.systemd1.Manager", "GetUnitProcesses"), members)
        for kind in ("Service", "Scope", "Slice", "Socket", "Mount", "Swap"):
            self.assertIn((f"org.freedesktop.systemd1.{kind}", "GetProcesses"), members)
        self.assertEqual(root.findall("policy/allow"), [])


class Secrets(unittest.TestCase):
    """Option names only, never values (kept as a second layer)."""

    def test_flagged(self):
        cases = [
            (["notebook-server", "--Server.token=abc123def456ghi7890", "--port=8888"], ["--Server.token"]),
            (["x", "--token", "Zx9kQ2mP4rT6vB8nL1cD3fG5hJ7"], ["--token"]),
            (["x", "--password", "hunter2"], ["--password"]),
            (["x", "API_KEY=hunter2hunter"], ["API_KEY="]),
            (["x", "ghp_abcdefghijklmnop1234"], ["argument 1 (a token-like value)"]),
            (["cloudflared", "tunnel", "run", "--token", "eyJhIjoiYWJjIn0abcdefghijkl"], ["--token"]),
            (["x", "--auth=sk-abcdefghijklmnopqrstuvwx"], ["--auth"]),
            (["x", "--apiKey", "1234"], ["--apiKey"]),
        ]
        for argv, want in cases:
            with self.subTest(argv=argv[0]):
                self.assertEqual(hidepid.secret_options(argv), want)

    def test_not_flagged(self):
        cases = [
            ["/usr/bin/python3", "-I", "/usr/lib/python3/dist-packages/networkd-dispatcher", "--run-startup-triggers"],
            ["sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"],
            ["x", "--key-file", "/etc/x.key"],
            ["x", "--password-file=/run/secrets/pw"],
            ["x", "--auth", "true"],
            ["x", "--name", "9d4e2b7a-1c3f-4a6b-8e5d-7f0a2c9b4e61"],
            ["node", "/home/agentbox/.local/share/t3/node_modules/t3/dist/index.js", "serve"],
            ["x", "--keyboard", "us"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                self.assertEqual(hidepid.secret_options(argv), [])

    def test_values_never_appear(self):
        secret = "Zx9kQ2mP4rT6vB8nL1cD3fG5hJ7"
        found = hidepid.secret_options(["x", f"--token={secret}", "--password", secret, secret, f"KEY={secret}"])
        self.assertTrue(found)
        self.assertNotIn(secret, " ".join(found))


class UnitSettings(unittest.TestCase):
    """What systemd shows every account, whatever /proc hides."""

    SECRET = "Zq8xRk2LmP9vTb4WnY7cHs3J"  # made up, shaped like a token

    def test_environment_exec_and_credentials(self):
        text = (f"[Service]\nEnvironment=MODE=prod API_KEY={self.SECRET} \"DB_PASSWORD=hunter2hunter\"\n"
                f"ExecStart=/usr/bin/app --port 80 --token={self.SECRET} \\\n  --log /var/log/app\n"
                f"ExecStartPre=-/usr/bin/fetch {self.SECRET}\nSetCredential=db:{self.SECRET}\n"
                "EnvironmentFile=-/etc/default/app\nEnvironmentFile=/etc/app.env\n# Environment=TOKEN=old-one\n")
        found, files = hidepid.unit_settings(text)
        self.assertEqual(found, ["Environment=API_KEY", "Environment=DB_PASSWORD", "ExecStart= --token",
                                 "ExecStartPre= argument 1 (a token-like value)",
                                 "SetCredential= (a credential written into the unit)"])
        self.assertEqual(files, ["/etc/default/app", "/etc/app.env"])
        self.assertNotIn(self.SECRET, " ".join(found))
        self.assertNotIn("hunter2", " ".join(found))

    def test_what_is_not_flagged(self):
        text = ("[Service]\nEnvironment=SSH_AUTH_SOCK=%t/gnupg/S.gpg-agent.ssh TOKEN_FILE=/etc/app/token\n"
                "ExecStartPost=/usr/bin/systemctl --user set-environment SSH_AUTH_SOCK=%t/gnupg/S.gpg-agent.ssh\n"
                "ExecStart=/usr/bin/app --password-file /etc/app/pw --api-key ${API_KEY}\n"
                "LoadCredential=db:/etc/app/db.secret\nDescription=Token refresher\n")
        self.assertEqual(hidepid.unit_settings(text), ([], []))
        # Outside units, a `$` value is literal: still flagged.
        self.assertEqual(hidepid.secret_options(["app", "--password", "$abc"]), ["--password"])

    def test_environment_files(self):
        text = f"# comment\nexport GITHUB_TOKEN={self.SECRET}\nHOME=/root\nLANG=C.UTF-8\nSECRET='plain words'\n"
        self.assertEqual(hidepid.env_file_settings(text), ["GITHUB_TOKEN=", "SECRET="])


class Judge(unittest.TestCase):
    def probe(self, **changes):
        base = {"others": 0, "other_uids": {}, "cmdlines": 0, "pid1": "No such file or directory",
                "own": [[10, "Name:\tbash\n"]], "flagged": [],
                "dbus": {label: "Call failed: Access denied" for label in hidepid.DBUS_TRIES}}
        base.update(changes)
        return base

    def test_proc(self):
        line = hidepid.fstab_proc(hidepid.FSTAB_LINE)
        self.assertEqual(hidepid.judge_proc("rw,hidepid=invisible", line)[0], "PASS")
        self.assertEqual(hidepid.judge_proc("rw", line)[0], "FAIL")
        result, detail = hidepid.judge_proc("rw,hidepid=invisible", None)
        self.assertEqual(result, "FAIL")
        self.assertIn("reboot", detail)

    def test_visible(self):
        self.assertEqual(hidepid.judge_visible(self.probe())[0], "PASS")
        result, detail = hidepid.judge_visible(self.probe(others=202, other_uids={"0": 150, "1000": 52}, cmdlines=202))
        self.assertEqual(result, "FAIL")
        self.assertIn("uid 1000: 52", plain(detail))

    def test_an_answer_missing_a_field_fails_saying_so(self):
        # The probe is agentbox's; a missing field or one of another kind was a KeyError, and `check` said
        # it stopped on an error crewbox didn't expect.
        for probe in ({}, {"others": 0}, dict(self.probe(), other_uids=[]), dict(self.probe(), own=None), []):
            with self.subTest(probe=probe):
                result, detail = hidepid.judge_visible(probe)
                self.assertEqual(result, "FAIL")
                self.assertIn("gave an answer crewbox can't read", plain(detail))

    def test_dbus(self):
        result, detail = hidepid.judge_dbus(self.probe())
        self.assertEqual(result, "PASS")
        self.assertIn("all 7", detail)
        denied = self.probe()["dbus"]
        # Each of the policy's methods is tried, so one rule missing shows.
        self.assertEqual(set(hidepid.DBUS_TRIES), {"Manager.GetUnitProcesses"} | {
            f"{kind}.GetProcesses" for kind in hidepid.UNIT_INTERFACES})
        allowed = self.probe(dbus=dict(denied, **{"Socket.GetProcesses": "allowed"}))
        result, detail = hidepid.judge_dbus(allowed)
        self.assertEqual(result, "FAIL")
        self.assertIn("Socket.GetProcesses", plain(detail))
        # Only a refusal passes: any other failure says nothing about the policy.
        other = self.probe(dbus=dict(denied, **{"Manager.GetUnitProcesses": "Call failed: Unit not found"}))
        self.assertEqual(hidepid.judge_dbus(other)[0], "WARN")
        fewer = self.probe(dbus={"Manager.GetUnitProcesses": "Access denied", "Scope.GetProcesses": "Access denied"})
        result, detail = hidepid.judge_dbus(fewer)
        self.assertEqual(result, "WARN")
        self.assertIn("not tried", detail)
        self.assertEqual(hidepid.judge_dbus(self.probe(dbus={"busctl": "not installed"}))[0], "WARN")

    def test_dbus_policy_file(self):
        policy = hidepid.render_dbus_policy("agentbox")
        self.assertEqual(hidepid.judge_dbus_policy(policy, True)[0], "PASS")
        self.assertEqual(hidepid.judge_dbus_policy(None, True)[0], "FAIL")
        self.assertEqual(hidepid.judge_dbus_policy(policy, False)[0], "FAIL")
        lifted = policy.replace('<deny send_destination="org.freedesktop.systemd1" '
                                'send_interface="org.freedesktop.systemd1.Socket" send_member="GetProcesses"/>', "")
        self.assertNotEqual(lifted, policy)
        for on_wsl, command in ((False, "server setup"), (True, "laptop setup")):
            with mock.patch("crewbox.launcher._on_wsl", return_value=on_wsl):
                result, detail = hidepid.judge_dbus_policy(lifted, True)
            self.assertEqual(result, "FAIL")
            self.assertIn(command, detail)  # the root step of this kind of host

    def test_secrets(self):
        self.assertEqual(hidepid.judge_secrets(self.probe(cmdlines=3))[0], "PASS")
        result, detail = hidepid.judge_secrets(self.probe(flagged=["pid 5 (notebook, uid 1000): --Server.token"]))
        self.assertEqual(result, "FAIL")
        self.assertIn("--Server.token", plain(detail))
        # Units and their files are looked through too, and named in the row.
        result, detail = hidepid.judge_secrets(self.probe(unitFiles=351, units=164, envFiles=3))
        self.assertEqual(result, "PASS")
        self.assertIn("351 unit files, 164 loaded units", plain(detail))
        result, detail = hidepid.judge_secrets(self.probe(flagged=["unit file /etc/systemd/system/x.service: "
                                                                   "Environment=API_KEY"]))
        self.assertEqual(result, "FAIL")
        self.assertIn("LoadCredential=", detail)
        result, detail = hidepid.judge_secrets(self.probe(unitsError="Access denied"))
        self.assertEqual(result, "WARN")


class Setup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = self.tmp.name
        self.fstab = os.path.join(t, "fstab")
        self.mountinfo = os.path.join(t, "mountinfo")
        self.policy = os.path.join(t, "dbus", "crewbox-agentbox.conf")
        os.makedirs(os.path.dirname(self.policy))
        with open(self.fstab, "w") as f:
            f.write(FSTAB)
        with open(self.mountinfo, "w") as f:
            f.write(MOUNTINFO_OFF)
        self.calls = []
        for patcher in (mock.patch.object(hidepid, "FSTAB", self.fstab),
                        mock.patch.object(hidepid, "MOUNTINFO", self.mountinfo),
                        mock.patch.object(hidepid, "DBUS_POLICY", self.policy),
                        mock.patch.object(hidepid.os, "chown"),
                        mock.patch.object(hidepid, "_system", side_effect=self.system)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def system(self, argv):
        self.calls.append(argv)
        if argv[:3] == ["mount", "-o", "remount"]:
            with open(self.mountinfo, "w") as f:
                f.write(MOUNTINFO_ON)
        return subprocess.CompletedProcess(argv, 0, "", "")

    def run_setup(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            did = hidepid.setup("agentbox")
        return did, out.getvalue()

    def test_first_run_then_already_done(self):
        did, text = self.run_setup()
        self.assertTrue(did)
        self.assertIn("will  add a /proc line", text)
        self.assertIn("will  remount /proc", text)
        self.assertIn("will  write", text)
        with open(self.fstab) as f:
            written = f.read()
        self.assertTrue(written.startswith(FSTAB))
        self.assertTrue(written.endswith(hidepid.FSTAB_LINE + "\n"))
        copies = [n for n in os.listdir(self.tmp.name) if n.startswith("fstab.crewbox-")]
        self.assertEqual(len(copies), 1)
        # The copy is root's alone from the start (fstab may hold a password).
        self.assertEqual(os.stat(os.path.join(self.tmp.name, copies[0])).st_mode & 0o777, 0o600)
        with open(os.path.join(self.tmp.name, copies[0])) as f:
            self.assertEqual(f.read(), FSTAB)
        self.assertIn(["systemctl", "reload", "dbus.service"], self.calls)

        did, text = self.run_setup()
        self.assertFalse(did)
        self.assertNotIn("will ", text)
        self.assertEqual(text.count("(already done)"), 3)

    def test_an_old_open_copy_is_closed(self):
        old = os.path.join(self.tmp.name, "fstab.crewbox-old.bak")
        with open(old, "w") as f:
            f.write(FSTAB)
        os.chmod(old, 0o644)
        os.symlink(self.fstab, os.path.join(self.tmp.name, "fstab.crewbox-link.bak"))
        before = os.stat(self.fstab).st_mode
        did, text = self.run_setup()
        self.assertEqual(os.stat(old).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.fstab).st_mode, before)  # a link isn't followed
        self.assertIn(f"{old} (crewbox's copy of {self.fstab}) is root's alone now (600)", text)
        _, text = self.run_setup()
        self.assertNotIn("root's alone now", text)

    def test_someone_elses_proc_line_is_not_changed(self):
        with open(self.fstab, "a") as f:
            f.write("proc /proc proc defaults 0 0\n")
        with self.assertRaises(CrewboxError) as caught, contextlib.redirect_stdout(io.StringIO()):
            hidepid.setup("agentbox")
        self.assertIn("hidepid=invisible", str(caught.exception))
        self.assertEqual(self.calls, [])

    def test_a_remount_that_does_not_take_stops(self):
        hidepid._system.side_effect = lambda argv: subprocess.CompletedProcess(argv, 32, "", "mount: bad option")
        with self.assertRaises(CrewboxError) as caught, contextlib.redirect_stdout(io.StringIO()):
            hidepid.setup("agentbox")
        self.assertIn("hidepid=0", str(caught.exception))


class Probe(unittest.TestCase):
    """The program `check` runs as agentbox prints counts and option names, never a command line."""

    def test_probe_runs(self):
        result = subprocess.run([sys.executable, "-I", "-c", hidepid.PROBE, "/bin/false",
                                 json.dumps(hidepid.DBUS_TRIES)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout)
        self.assertEqual(set(out), {"others", "other_uids", "cmdlines", "pid1", "own", "flagged", "dbus",
                                    "unitFiles", "units", "envFiles"})
        self.assertTrue(any(pid == os.getpid() or "Name:" in text for pid, text in out["own"]))
        # /bin/false stands in for busctl: every method is tried.
        self.assertEqual(out["dbus"], {label: "failed" for label in hidepid.DBUS_TRIES})

    def test_probe_reads_units_and_names_only(self):
        secret = UnitSettings.SECRET
        with tempfile.TemporaryDirectory() as t:
            units = os.path.join(t, "system")
            os.makedirs(os.path.join(units, "app.service.d"))
            env = os.path.join(t, "app.env")
            with open(env, "w") as f:
                f.write(f"API_TOKEN={secret}\n")
            with open(os.path.join(units, "app.service"), "w") as f:
                f.write(f"[Service]\nExecStart=/usr/bin/app --token {secret}\nEnvironmentFile={env}\n")
            with open(os.path.join(units, "app.service.d", "override.conf"), "w") as f:
                f.write(f"[Service]\nEnvironment=PASSWORD={secret}\n")
            os.symlink("/dev/null", os.path.join(units, "masked.service"))
            os.mkfifo(os.path.join(units, "fifo.service"))  # never waited on
            fake = os.path.join(t, "systemctl")
            with open(fake, "w") as f:
                f.write("#!/bin/sh\nprintf 'Id=web.service\\nEnvironment=SESSION_SECRET=%s\\n"
                        "ExecStart={ path=/usr/bin/web ; argv[]=/usr/bin/web --key %s ; ignore_errors=no }\\n"
                        "EnvironmentFiles=/nonexistent (ignore_errors=yes)\\n\\nId=other.socket\\n' "
                        f"{secret} {secret}\n")
            os.chmod(fake, 0o755)
            cfg = {"unitDirs": [units, os.path.join(t, "missing")], "systemctl": fake}
            result = subprocess.run([sys.executable, "-I", "-c", hidepid.PROBE, "", "{}", json.dumps(cfg)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout)
        self.assertNotIn(secret, result.stdout)
        self.assertEqual((out["unitFiles"], out["units"], out["envFiles"]), (2, 2, 1))
        flagged = sorted(f.split(": ", 1)[1] for f in out["flagged"] if "through systemd" in f or "file " in f)
        self.assertEqual(flagged, ["API_TOKEN=", "Environment=PASSWORD", "Environment=SESSION_SECRET",
                                   "ExecStart= --key", "ExecStart= --token"])

    def test_probe_without_busctl(self):
        result = subprocess.run([sys.executable, "-I", "-c", hidepid.PROBE, ""],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        self.assertEqual(json.loads(result.stdout)["dbus"], {"busctl": "not installed"})


# --- a laptop's exemption group ---------------------------------------------------------

def _pw(name, uid, gid):
    return mock.Mock(pw_name=name, pw_uid=uid, pw_gid=gid)


ACCOUNTS = {"sam": _pw("sam", 1000, 1000), "agentbox": _pw("agentbox", 1001, 1001)}


def trial_out(agentbox=None, member=None, alone=None, before=None, after=None):
    before = before or {"0": 40, "1000": 20, "1001": 8, "990": 1}
    return {"dir": "/run/crewbox-proc-x", "root_before": before, "root_after": after or before,
            "agentbox": {"seen": agentbox or {"1001": 8}}, "member": {"seen": member or dict(before)},
            "member_alone": {"seen": alone or {"1000": 20}}}


class Trial(unittest.TestCase):
    def test_kernel_instances(self):
        self.assertTrue(hidepid.kernel_has_instances("6.6.87.2-microsoft-standard-WSL2"))
        self.assertTrue(hidepid.kernel_has_instances("5.8.0"))
        self.assertFalse(hidepid.kernel_has_instances("5.4.0-150-generic"))
        self.assertFalse(hidepid.kernel_has_instances("unknown"))

    def test_judge_trial(self):
        reason, seen = hidepid.judge_trial(trial_out(), 1000, 1001)
        self.assertIsNone(reason)
        self.assertIn("agentbox saw 8 processes (its own), you with the group 69", seen)
        reason, _ = hidepid.judge_trial(trial_out(agentbox={"1001": 8, "1000": 3}), 1000, 1001)
        self.assertEqual(reason, "agentbox saw processes of uid 1000")
        reason, _ = hidepid.judge_trial(trial_out(member={"0": 40, "1000": 20}), 1000, 1001)
        self.assertEqual(reason, "you, in crewbox-ps, didn't see processes of uid 990, 1001")
        reason, _ = hidepid.judge_trial(trial_out(alone={"1000": 20, "0": 1}), 1000, 1001)
        self.assertIn("hidepid didn't hide them", reason)
        # An account whose only process ended during the trial isn't required.
        before = {"0": 40, "1000": 20, "1001": 8, "113": 1}
        reason, _ = hidepid.judge_trial(trial_out(before=before, after={"0": 40, "1000": 20, "1001": 8},
                                                  member={"0": 40, "1000": 20, "1001": 8}), 1000, 1001)
        self.assertIsNone(reason)
        self.assertEqual(hidepid.judge_trial({"error": "mount: bad option"}, 1000, 1001)[0], "mount: bad option")
        out = trial_out()
        out["member"] = {"error": "[Errno 1] Operation not permitted"}
        self.assertIn("the look as member failed", hidepid.judge_trial(out, 1000, 1001)[0])

    def test_the_trial_program_runs(self):
        # Unprivileged, with a stand-in for mount(8) that makes two process folders: the looks
        # fail at setgroups (no root), and the folder is gone afterwards.
        with tempfile.TemporaryDirectory() as tmp:
            fake_mount = os.path.join(tmp, "mount")
            fake_umount = os.path.join(tmp, "umount")
            with open(fake_mount, "w") as f:
                f.write(f"#!{sys.executable}\nimport os, sys\nfor pid in ('1', '42'):\n"
                        "    os.mkdir(os.path.join(sys.argv[-1], pid))\n")
            with open(fake_umount, "w") as f:
                f.write(f"#!{sys.executable}\nimport os, sys\nfor pid in ('1', '42'):\n"
                        "    os.rmdir(os.path.join(sys.argv[-1], pid))\n")
            os.chmod(fake_mount, 0o755)
            os.chmod(fake_umount, 0o755)
            parent = os.path.join(tmp, "run")
            os.mkdir(parent)
            me = [os.getuid(), os.getgid(), os.getgroups()]
            cfg = {"gid": 988, "who": [["agentbox", *me], ["member", *me], ["member_alone", *me]],
                   "mount": fake_mount, "umount": fake_umount, "parent": parent}
            result = subprocess.run([sys.executable, "-I", "-c", hidepid.TRIAL, json.dumps(cfg)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            out = json.loads(result.stdout)
            self.assertEqual(out["root_before"], {str(os.getuid()): 2})
            for label in ("agentbox", "member", "member_alone"):
                self.assertTrue("seen" in out[label] or "error" in out[label], out[label])
            self.assertEqual(os.listdir(parent), [])
            self.assertNotIn("42 ", result.stdout)  # counts by uid only

    def test_too_old_a_kernel_is_not_tried(self):
        with mock.patch.object(hidepid, "kernel_has_instances", return_value=False), \
                mock.patch.object(hidepid.subprocess, "run") as run:
            out = hidepid.trial(988, "sam")
        run.assert_not_called()
        self.assertIn("predates", out["error"])


class Group(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.members = None  # None: no group yet
        patches = [mock.patch.object(hidepid, "_system", side_effect=self.system),
                   mock.patch.object(hidepid.grp, "getgrnam", side_effect=self.getgrnam),
                   mock.patch.object(hidepid.pwd, "getpwnam", side_effect=ACCOUNTS.__getitem__)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def getgrnam(self, name):
        self.assertEqual(name, "crewbox-ps")
        if self.members is None:
            raise KeyError(name)
        return mock.Mock(gr_name=name, gr_gid=988, gr_mem=list(self.members))

    def system(self, argv):
        self.calls.append(argv)
        if argv[0] == "groupadd":
            self.members = []
        elif argv[:2] == ["gpasswd", "-a"]:
            self.members.append(argv[2])
        return subprocess.CompletedProcess(argv, 0, "", "")

    def run_group(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            gid = hidepid.ensure_group("sam", "agentbox")
        return gid, out.getvalue()

    def test_made_with_the_member_only(self):
        gid, text = self.run_group()
        self.assertEqual(gid, 988)
        self.assertEqual(self.calls, [["groupadd", "--system", "crewbox-ps"], ["gpasswd", "-a", "sam", "crewbox-ps"]])
        self.assertIn("sam is in crewbox-ps", text)
        self.calls.clear()
        _, text = self.run_group()
        self.assertEqual(self.calls, [])
        self.assertIn("(already done)", text)

    def test_agentbox_in_it_stops(self):
        self.members = ["sam", "agentbox"]
        with self.assertRaises(CrewboxError) as caught, contextlib.redirect_stdout(io.StringIO()):
            hidepid.ensure_group("sam", "agentbox")
        self.assertIn("gpasswd -d agentbox crewbox-ps", str(caught.exception))

    def test_someone_else_in_it_is_said(self):
        self.members = ["sam", "guest"]
        _, text = self.run_group()
        self.assertIn("crewbox-ps also has guest", text)

    def test_an_account_whose_primary_group_it_is_counts(self):
        # Gr_mem lists only supplementary members; an account with the group as its primary one is in it.
        self.members = ["sam"]
        svc = pwd.struct_passwd(("svc", "x", 998, 988, "", "/", "/usr/sbin/nologin"))
        with mock.patch.object(hidepid.pwd, "getpwall", return_value=[svc]):
            _, text = self.run_group()
        self.assertIn("crewbox-ps also has svc", text)

    def test_it_is_a_privileged_group(self):
        from crewbox import hostinfo
        self.assertIn(hidepid.EXEMPT_GROUP, hostinfo.PRIVILEGED_GROUPS)


class SetupWsl(Setup):
    def setUp(self):
        super().setUp()
        self.units = os.path.join(self.tmp.name, "systemd")
        self.trial_result = trial_out()
        for patcher in (mock.patch.object(hidepid, "UNIT_DIR", self.units),
                        mock.patch.object(hidepid, "ensure_group", return_value=988),
                        mock.patch.object(hidepid, "trial", side_effect=lambda *a: self.trial_result),
                        mock.patch.object(hidepid, "installed",
                                          side_effect=lambda u: u in ("systemd-logind.service", "polkit.service")),
                        mock.patch.object(hidepid, "_root_owned", return_value=True),
                        mock.patch.object(hidepid.pwd, "getpwnam", side_effect=ACCOUNTS.__getitem__)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_wsl(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            restart = hidepid.setup_wsl("sam", "agentbox")
        return restart, out.getvalue()

    def fstab_text(self):
        with open(self.fstab) as f:
            return f.read()

    def test_group_dropins_and_fstab_but_no_remount(self):
        restart, text = self.run_wsl()
        self.assertTrue(restart)
        self.assertTrue(self.fstab_text().endswith(hidepid.FSTAB_COMMENT_GROUP + "\n" + hidepid.proc_line(988) + "\n"))
        self.assertIn("hidepid with crewbox-ps works, tried on a /proc of its own", text)
        trial_line = next(l for l in text.splitlines() if "hidepid with crewbox-ps works" in l)
        self.assertNotIn("(already done)", trial_line)  # a test that ran, not a setting left as it was
        self.assertIn("/proc gets hidepid at WSL's next start", text)
        self.assertFalse([c for c in self.calls if c[0] == "mount"])  # never remounted live
        for unit in ("systemd-logind.service", "polkit.service"):
            with open(os.path.join(self.units, f"{unit}.d", "crewbox-hidepid.conf")) as f:
                self.assertIn("SupplementaryGroups=crewbox-ps\n", f.read())
        self.assertFalse(os.path.exists(os.path.join(self.units, "NetworkManager.service.d")))  # not installed
        self.assertIn(["systemctl", "daemon-reload"], self.calls)
        self.assertIn(["systemctl", "reload", "dbus.service"], self.calls)
        # Again: nothing to write; still waiting for the restart.
        self.calls.clear()
        restart, text = self.run_wsl()
        self.assertTrue(restart)
        self.assertNotIn("will ", text)
        self.assertEqual(self.calls, [])
        # After the restart, /proc has it: nothing is due.
        with open(self.mountinfo, "w") as f:
            f.write(MOUNTINFO_ON.replace("hidepid=invisible", "hidepid=invisible,gid=988"))
        restart, text = self.run_wsl()
        self.assertFalse(restart)
        self.assertIn("/proc is mounted with hidepid now", text)

    def test_a_failed_trial_falls_back_to_roots_group(self):
        self.trial_result = trial_out(agentbox={"1001": 8, "0": 2})
        restart, text = self.run_wsl()
        self.assertTrue(restart)
        self.assertIn("Falling back to root's group", text)
        self.assertIn("agentbox saw processes of uid 0", text)
        self.assertTrue(self.fstab_text().endswith(hidepid.FSTAB_COMMENT + "\n" + hidepid.FSTAB_LINE + "\n"))
        self.assertFalse(os.path.exists(self.units))  # no drop-ins without the group

    def test_crewboxs_own_line_gets_the_group(self):
        with open(self.fstab, "a") as f:
            f.write(hidepid.FSTAB_COMMENT + "\n" + hidepid.FSTAB_LINE + "\n")
        self.run_wsl()
        text = self.fstab_text()
        self.assertTrue(text.startswith(FSTAB))
        self.assertEqual([l for l in text.splitlines() if " /proc " in l], [hidepid.proc_line(988)])
        self.assertNotIn(hidepid.FSTAB_COMMENT + "\n", text)
        self.assertEqual(len([n for n in os.listdir(self.tmp.name) if n.startswith("fstab.crewbox-")]), 1)

    def test_someone_elses_hidepid_line_is_kept(self):
        with open(self.fstab, "a") as f:
            f.write("proc /proc proc defaults,hidepid=2 0 0\n")
        before = self.fstab_text()
        _, text = self.run_wsl()
        self.assertEqual(self.fstab_text(), before)
        self.assertIn("isn't crewbox's", text)


class Exempt(unittest.TestCase):
    LIVE = "rw,nosuid,nodev,noexec,relatime,hidepid=invisible,gid=988"

    def judge(self, live=LIVE, group=("crewbox-ps", 988, ["sam"]), user_gid=1001, dropins=None, running=None,
              session=(1000, 988), pid1=True):
        dropins = {"polkit.service": (hidepid.render_dropin("polkit.service"), True)} if dropins is None else dropins
        return hidepid.judge_exempt(live, group, "sam", "agentbox", user_gid, dropins,
                                    running if running is not None else {"polkit.service": [990, 988]},
                                    None if session is None else list(session), pid1)

    def test_pass(self):
        result, detail = self.judge()
        self.assertEqual(result, "PASS")
        self.assertIn("you and polkit.service see every account's processes; agentbox isn't in it", detail)

    def test_roots_group_and_no_hidepid(self):
        self.assertEqual(self.judge(live="rw,hidepid=invisible")[0], "PASS")
        self.assertIn("gid 0", self.judge(live="rw,hidepid=invisible")[1])
        self.assertEqual(self.judge(live="rw")[0], "SKIP")

    def test_failures(self):
        self.assertEqual(self.judge(group=None)[0], "FAIL")
        self.assertEqual(self.judge(group=("crewbox-ps", 988, ["sam", "agentbox"]))[0], "FAIL")
        self.assertEqual(self.judge(user_gid=988)[0], "FAIL")

    def test_warnings(self):
        cases = [
            (dict(group=("crewbox-ps", 988, ["sam", "guest"])), "also has guest"),
            (dict(group=("crewbox-ps", 988, [])), "you aren't in crewbox-ps"),
            (dict(session=(1000,)), "this WSL window doesn't have crewbox-ps yet"),
            (dict(pid1=False), "this WSL window doesn't have crewbox-ps yet"),
            (dict(dropins={"polkit.service": (None, True)}), "crewbox-hidepid.conf is missing"),
            (dict(dropins={"polkit.service": ("[Service]\n", True)}), "is not crewbox's"),
            (dict(dropins={"polkit.service": (hidepid.render_dropin("polkit.service"), False)}), "is not crewbox's"),
            (dict(running={"polkit.service": [990]}), "polkit.service started before its drop-in"),
            (dict(group=("other", 988, ["sam"])), "not crewbox's crewbox-ps"),
        ]
        for kwargs, words in cases:
            result, detail = self.judge(**kwargs)
            self.assertEqual(result, "WARN", kwargs)
            self.assertIn(words, detail, kwargs)

    def test_as_root_the_window_isnt_judged(self):
        # `check` at the end of setup runs as root, whose groups aren't the member's window's.
        self.assertEqual(self.judge(session=None, pid1=False)[0], "PASS")
        self.assertEqual(self.judge(session=(1000,))[0], "WARN")

    def test_proc_row(self):
        line = hidepid.fstab_proc(hidepid.proc_line(988))
        self.assertEqual(hidepid.judge_proc(self.LIVE, line, True)[0], "PASS")
        result, detail = hidepid.judge_proc("rw", line, True)
        self.assertEqual(result, "FAIL")
        self.assertIn("wsl --shutdown", detail)
        result, detail = hidepid.judge_proc("rw,hidepid=invisible", line, True)
        self.assertEqual(result, "WARN")
        self.assertIn("gid 0, but /etc/fstab says gid 988", detail)


if __name__ == "__main__":
    unittest.main()
