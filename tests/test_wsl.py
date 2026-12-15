"""WSL's own protections on a laptop host: wsl.conf, the interop and WSLg lock,
.wslconfig, and the WSL rows of `crewbox check`. The vsock drop-in moved to limits.py (test_limits)."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import contextlib
import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from crewbox import firewall, wsl
from crewbox.ui import CrewboxError, plain

# /etc/wsl.conf on a test laptop.
WSL_CONF = """[boot]
systemd=true

[user]
default=sam

[automount]
options = "uid=1000,gid=1000,umask=077"
"""

# /proc/self/mountinfo lines from a test laptop, trimmed.
MOUNTINFO = (
    "79 63 0:52 / /mnt/c rw,noatime - 9p C:\\134 rw,aname=drvfs;path=C:\\;uid=1000;gid=1000;metadata;uid=1000;"
    "gid=1000;umask=077;symlinkroot=/mnt/,cache=5,access=client,msize=65536,trans=fd,rfd=8,wfd=8\n"
    "70 63 0:44 / /usr/lib/wsl/drivers ro,nosuid,nodev,noatime - 9p drivers ro,dirsync,aname=drivers;fmask=222;"
    "dmask=222,mmap,access=client,msize=65536,trans=fd,rfd=7,wfd=7\n"
    "63 1 8:48 / / rw,relatime - ext4 /dev/sdd rw,discard,errors=remount-ro,data=ordered\n"
)


def read(path, newline=""):
    if not os.path.exists(path):
        return None
    with open(path, newline=newline) as f:
        return f.read()


class Ini(unittest.TestCase):
    def test_get(self):
        self.assertEqual(wsl.ini_get(WSL_CONF, "automount", "options"), "uid=1000,gid=1000,umask=077")
        self.assertEqual(wsl.ini_get(WSL_CONF, "boot", "systemd"), "true")
        self.assertIsNone(wsl.ini_get(WSL_CONF, "interop", "enabled"))
        self.assertEqual(wsl.ini_get("[wsl2]\nnetworkingMode=mirrored # comment\n", "WSL2", "networkingmode"),
                         "mirrored")

    def test_set_replaces_in_place_and_keeps_the_rest(self):
        text = wsl.ini_set(WSL_CONF, "automount", "options", '"uid=1000,gid=1000,umask=077,case=dir"')
        self.assertIn('options = "uid=1000,gid=1000,umask=077,case=dir"', text)
        self.assertIn("[boot]\nsystemd=true", text)
        self.assertEqual(text.count("options"), 1)

    def test_set_adds_a_key_or_a_section(self):
        text = wsl.ini_set("[wsl2]\nmemory=22GB\nswap=8GB\n\n[experimental]\nautoMemoryReclaim=gradual\n",
                           "wsl2", "guiApplications", "false")
        self.assertIn("swap=8GB\nguiApplications = false\n\n[experimental]", text)
        text = wsl.ini_set(text, "general", "instanceIdleTimeout", "-1")
        self.assertTrue(text.endswith("[general]\ninstanceIdleTimeout = -1\n"))
        self.assertEqual(wsl.ini_set("", "automount", "options", '"x"'), '[automount]\noptions = "x"\n')

    def test_a_repeated_key_keeps_one(self):
        text = wsl.ini_set("[automount]\noptions=a\noptions=b\n", "automount", "options", '"c"')
        self.assertEqual(wsl.ini_get(text, "automount", "options"), "c")
        self.assertIn("# options=a", text)


class Automount(unittest.TestCase):
    def test_wanted_options(self):
        self.assertEqual(wsl.wanted_automount(None, 1000, 1000), "uid=1000,gid=1000,umask=077")
        # Metadata and other masks go; the member's other options stay.
        self.assertEqual(wsl.wanted_automount("metadata,uid=1000,gid=1000,umask=022,fmask=11,case=dir", 1000, 1000),
                         "uid=1000,gid=1000,umask=077,case=dir")

    def test_drive_mounts(self):
        mounts = wsl.drive_mounts(MOUNTINFO)
        self.assertEqual([p for p, _ in mounts], ["/mnt/c"])  # not the driver store, not /
        self.assertEqual(mounts[0][1]["umask"], "077")
        self.assertIn("metadata", mounts[0][1])

    def test_live_problem(self):
        mounts = wsl.drive_mounts(MOUNTINFO)
        self.assertIn("metadata", wsl.live_drive_problem(mounts, 1000))  # Still live
        mounts = [("/mnt/c", wsl.parse_options("uid=1000;gid=1000;umask=022"))]
        self.assertIn("umask=077", wsl.live_drive_problem(mounts, 1000))
        mounts = [("/mnt/c", wsl.parse_options("uid=1000;gid=1000;umask=077"))]
        self.assertIsNone(wsl.live_drive_problem(mounts, 1000))

    def setup_files(self, conf):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path, backup = os.path.join(tmp.name, "wsl.conf"), os.path.join(tmp.name, "wsl.conf.bak-crewbox")
        if conf is not None:
            with open(path, "w") as f:
                f.write(conf)
        for name, value in {"WSL_CONF": path, "WSL_CONF_BACKUP": backup}.items():
            patcher = mock.patch.object(wsl, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(wsl.os, "chown")
        patcher.start()
        self.addCleanup(patcher.stop)
        return path, backup

    def run_setup(self, mountinfo, assume_yes=True):
        real = wsl._read
        out = io.StringIO()
        with mock.patch.object(wsl, "_read", side_effect=lambda p: mountinfo if p == "/proc/self/mountinfo"
                               else real(p)), contextlib.redirect_stdout(out):
            restart = wsl.setup_automount(1000, 1000, assume_yes)
        return restart, out.getvalue()

    def test_set_once_then_done(self):
        path, backup = self.setup_files("[boot]\nsystemd=true\n\n[automount]\noptions = \"metadata,umask=022\"\n")
        restart, text = self.run_setup(MOUNTINFO)
        self.assertTrue(restart)
        self.assertIn("will  mount Windows drives private to you", text)
        self.assertIn("chmod on files under /mnt/c no longer sticks", text)
        with open(path) as f:
            self.assertEqual(wsl.ini_get(f.read(), "automount", "options"), "uid=1000,gid=1000,umask=077")
        with open(backup) as f:
            self.assertIn("metadata", f.read())
        # Written, but WSL hasn't restarted: still a restart, and nothing written again.
        restart, text = self.run_setup(MOUNTINFO)
        self.assertTrue(restart)
        self.assertNotIn("will ", text)
        self.assertIn("WSL reads it only when it starts", text)
        # After the restart.
        live = MOUNTINFO.replace("metadata;", "")
        restart, text = self.run_setup(live)
        self.assertFalse(restart)
        self.assertIn("(already done)", text)

    def test_no_wsl_conf_yet(self):
        path, backup = self.setup_files(None)
        restart, _ = self.run_setup(MOUNTINFO)
        self.assertTrue(restart)
        self.assertFalse(os.path.exists(backup))
        with open(path) as f:
            self.assertEqual(f.read(), '[automount]\noptions = "uid=1000,gid=1000,umask=077"\n')
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644)

    def test_declined_changes_nothing(self):
        path, _ = self.setup_files(WSL_CONF.replace("umask=077", "umask=022"))
        with mock.patch.object(wsl, "confirm", return_value=False):
            restart, text = self.run_setup(MOUNTINFO, assume_yes=False)
        self.assertFalse(restart)
        self.assertIn("left", text)
        with open(path) as f:
            self.assertIn("umask=022", f.read())


class Lock(unittest.TestCase):
    def test_script_and_units(self):
        script = wsl.render_lock_script(1000, 1001)
        compile(script, "wsl-lock.py", "exec")
        self.assertIn("MEMBER_GID = 1000", script)
        self.assertIn("AGENT_UID = 1001", script)
        self.assertIn('["/mnt/wslg", "/mnt/wslg/.X11-unix"]', script)
        # No wait for WSLg's folders; a wait for /run/WSL, in lock_interop only.
        self.assertEqual(script.count("time.sleep("), 1)
        interop = script[script.index("def lock_interop"):script.index("def entries_of")]
        self.assertIn("time.sleep(", interop)
        self.assertIn("RUN_WSL_WAIT = 15", script)
        units = wsl.render_lock_units(1001, 255)
        self.assertEqual(sorted(os.path.basename(p) for p in units), sorted(wsl.LOCK_UNITS))
        service = units[os.path.join(wsl.UNIT_DIR, wsl.LOCK_UNIT)]
        self.assertIn(f"ExecStart=/usr/bin/python3 -I {wsl.LOCK_SCRIPT}", service)
        self.assertNotIn("RemainAfterExit", service)  # the path unit must be able to run it again
        # Before sysinit.target, so before cron, at and agentbox's user manager; no default dependencies,
        # or systemd would order it after sysinit.target itself.
        self.assertIn("DefaultDependencies=no", service)
        self.assertIn("Before=sysinit.target cron.service atd.service user@1001.service shutdown.target", service)
        self.assertIn("WantedBy=sysinit.target", service)
        self.assertNotIn("tailscaled", service.split("[Unit]")[1])
        # tailscaled makes /run/tailscale afresh at each start: a second unit runs the lock after it.
        tailscale = units[os.path.join(wsl.UNIT_DIR, wsl.LOCK_TAILSCALE_UNIT)]
        self.assertIn("After=tailscaled.service\nBefore=user@1001.service", tailscale)
        self.assertIn(f"ExecStart=/usr/bin/python3 -I {wsl.LOCK_SCRIPT}", tailscale)
        self.assertIn('RUN_DENIED = ["/run/tailscale"]', script)
        path_unit = units[os.path.join(wsl.UNIT_DIR, wsl.LOCK_PATH_UNIT)]
        self.assertIn("PathChanged=/run/WSL\nPathChanged=/run/tailscale\n", path_unit)
        self.assertIn("\nUnit=crewbox-wsl-lock.service\n", path_unit)
        self.assertIn("DefaultDependencies=no\nBefore=sysinit.target paths.target shutdown.target", path_unit)
        self.assertFalse(hasattr(wsl, "render_vsock_dropin"))  # limits.py writes agentbox's services' drop-in

    def test_the_watchers_limits(self):
        # No start limit on the lock; a trigger limit on the watcher only where systemd knows
        # the keys (250 and later), far above what a running lock reaches (measured).
        for version in (249, 255):
            units = wsl.render_lock_units(1001, version)
            service = units[os.path.join(wsl.UNIT_DIR, wsl.LOCK_UNIT)]
            path_unit = units[os.path.join(wsl.UNIT_DIR, wsl.LOCK_PATH_UNIT)]
            self.assertIn("\nStartLimitIntervalSec=0\n", service.split("[Service]")[0])
            if version >= 250:
                self.assertIn("\nTriggerLimitIntervalSec=10s\nTriggerLimitBurst=1000\nUnit=", path_unit)
            else:
                self.assertNotIn("TriggerLimit", path_unit.replace("# systemd 249 has no trigger limit", ""))
                self.assertIn("# systemd 249 has no trigger limit for path units", path_unit)
            self.assertEqual(path_unit.split("[Path]")[1].count("Unit="), 1)
        with mock.patch.object(wsl, "_system", return_value=mock.Mock(stdout="systemd 249 (249.11-0ubuntu3.23)\n")):
            wsl.systemd_version.cache_clear()
            try:
                self.assertEqual(wsl.systemd_version(), 249)
                self.assertEqual(wsl.wanted_files(1000, 1001, tailscaled=False),
                                 wsl.wanted_files(1000, 1001, tailscaled=False, systemd=249))
            finally:
                wsl.systemd_version.cache_clear()

    def load_script(self, run_wsl, wslg, run_denied=(), boot_record=None):
        source = wsl.render_lock_script(os.getgid(), 1001)

        def swap(old, new):
            # Each real path is replaced, or the test stops: it must never chmod or set ACLs on the real
            # /run/WSL, /mnt/wslg or /run/tailscale because the script's wording changed.
            self.assertEqual(source.count(old), 1, f"the lock script no longer says {old!r}: update this test")
            return source.replace(old, new)
        source = swap('RUN_WSL = "/run/WSL"', f"RUN_WSL = {run_wsl!r}")
        source = swap('["/mnt/wslg", "/mnt/wslg/.X11-unix"]', json.dumps(wslg))
        source = swap('RUN_DENIED = ["/run/tailscale"]', f"RUN_DENIED = {json.dumps(list(run_denied))}")
        boot_record = boot_record or os.path.join(os.path.dirname(run_wsl), "boot-record.json")  # never /run's
        source = swap('BOOT_RECORD = "/run/crewbox/wsl-lock-boot.json"', f"BOOT_RECORD = {boot_record!r}")
        main = source[source.index('\nmode = sys.argv[1]'):]
        self.assertTrue(main.endswith("if failed:\n    sys.exit(1)\n"))
        namespace = {}
        exec(compile(source.replace(main, "\n"), "wsl-lock.py", "exec"), namespace)
        namespace["__main__"] = main
        # ... and what the script would act on is the test's own folders, nothing else
        self.assertEqual((namespace["RUN_WSL"], namespace["WSLG"], namespace["RUN_DENIED"]),
                         (run_wsl, list(wslg), list(run_denied)))
        for path in (namespace["RUN_WSL"], *namespace["WSLG"], *namespace["RUN_DENIED"], namespace["BOOT_RECORD"]):
            self.assertFalse(path.startswith(("/run/", "/mnt/")), path)
        return namespace

    def run_main(self, script, mode, records):
        """The script's main part, with `mode` and the records caught."""
        namespace = dict(script)
        namespace["sys"] = mock.Mock(argv=["wsl-lock.py", mode], exit=mock.Mock(side_effect=SystemExit))
        namespace["record"] = lambda ok, why, **more: records.append(("gate", ok, why, more))
        namespace["record_boot"] = lambda ok, why, **more: records.append(("boot", ok, why, more))
        try:
            exec(compile(script["__main__"], "wsl-lock.py", "exec"), namespace)
        except SystemExit:
            pass

    def test_only_the_first_run_at_a_wsl_start_records(self):
        # "lock at this boot" warns when the lock's first run found no /run/WSL; the path unit's later
        # runs (the same service) don't overwrite it.
        with tempfile.TemporaryDirectory() as tmp:
            record = os.path.join(tmp, "wsl-lock-boot.json")
            script = self.load_script(os.path.join(tmp, "never"), [], boot_record=record)
            script["RUN_WSL_WAIT"] = 0.1
            records = []
            with contextlib.redirect_stdout(io.StringIO()):
                self.run_main(script, "boot", records)
            self.assertEqual(records, [("boot", False, f"{tmp}/never didn't appear within 0.1 s", {"run_wsl": False})])
            open(record, "w").close()  # the first run's record is there
            records.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                self.run_main(script, "boot", records)
            self.assertEqual(records, [])

    def test_ready_locks_and_says_without_a_record(self):
        # The refresh timer asks whether the gate would pass now; it locks as the gate does, records nothing.
        with tempfile.TemporaryDirectory() as tmp:
            run_wsl = os.path.join(tmp, "WSL")
            os.mkdir(run_wsl)
            os.chmod(run_wsl, 0o755)
            script = self.load_script(run_wsl, [])
            records = []
            with mock.patch.object(os, "chown"), mock.patch("time.sleep") as sleep:
                self.assertEqual(script["ready"](), 1)  # not root's here, so not in place
                script["problem"] = lambda: None
                self.assertEqual(script["ready"](), 0)
            sleep.assert_not_called()
            self.assertEqual(stat.S_IMODE(os.stat(run_wsl).st_mode), 0o750)
            self.run_main(dict(script, ready=lambda: 0), "ready", records)
            self.assertEqual(records, [])

    def test_the_script_denies_agentbox_and_locks_interop(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_wsl = os.path.join(tmp, "WSL")
            wslg = [os.path.join(tmp, "wslg"), os.path.join(tmp, "wslg", ".X11-unix")]
            os.makedirs(wslg[1])
            os.mkdir(run_wsl)
            os.chmod(run_wsl, 0o755)  # A mode given to mkdir is cut by the umask
            os.chmod(wslg[0], 0o1777)
            script = self.load_script(run_wsl, wslg)
            with mock.patch.object(os, "chown") as chown:
                script["lock_interop"](True)
            if os.stat(run_wsl).st_gid != os.getgid():
                chown.assert_called_once()
            self.assertEqual(stat.S_IMODE(os.stat(run_wsl).st_mode), 0o750)
            try:
                script["lock_wslg"]()
            except OSError as exc:  # a filesystem without ACLs
                self.skipTest(f"no ACLs here: {exc}")
            for path in wslg:
                self.assertTrue(firewall.denies(path, 1001), path)
            self.assertEqual(stat.S_IMODE(os.stat(wslg[0]).st_mode) & 0o777, 0o777)  # the mode stays
            tailscale = os.path.join(tmp, "tailscale")
            os.mkdir(tailscale)
            os.chmod(tailscale, 0o755)
            script = self.load_script(run_wsl, wslg, [tailscale, os.path.join(tmp, "absent")])
            script["lock_run"]()
            self.assertTrue(firewall.denies(tailscale, 1001))
            self.assertEqual(stat.S_IMODE(os.stat(tailscale).st_mode), 0o755)
            before = os.getxattr(wslg[0], firewall.ACL_ATTR)
            script["lock_wslg"]()  # a second run changes nothing
            self.assertEqual(os.getxattr(wslg[0], firewall.ACL_ATTR), before)

    def test_lock_problem_names_what_is_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_wsl, tailscale, wslg, gone = (os.path.join(tmp, n) for n in ("WSL", "tailscale", "wslg", "gone"))
            for path in (run_wsl, tailscale, wslg):
                os.mkdir(path)
                os.chmod(path, 0o750)
            with mock.patch.object(wsl, "RUN_WSL", run_wsl), mock.patch.object(wsl, "RUN_DENIED", (tailscale,)), \
                    mock.patch.object(wsl, "WSLG_DENIED", (wslg,)), mock.patch.object(wsl, "denies", return_value=True):
                self.assertIn(f"{run_wsl} is 750 uid {os.getuid()}", wsl.lock_problem(os.getgid(), 1001))
            with mock.patch.object(wsl, "RUN_WSL", gone), mock.patch.object(wsl, "RUN_DENIED", (tailscale, gone)), \
                    mock.patch.object(wsl, "WSLG_DENIED", (wslg,)), \
                    mock.patch.object(wsl, "denies", side_effect=lambda path, uid: path == wslg):
                self.assertEqual(wsl.lock_problem(0, 1001), f"{tailscale} has no ACL entry denying agentbox")
            with mock.patch.object(wsl, "RUN_WSL", gone), mock.patch.object(wsl, "RUN_DENIED", (gone,)), \
                    mock.patch.object(wsl, "WSLG_DENIED", (wslg,)), mock.patch.object(wsl, "denies", return_value=True):
                self.assertIsNone(wsl.lock_problem(0, 1001))

    def test_no_wslg_no_wait(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = self.load_script(os.path.join(tmp, "absent"), [os.path.join(tmp, "no-wslg"), "/nope"])
            with mock.patch("time.sleep") as sleep:
                script["lock_interop"](False)  # the gate's call: no wait
                script["lock_wslg"]()
            sleep.assert_not_called()

    def test_the_lock_waits_for_run_wsl(self):
        # At a WSL start it waits for WSL to make /run/WSL, then locks it; it gives up after the wait.
        with tempfile.TemporaryDirectory() as tmp:
            run_wsl = os.path.join(tmp, "WSL")
            script = self.load_script(run_wsl, [])
            slept = []

            def sleep(seconds):
                slept.append(seconds)
                if len(slept) == 3:
                    os.mkdir(run_wsl)
                    os.chmod(run_wsl, 0o777)
            with mock.patch("time.sleep", side_effect=sleep), mock.patch.object(os, "chown"):
                script["lock_interop"](True)
            self.assertEqual(len(slept), 3)
            self.assertEqual(stat.S_IMODE(os.stat(run_wsl).st_mode), 0o750)
            script = self.load_script(os.path.join(tmp, "never"), [])
            script["RUN_WSL_WAIT"] = 0.2
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                script["lock_interop"](True)
            self.assertIn("didn't appear within", out.getvalue())

    def test_the_gate_locks_then_refuses_what_it_couldnt(self):
        # Before agentbox's user manager starts, lock again and pass only if all is locked.
        with tempfile.TemporaryDirectory() as tmp:
            run_wsl = os.path.join(tmp, "WSL")
            os.mkdir(run_wsl)
            os.chmod(run_wsl, 0o755)
            script = self.load_script(run_wsl, [])
            recorded = []
            script["record"] = lambda ok, why, **more: recorded.append((ok, why, more))
            with mock.patch.object(os, "chown"), contextlib.redirect_stdout(io.StringIO()):
                script["gate"]()
            self.assertEqual(stat.S_IMODE(os.stat(run_wsl).st_mode), 0o750)  # it locked first
            # Not root's here (chown is mocked), so the real check refuses; with all locked it passes.
            self.assertEqual(recorded, [(False, f"{run_wsl} not 750 root:{os.getgid()}", {"run_wsl": True})])
            script["problem"] = lambda: None
            recorded.clear()
            with mock.patch.object(os, "chown"), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(script["gate"](), 0)
            self.assertEqual(recorded, [(True, "", {"run_wsl": True})])

    def test_the_gate_waits_for_run_wsl_and_says_when_it_found_none(self):
        # The gate waits as the boot lock does, and its record says /run/WSL wasn't there.
        with tempfile.TemporaryDirectory() as tmp:
            run_wsl = os.path.join(tmp, "WSL")
            script = self.load_script(run_wsl, [])
            recorded, slept = [], []
            script["record"] = lambda ok, why, **more: recorded.append((ok, why, more))

            def sleep(seconds):
                slept.append(seconds)
                if len(slept) == 2:
                    os.mkdir(run_wsl)
                    os.chmod(run_wsl, 0o777)
            with mock.patch("time.sleep", side_effect=sleep), mock.patch.object(os, "chown"), \
                    contextlib.redirect_stdout(io.StringIO()):
                script["problem"] = lambda: None
                self.assertEqual(script["gate"](), 0)
            self.assertEqual(len(slept), 2)
            self.assertEqual(stat.S_IMODE(os.stat(run_wsl).st_mode), 0o750)
            self.assertEqual(recorded, [(True, "", {"run_wsl": True})])
            script = self.load_script(os.path.join(tmp, "never"), [])
            script["RUN_WSL_WAIT"] = 0.1
            script["record"] = lambda ok, why, **more: recorded.append((ok, why, more))
            recorded.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(script["gate"](), 0)
            self.assertEqual(recorded, [(True, "", {"run_wsl": False})])
            script["problem"] = lambda: "/run/WSL not 750 root:1000"
            recorded.clear()
            out = io.StringIO()
            with mock.patch.object(os, "chown"), contextlib.redirect_stdout(out):
                self.assertEqual(script["gate"](), 1)
            self.assertEqual(recorded, [(False, "/run/WSL not 750 root:1000", {"run_wsl": False})])
            self.assertIn("refusing to start agentbox's user manager", out.getvalue())

    def test_tailscaled_dropin(self):
        # Tailscaled's folder is closed before tailscaled makes its socket, each time it starts.
        text = wsl.render_tailscaled_dropin()
        self.assertIn(f"\nExecStartPre=-+/usr/bin/python3 -I {wsl.LOCK_SCRIPT} tailscale\n", text)
        self.assertIn("[Service]\n", text)
        self.assertIn(wsl.TAILSCALED_DROPIN, wsl.wanted_files(1000, 1001, tailscaled=True))
        self.assertNotIn(wsl.TAILSCALED_DROPIN, wsl.wanted_files(1000, 1001, tailscaled=False))
        self.assertEqual(wsl.TAILSCALED_DROPIN, "/etc/systemd/system/tailscaled.service.d/crewbox-lock.conf")

    def test_setup_lock(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        calls, enabled, locked = [], [False], [False]

        def system(argv):
            calls.append(argv)
            out = ""
            if argv[:2] == ["systemctl", "is-enabled"]:
                out = ("enabled\n" if enabled[0] else "disabled\n") * (len(argv) - 2)
            elif argv[:2] == ["systemctl", "reenable"]:
                enabled[0] = True
            elif argv == ["systemctl", "start", wsl.LOCK_UNIT]:
                locked[0] = True
            return subprocess.CompletedProcess(argv, 0, out, "")
        for name, value in {"LOCK_SCRIPT": os.path.join(tmp.name, "etc", "wsl-lock.py"),
                            "UNIT_DIR": os.path.join(tmp.name, "systemd"),
                            "TAILSCALED_DROPIN": os.path.join(tmp.name, "systemd", "tailscaled.service.d", "c.conf"),
                            "TAILSCALED_UNIT_FILES": (os.path.join(tmp.name, "tailscaled.service"),)}.items():
            patcher = mock.patch.object(wsl, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for patcher in (mock.patch.object(wsl, "_system", side_effect=system),
                        mock.patch.object(wsl.os, "chown"),
                        mock.patch.object(wsl, "root_owned", side_effect=os.path.exists),
                        mock.patch.object(wsl, "lock_problem", side_effect=lambda gid, uid: None if locked[0]
                                          else "/run/WSL is 755")):
            patcher.start()
            self.addCleanup(patcher.stop)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            did = wsl.setup_lock(1000, 1001)
        text = out.getvalue()
        self.assertTrue(did)
        self.assertIn("will  write", text)
        self.assertIn("will  close interop and WSLg to agentbox now (/run/WSL is 755)", text)
        self.assertIn(["systemctl", "start", wsl.LOCK_UNIT], calls)
        self.assertIn(["systemctl", "reenable", *wsl.LOCK_UNITS], calls)  # links from the old [Install] go
        for unit in wsl.LOCK_UNITS:
            self.assertTrue(os.path.exists(os.path.join(wsl.UNIT_DIR, unit)))
        self.assertFalse(os.path.exists(os.path.join(wsl.UNIT_DIR, "user@1001.service.d")))  # vsock: limits.py
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            did = wsl.setup_lock(1000, 1001)
        self.assertFalse(did)
        self.assertNotIn("will ", out.getvalue())
        self.assertIn("(already done)", out.getvalue())

    def test_a_lock_that_does_not_take_stops(self):
        with mock.patch.object(wsl, "wanted_files", return_value={}), \
                mock.patch.object(wsl, "_system", return_value=subprocess.CompletedProcess([], 0, "enabled\nenabled\n",
                                                                                           "")), \
                mock.patch.object(wsl, "lock_problem", return_value="/run/WSL is 755"), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(CrewboxError):
                wsl.setup_lock(1000, 1001)


class WindowsSide(unittest.TestCase):
    def test_profile_from_interop(self):
        with tempfile.TemporaryDirectory() as tmp:
            def run(argv):
                out = "C:\\Users\\alex\r\n" if argv[0] == wsl.CMD_EXE else tmp + "\n"
                return subprocess.CompletedProcess(argv, 0, out, "")
            self.assertEqual(wsl.windows_profile(run), tmp)

    def test_profile_without_interop(self):
        def run(argv):
            raise OSError("no interop")
        with mock.patch.object(wsl.os, "listdir", return_value=["Public", "Default", "alex", "desktop.ini"]), \
                mock.patch.object(wsl.os.path, "isdir", return_value=True):
            self.assertEqual(wsl.windows_profile(run), "/mnt/c/Users/alex")
        with mock.patch.object(wsl.os, "listdir", return_value=["alex", "sam"]), \
                mock.patch.object(wsl.os.path, "isdir", return_value=True):
            self.assertIsNone(wsl.windows_profile(run))

    def test_modes(self):
        self.assertEqual(wsl.networking_mode(None), "nat")
        self.assertEqual(wsl.networking_mode("[wsl2]\nnetworkingMode=Mirrored\n"), "mirrored")
        self.assertEqual(wsl.networking_mode("[experimental]\nnetworkingMode=mirrored\n"), "mirrored")
        self.assertTrue(wsl.gui_on("[wsl2]\nmemory=22GB\n"))
        self.assertFalse(wsl.gui_on("[wsl2]\nguiApplications=false\n"))
        self.assertTrue(wsl.keep_awake_on("[general]\ninstanceIdleTimeout=-1\n"))
        self.assertFalse(wsl.keep_awake_on("[wsl2]\ninstanceIdleTimeout=-1\n"))  # [general], per Microsoft

    def run_wslconfig(self, data, awake, assume_yes=False, profile=None):
        """data: the file's bytes or text (None: no file). Returns (changed, written bytes, output, backups)."""
        if profile is None:
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            profile = tmp.name
        path = os.path.join(profile, ".wslconfig")
        if data is not None:
            with open(path, "wb") as f:
                f.write(data.encode() if isinstance(data, str) else data)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(wsl, "is_interactive", return_value=False):
            changed_ = wsl.setup_wslconfig(profile, awake, assume_yes)
        written = None
        if os.path.exists(path):
            with open(path, "rb") as f:
                written = f.read()
        return changed_, written, out.getvalue(), wsl.wslconfig_backups(profile)

    def test_wslg_off_and_keep_awake(self):
        old = "[wsl2]\nmemory=22GB\nswap=8GB\n\n[experimental]\nautoMemoryReclaim=gradual\n"
        changed_, written, text, backups = self.run_wslconfig(old, "yes")
        self.assertTrue(changed_)
        written = written.decode()
        self.assertIn("guiApplications = false\r\n", written)
        self.assertIn("[general]\r\ninstanceIdleTimeout = -1\r\n", written)
        self.assertIn("memory=22GB", written)
        self.assertEqual(len(backups), 1)  # A dated copy per change
        self.assertRegex(os.path.basename(backups[0]), r"^\.wslconfig\.bak-crewbox-\d{8}-\d{6}$")
        with open(backups[0]) as f:
            self.assertEqual(f.read(), old)
        self.assertIn("will  turn WSLg off", text)
        self.assertFalse(any(n.endswith("crewbox-tmp") for n in os.listdir(os.path.dirname(backups[0]))))

    def test_wslg_is_always_turned_off(self):
        # No --gui choice any more; a .wslconfig that turns WSLg on is changed.
        changed_, written, text, _ = self.run_wslconfig("[wsl2]\nguiApplications=true\n", "no")
        self.assertTrue(changed_)
        self.assertIn(b"guiApplications = false", written)
        self.assertNotIn(b"guiApplications=true", written)

    def test_already_off_and_no_keep_awake_changes_nothing(self):
        changed_, written, text, backups = self.run_wslconfig("[wsl2]\nguiApplications=false\n", "no")
        self.assertFalse(changed_)
        self.assertEqual(written, b"[wsl2]\nguiApplications=false\n")
        self.assertEqual(backups, [])
        self.assertIn("WSLg is off", text)

    def test_no_answer_keeps_what_is_there(self):
        changed_, _, text, _ = self.run_wslconfig("[wsl2]\nguiApplications=false\n[general]\ninstanceIdleTimeout=-1\n",
                                                  None, assume_yes=True)
        self.assertFalse(changed_)
        self.assertIn("keep-awake stays on", text)

    def test_no_wslconfig_yet(self):
        changed_, written, _, backups = self.run_wslconfig(None, "no")
        self.assertTrue(changed_)
        self.assertEqual(written, b"[wsl2]\r\nguiApplications = false\r\n")
        # An empty copy says there was no file, so uninstall can take crewbox's keys out again.
        self.assertEqual(len(backups), 1)
        with open(backups[0], "rb") as f:
            self.assertEqual(f.read(), b"")

    def test_no_profile_stops(self):
        with self.assertRaises(CrewboxError) as caught, contextlib.redirect_stdout(io.StringIO()):
            wsl.setup_wslconfig(None, "yes", False)
        self.assertIn("guiApplications=false", str(caught.exception))

    def test_utf16_is_read_and_written_back_as_utf16(self):
        # Notepad can save .wslconfig as UTF-16; it was a decode error.
        for encoding, bom in (("utf-16", b"\xff\xfe"), ("utf-16-le", b""), ("utf-8-sig", b"\xef\xbb\xbf")):
            with self.subTest(encoding=encoding):
                old = "[wsl2]\r\nmemory=8GB\r\n".encode(encoding)
                changed_, written, _, backups = self.run_wslconfig(old, "no")
                self.assertTrue(changed_)
                self.assertTrue(written.startswith(bom))
                text, found = wsl.decode_wslconfig(written)
                self.assertIn("memory=8GB\r\n", text)
                self.assertIn("guiApplications = false", text)
                with open(backups[0], "rb") as f:
                    self.assertEqual(f.read(), old)

    def test_undecodable_stops_before_any_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, ".wslconfig")
            with open(path, "wb") as f:
                f.write(b"[wsl2]\n\xff\xfe\xfd memory\n\x80")
            with self.assertRaises(CrewboxError) as caught, contextlib.redirect_stdout(io.StringIO()):
                wsl.setup_wslconfig(tmp, "no", False)
            self.assertIn("Nothing was changed", str(caught.exception))
            self.assertEqual(wsl.wslconfig_backups(tmp), [])
            self.assertIsNone(wsl.wslconfig_text(tmp))  # check reads it as none

    def test_restore_puts_back_what_the_oldest_copy_had(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = "[wsl2]\nmemory=22GB\nguiApplications=true\n"
            self.run_wslconfig(old, "yes", profile=tmp)
            self.run_wslconfig(None, "no", profile=tmp)  # a second run, nothing to change
            with contextlib.redirect_stdout(io.StringIO()):
                path, keys = wsl.restore_wslconfig(tmp)
            self.assertEqual(keys, ["[wsl2] guiApplications", "[general] instanceIdleTimeout"])
            text = wsl.read_wslconfig(path)[0]
            self.assertEqual(wsl.ini_get(text, "wsl2", "guiApplications"), "true")
            self.assertIsNone(wsl.ini_get(text, "general", "instanceIdleTimeout"))
            self.assertIn("memory=22GB", text)
            self.assertIsNone(wsl.restore_wslconfig(tmp))  # nothing left to put back
        with tempfile.TemporaryDirectory() as tmp:
            # crewbox made the file: its empty copy puts back "no such key", keeping the member's own
            self.run_wslconfig(None, "no", profile=tmp)
            with open(os.path.join(tmp, wsl.WSLCONFIG), "a") as f:
                f.write("[wsl2]\nmemory=8GB\n")
            with contextlib.redirect_stdout(io.StringIO()):
                path, keys = wsl.restore_wslconfig(tmp)
            self.assertEqual(keys, ["[wsl2] guiApplications"])
            text = wsl.read_wslconfig(path)[0]
            self.assertIsNone(wsl.ini_get(text, "wsl2", "guiApplications"))
            self.assertIn("memory=8GB", text)

    def test_the_first_versions_undated_copy_counts_as_the_oldest(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in (".wslconfig.bak-crewbox-20261212-010101", ".wslconfig.bak-crewbox", ".wslconfig.bak"):
                open(os.path.join(tmp, name), "w").close()
            self.assertEqual([os.path.basename(p) for p in wsl.wslconfig_backups(tmp)],
                             [".wslconfig.bak-crewbox", ".wslconfig.bak-crewbox-20261212-010101"])

    def test_ini_remove(self):
        text = "[wsl2]\nguiApplications = false\nmemory=1GB\n[general]\ninstanceIdleTimeout=-1\n"
        # A section left empty goes, with the blank line before it (what ini_set adds).
        self.assertEqual(wsl.ini_remove(text, "general", "instanceIdleTimeout"),
                         "[wsl2]\nguiApplications = false\nmemory=1GB\n")
        self.assertEqual(wsl.ini_remove(wsl.ini_set("[wsl2]\nmemory=1GB\n", "general", "instanceIdleTimeout", "-1"),
                                        "general", "instanceIdleTimeout"), "[wsl2]\nmemory=1GB\n")
        self.assertEqual(wsl.ini_remove(text, "wsl2", "guiApplications"),
                         "[wsl2]\nmemory=1GB\n[general]\ninstanceIdleTimeout=-1\n")
        self.assertEqual(wsl.ini_remove(text, "wsl2", "absent"), text)
        commented = "[general]\n# mine\ninstanceIdleTimeout=-1\n"
        self.assertEqual(wsl.ini_remove(commented, "general", "instanceIdleTimeout"), "[general]\n# mine\n")

    def test_live_networking_mode(self):
        # What WSL runs in now, not only what .wslconfig says.
        def run(said, code=0):
            return lambda argv: subprocess.CompletedProcess(argv, code, said, "")
        self.assertEqual(wsl.live_networking_mode(run("nat\n")), "nat")
        self.assertEqual(wsl.live_networking_mode(run("Mirrored\n")), "mirrored")
        self.assertIsNone(wsl.live_networking_mode(run("", 1)))
        self.assertIsNone(wsl.live_networking_mode(run("<3>error text\n")))

        def missing(argv):
            raise FileNotFoundError(argv[0])
        self.assertIsNone(wsl.live_networking_mode(missing))

    def test_windows_addresses(self):
        said = "192.168.1.20\r\n172.27.0.1\r\n127.0.0.1\r\nnot-an-address\r\n"
        found = wsl.windows_addresses(lambda argv: subprocess.CompletedProcess(argv, 0, said, ""))
        self.assertEqual(found, ["192.168.1.20", "172.27.0.1", "127.0.0.1"])
        self.assertEqual(wsl.outside_refused(found), [])
        self.assertEqual(wsl.outside_refused(["8.8.8.8", "10.0.0.1", "100.64.1.2"]), ["8.8.8.8"])
        self.assertIsNone(wsl.windows_addresses(lambda argv: subprocess.CompletedProcess(argv, 1, "", "")))

    def test_running_distros(self):
        # Measured: `wsl.exe -l --running -q` prints UTF-16LE with no BOM.
        raw = "Ubuntu\r\ndocker-desktop\r\n".encode("utf-16-le")
        self.assertEqual(wsl.running_distros(lambda argv: subprocess.CompletedProcess(argv, 0, raw, b"")),
                         ["Ubuntu", "docker-desktop"])
        self.assertEqual(wsl.running_distros(lambda argv: subprocess.CompletedProcess(argv, 0, b"Ubuntu\n", b"")),
                         ["Ubuntu"])
        self.assertIsNone(wsl.running_distros(lambda argv: subprocess.CompletedProcess(argv, 1, b"", b"")))


class Judge(unittest.TestCase):
    MOUNTS = [("/mnt/c", wsl.parse_options("uid=1000;gid=1000;umask=077"))]

    def test_drives(self):
        conf = "uid=1000,gid=1000,umask=077"
        self.assertEqual(wsl.judge_drives({"drive /mnt/c": "EACCES"}, self.MOUNTS, conf, 1000, 1000)[0], "PASS")
        result, detail = wsl.judge_drives({"drive /mnt/c": "listed"}, self.MOUNTS, conf, 1000, 1000)
        self.assertEqual(result, "FAIL")
        self.assertIn("wsl --shutdown", detail)
        self.assertEqual(wsl.judge_drives({"drive /mnt/c": "EACCES"}, self.MOUNTS, None, 1000, 1000)[0], "WARN")
        old = [("/mnt/c", wsl.parse_options("uid=1000;gid=1000;metadata;umask=077"))]
        result, detail = wsl.judge_drives({"drive /mnt/c": "EACCES"}, old, conf, 1000, 1000)
        self.assertEqual(result, "WARN")
        self.assertIn("until WSL restarts", detail)
        self.assertEqual(wsl.judge_drives({}, [], None, 1000, 1000)[0], "PASS")

    def test_interop(self):
        sockets = ["/run/WSL/2_interop", "/run/WSL/5177_interop"]
        refused = {"exit": 1, "said": "<3>WSL (3730 - ) ERROR: UtilConnectUnix:533: connect failed 13"}
        locked = {"runWsl": "EACCES", "socket /run/WSL/2_interop": "EACCES", "socket /run/WSL/5177_interop": "EACCES",
                  "windows program": {s: refused for s in sockets}}
        rows = {t: (r, d) for t, r, d in wsl.judge_interop(locked, sockets, 1000)}
        self.assertEqual(rows["interop"][0], "PASS")
        self.assertEqual(rows["Windows programs"][0], "PASS")
        # Today every socket answers agentbox.
        open_ = {"runWsl": "listed", "socket /run/WSL/2_interop": "connected",
                 "socket /run/WSL/5177_interop": "connected",
                 "windows program": {s: {"exit": 1, "said": "<program>: Invalid argument"} for s in sockets}}
        rows = {t: (r, d) for t, r, d in wsl.judge_interop(open_, sockets, 1000)}
        self.assertEqual(rows["interop"][0], "FAIL")
        self.assertIn("lists /run/WSL", rows["interop"][1])
        self.assertEqual(rows["Windows programs"][0], "FAIL")
        ran = dict(locked, **{"windows program": {s: {"exit": 0, "said": ""} for s in sockets}})
        rows = {t: r for t, r, _ in wsl.judge_interop(ran, sockets, 1000)}
        self.assertEqual(rows["Windows programs"], "FAIL")

    def test_windows_program_passes_only_on_inits_refusal(self):
        # Measured as agentbox with WSL_INTEROP set: /init says "connect failed 13", exit 1.
        # Without WSL_INTEROP: exit 1 and no message, which proves nothing. As the member (interop open): exit 1,
        # "<program>: Invalid argument" from Windows.
        refused = {"exit": 1, "said": "<3>WSL (3730 - ) ERROR: UtilConnectUnix:533: connect failed 13"}
        result, detail = wsl.judge_windows_program({"/run/WSL/2_interop": refused}, "fix")
        self.assertEqual(result, "PASS")
        self.assertIn("EACCES", plain(detail))
        silent = {"exit": 1, "said": ""}
        result, detail = wsl.judge_windows_program({"/run/WSL/2_interop": refused, "/run/WSL/9_interop": silent},
                                                   "fix")
        self.assertEqual(result, "FAIL")
        self.assertIn("doesn't show interop is closed", detail)
        reached = {"exit": 1, "said": "<program>: Invalid argument"}
        result, detail = wsl.judge_windows_program({"/run/WSL/2_interop": reached}, "fix")
        self.assertEqual(result, "FAIL")
        self.assertIn("reached Windows", detail)
        self.assertEqual(wsl.judge_windows_program({}, "fix")[0], "WARN")
        self.assertTrue(wsl.INIT_REFUSAL.search(refused["said"]))

    def test_interop_sockets(self):
        self.assertEqual(wsl.interop_sockets(["2_interop", "5177", "1_interop"], "/run/WSL/99_interop"),
                         ["/run/WSL/1_interop", "/run/WSL/2_interop", "/run/WSL/99_interop"])
        self.assertEqual(wsl.interop_sockets(None, None), [])

    def test_wslg(self):
        # WSLg must be off on a laptop: set off in .wslconfig, and not running.
        everything = {"wslg " + p: "denied" for p in (*wsl.WSLG_DENIED, *wsl.WSLG_TARGETS)}
        self.assertEqual(wsl.judge_wslg(everything, False, [])[0], "PASS")
        self.assertEqual(wsl.judge_wslg({}, False, [])[0], "PASS")
        today = dict(everything, **{"wslg /mnt/wslg/PulseAudioRDPSource": "write", "wslg /mnt/wslg/weston.log": "write"})
        result, detail = wsl.judge_wslg(today, False, [])
        self.assertEqual(result, "FAIL")
        self.assertIn("PulseAudioRDPSource", detail)
        result, detail = wsl.judge_wslg(everything, True, [])
        self.assertEqual(result, "FAIL")
        self.assertIn("guiApplications=false", detail)
        self.assertEqual(wsl.judge_wslg(everything, None, [])[0], "FAIL")  # no .wslconfig: WSLg is on
        result, detail = wsl.judge_wslg(everything, False, ["/mnt/wslg/PulseServer"])
        self.assertEqual(result, "FAIL")
        self.assertIn("wsl --shutdown", detail)
        self.assertEqual(wsl.wslg_running(lambda p: p.endswith("PulseServer")), ["/mnt/wslg/PulseServer"])

    def test_wslg_probe_never_connects(self):
        # A bare connection killed weston. The probe only stats and calls access() on WSLg's paths.
        self.assertNotIn("wslg", wsl.PROBE[wsl.PROBE.index("for path in cfg[\"sockets\"]"):
                                           wsl.PROBE.index("# A Windows program")])
        wslg_part = wsl.PROBE[wsl.PROBE.index('for path in cfg["wslg"]'):wsl.PROBE.index("gpu = {}")]
        self.assertNotIn("connect", wslg_part)
        self.assertNotIn("open(", wslg_part)
        self.assertFalse(set(wsl.probe_config([], [])["sockets"]) & set(wsl.WSLG_TARGETS))

    def test_networking(self):
        self.assertEqual(wsl.judge_networking("nat", "nat")[0], "PASS")
        self.assertEqual(wsl.judge_networking("mirrored", "nat")[0], "FAIL")  # What runs now counts
        self.assertEqual(wsl.judge_networking("nat", "mirrored")[0], "WARN")  # from the next start
        self.assertEqual(wsl.judge_networking(None, "mirrored")[0], "FAIL")
        self.assertIn(".wslconfig", wsl.judge_networking(None, "nat")[1])
        self.assertEqual(wsl.judge_networking("bridged", "nat")[0], "WARN")

    def test_windows_addresses_judged(self):
        self.assertEqual(wsl.judge_windows_addresses(["192.168.1.20", "172.27.0.1"], {})[0], "PASS")
        self.assertEqual(wsl.judge_windows_addresses(None, {})[0], "WARN")
        result, detail = wsl.judge_windows_addresses(["192.168.1.20", "8.8.8.8"], {"8.8.8.8": ("FAIL", "")})
        self.assertEqual(result, "WARN")
        self.assertNotIn("8.8.8.8", detail)  # a public address is never shown
        self.assertEqual(wsl.judge_windows_addresses(["8.8.8.8"], {"8.8.8.8": ("PASS", "")})[0], "PASS")

    def test_distros(self):
        self.assertEqual(wsl.judge_distros(["Ubuntu"], "Ubuntu")[0], "PASS")
        result, detail = wsl.judge_distros(["Ubuntu", "docker-desktop"], "Ubuntu")
        self.assertEqual(result, "WARN")
        self.assertIn("docker-desktop", detail)
        self.assertEqual(wsl.judge_distros(None, "Ubuntu")[0], "WARN")

    def test_gpu(self):
        good = {"gpu": {"device": "opened", "library": "ELF", "nvidia-smi": "runnable"}}
        self.assertEqual(wsl.judge_gpu(good, True, "/usr/lib/wsl/lib")[0], "PASS")
        self.assertEqual(wsl.judge_gpu(good, False, None)[0], "SKIP")
        bad = {"gpu": {"device": "EACCES", "library": "ELF", "nvidia-smi": "runnable"}}
        result, detail = wsl.judge_gpu(bad, True, "/usr/lib/wsl/lib")
        self.assertEqual(result, "FAIL")
        self.assertIn("/dev/dxg", detail)
        self.assertEqual(wsl.judge_gpu(good, True, "")[0], "FAIL")

    def test_desktop(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = os.path.join(tmp, "c", "Users", "alex")
            os.makedirs(os.path.join(profile, ".t3", "userdata", "secrets"))
            settings = os.path.join(profile, wsl.DESKTOP_SETTINGS)
            with open(settings, "w") as f:
                json.dump({"mainWindowBounds": {"x": 1}}, f)  # Defaults only
            found = wsl.desktop_settings(tmp)
            self.assertEqual(wsl.judge_desktop(found)[0], "PASS")
            with open(settings, "w") as f:
                json.dump({"serverExposureMode": "network-accessible", "tailscaleServeEnabled": True}, f)
            result, detail = wsl.judge_desktop(wsl.desktop_settings(tmp))
            self.assertEqual(result, "FAIL")
            self.assertIn("network access is on", detail)
            self.assertIn("Tailscale Serve is on", detail)
            with open(settings, "w") as f:
                json.dump({}, f)
            open(os.path.join(profile, wsl.DESKTOP_CONNECT), "w").close()
            result, detail = wsl.judge_desktop(wsl.desktop_settings(tmp))
            self.assertEqual(result, "FAIL")
            self.assertIn("T3 Connect", detail)
        self.assertEqual(wsl.judge_desktop([])[0], "SKIP")

    def test_lock_files(self):
        wanted = wsl.wanted_files(1000, 1001)
        mine = {p: True for p in wanted}
        on = ["enabled"] * len(wsl.LOCK_UNITS)
        self.assertEqual(wsl.judge_lock_files(dict(wanted), mine, wanted, on)[0], "PASS")
        self.assertEqual(wsl.judge_lock_files({}, mine, wanted, on)[0], "FAIL")
        changed_ = dict(wanted, **{wsl.LOCK_SCRIPT: wanted[wsl.LOCK_SCRIPT].replace("AGENT_UID = 1001",
                                                                                     "AGENT_UID = 1002")})
        self.assertEqual(wsl.judge_lock_files(changed_, mine, wanted, on)[0], "FAIL")
        self.assertEqual(wsl.judge_lock_files(dict(wanted), dict(mine, **{wsl.LOCK_SCRIPT: False}), wanted, on)[0],
                         "FAIL")
        self.assertEqual(wsl.judge_lock_files(dict(wanted), mine, wanted, ["enabled", "disabled", "enabled"])[0],
                         "FAIL")

    def test_lock_at_this_boot(self):
        # The units' own results at this boot, not their Before= lines.
        ran = {"ActiveState": "inactive", "Result": "success", "ExecMainStatus": "0",
               "ExecMainStartTimestamp": "Fri 2026-12-11 19:52:01 PST", "ExecMainStartTimestampMonotonic": "3245000"}
        units = {wsl.LOCK_UNIT: ran, wsl.LOCK_TAILSCALE_UNIT: ran, wsl.LOCK_PATH_UNIT: {"ActiveState": "active"}}
        result, detail = wsl.judge_lock_at_boot(units)
        self.assertEqual(result, "PASS")
        self.assertIn("19:52:01", detail)
        failed = dict(ran, Result="exit-code", ExecMainStatus="1")
        result, detail = wsl.judge_lock_at_boot(dict(units, **{wsl.LOCK_UNIT: failed}))
        self.assertEqual(result, "FAIL")
        self.assertIn("exit-code (exit 1)", detail)
        never = dict(ran, ExecMainStartTimestampMonotonic="0")
        self.assertIn("hasn't run at this boot",
                      wsl.judge_lock_at_boot(dict(units, **{wsl.LOCK_TAILSCALE_UNIT: never}))[1])
        self.assertEqual(wsl.judge_lock_at_boot(dict(units, **{wsl.LOCK_PATH_UNIT: {"ActiveState": "failed"}}))[0],
                         "FAIL")
        opened = {"ok": False, "why": "/run/WSL not 750 root:1000", "monotonic_us": 4000000}
        result, detail = wsl.judge_lock_at_boot(units, opened)
        self.assertEqual(result, "FAIL")
        self.assertIn("/run/WSL not 750 root:1000", detail)
        self.assertEqual(wsl.judge_lock_at_boot(units, dict(opened, monotonic_us=1000))[0], "PASS")

    def test_lock_at_this_boot_says_whether_the_manager_runs_and_warns_of_a_late_run_wsl(self):
        ran = {"ActiveState": "inactive", "Result": "success", "ExecMainStatus": "0",
               "ExecMainStartTimestamp": "Fri 2026-12-11 19:52:01 PST", "ExecMainStartTimestampMonotonic": "3245000"}
        units = {wsl.LOCK_UNIT: ran, wsl.LOCK_TAILSCALE_UNIT: ran, wsl.LOCK_PATH_UNIT: {"ActiveState": "active"}}
        # As B5 found it, the watcher stopped by the start limit while the manager ran.
        stopped = dict(units, **{wsl.LOCK_UNIT: dict(ran, Result="start-limit-hit"),
                                 wsl.LOCK_PATH_UNIT: {"ActiveState": "failed", "Result": "unit-start-limit-hit"}})
        result, detail = wsl.judge_lock_at_boot(stopped, manager={"ActiveState": "active"})
        self.assertEqual(result, "FAIL")
        self.assertIn("isn't watching (failed, unit-start-limit-hit)", detail)
        self.assertIn("agentbox's user manager is running", detail)
        self.assertNotIn("doesn't start while", detail)
        result, detail = wsl.judge_lock_at_boot(stopped, manager={"ActiveState": "inactive"})
        self.assertIn("isn't running (inactive): it doesn't start while the lock isn't in place", detail)
        # The first run found no /run/WSL; the manager's check found none, and it's there now.
        result, detail = wsl.judge_lock_at_boot(units, boot_run={"ok": False, "run_wsl": False})
        self.assertEqual(result, "WARN")
        self.assertIn("first run at this WSL start waited 15 s and found no /run/WSL", detail)
        late = {"ok": True, "why": "", "run_wsl": False, "monotonic_us": 5000000}
        result, detail = wsl.judge_lock_at_boot(units, late, run_wsl_now=True)
        self.assertEqual(result, "WARN")
        self.assertIn("started before WSL made /run/WSL", detail)
        self.assertEqual(wsl.judge_lock_at_boot(units, late, run_wsl_now=False)[0], "PASS")
        self.assertEqual(wsl.judge_lock_at_boot(units, dict(late, run_wsl=True), run_wsl_now=True)[0], "PASS")
        # The refresh timer started a stopped watcher again.
        result, detail = wsl.judge_lock_at_boot(units, watcher={"ok": True, "why": "trigger-limit-hit",
                                                                "time": 1765600000})
        self.assertEqual(result, "WARN")
        self.assertIn("the watcher stopped (trigger-limit-hit) and the refresh timer started it again", detail)

    def test_fastopen(self):
        self.assertEqual(firewall.judge_fastopen("1\n")[0], "PASS")
        self.assertEqual(firewall.judge_fastopen("3\n")[0], "FAIL")
        self.assertEqual(firewall.judge_fastopen(None)[0], "WARN")


class Probe(unittest.TestCase):
    """The probe as the member runs it on any machine: it must report every key the judges read."""

    def test_probe_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = wsl.probe_config([tmp], [os.path.join(tmp, "no_interop")])
            cfg.update({"runWsl": os.path.join(tmp, "no-run-wsl"), "gpuDevice": os.path.join(tmp, "no-dxg"),
                        "gpuLibrary": os.path.join(tmp, "no-lib"), "wslg": [os.path.join(tmp, "no-wslg")],
                        # Not here: on a WSL test machine the member's interop is open, and the try would reach
                        # Windows (harmlessly, but a test has no business there).
                        "windowsProgram": None})
            env = {"PATH": "/usr/bin:/bin", "HOME": tmp, "TMPDIR": tmp}
            result = subprocess.run(["python3", "-I", "-c", wsl.PROBE, json.dumps(cfg)], stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, env=env, timeout=60)
            out = json.loads(result.stdout)
        self.assertEqual(out["drive " + tmp], "listed")
        self.assertEqual(out["runWsl"], "ENOENT")
        self.assertEqual(out["socket " + os.path.join(tmp, "no_interop")], "ENOENT")
        self.assertEqual(out["windows program"], {})
        self.assertEqual(out["wslg " + os.path.join(tmp, "no-wslg")], "absent")
        self.assertEqual(out["gpu"]["device"], "ENOENT")

    def test_the_windows_program_is_the_members_and_checked_before_it_runs(self):
        # The member makes it in a folder of theirs; the probe refuses one its own account could change.
        parent = tempfile.mkdtemp()
        folder, program = wsl.make_windows_program(parent)
        self.addCleanup(os.rmdir, parent)
        try:
            self.assertEqual(stat.S_IMODE(os.stat(folder).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.stat(program).st_mode), 0o755)
            with open(program, "rb") as f:
                self.assertEqual(f.read(2), b"MZ")
            cfg = wsl.probe_config([], ["/nonexistent/1_interop"], program)
            cfg.update({"runWsl": "/nonexistent", "gpuDevice": "/nonexistent", "gpuLibrary": "/nonexistent",
                        "wslg": []})
            # Run as the account that made it: the probe sees a file it could change, and doesn't start it.
            result = subprocess.run(["python3", "-I", "-c", wsl.PROBE, json.dumps(cfg)], stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, env={"PATH": "/usr/bin:/bin"}, timeout=60)
            out = json.loads(result.stdout)
            self.assertIn("this account could change", out["windows program"]["error"])
            self.assertEqual(wsl.judge_windows_program(out["windows program"], "fix")[0], "FAIL")
        finally:
            wsl.remove_windows_program(folder)
        self.assertFalse(os.path.exists(folder))


if __name__ == "__main__":
    unittest.main()
