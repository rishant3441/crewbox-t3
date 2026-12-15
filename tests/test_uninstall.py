"""`sudo crewbox server uninstall` and `sudo crewbox laptop uninstall`: every root change
of setup's comes off, after asking, and `crewbox changes` lists the same ones."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import argparse
import contextlib
import errno
import io
import os
import pwd
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from crewbox import changes, cli, firewall, hidepid, jobs, limits, sshd, uninstall, wsl
from crewbox.ui import CrewboxError

OTHER = "UUID=1 / ext4 defaults 0 1\n"
MOUNTINFO_ON = "22 28 0:21 / /proc rw shared:12 - proc proc rw,hidepid=invisible,gid=0\n"


class Host(unittest.TestCase):
    """A fake host: setup's root files in a temp folder, root commands recorded."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = self.tmp.name
        self.etc = os.path.join(t, "etc")
        self.units = os.path.join(self.etc, "systemd", "system")
        self.rules_dir = os.path.join(self.etc, "crewbox")
        self.fstab = os.path.join(self.etc, "fstab")
        self.policy = os.path.join(self.etc, "dbus-1", "crewbox-agentbox.conf")
        self.mountinfo = os.path.join(t, "mountinfo")
        self.ts_folder = os.path.join(t, "tailscale", "socket")
        for folder in (self.units, self.rules_dir, os.path.dirname(self.policy), self.ts_folder):
            os.makedirs(folder)
        for unit in (firewall.UNIT, firewall.OWN_UNIT, firewall.REFRESH_UNIT, firewall.REFRESH_TIMER):
            self.write(os.path.join(self.units, unit), "[Unit]\n")
        self.cron_deny = os.path.join(self.etc, "cron.deny")
        self.at_deny = os.path.join(self.etc, "at.deny")
        self.write(self.cron_deny, "agentbox\n")
        self.write(self.at_deny, "daemon\nagentbox\n")
        self.sshd_conf = os.path.join(self.etc, "ssh", "sshd_config.d", "00-crewbox.conf")
        os.makedirs(os.path.dirname(self.sshd_conf))
        self.write(self.sshd_conf, sshd.render("agentbox"))
        self.tailscaled_dropin = os.path.join(self.units, "tailscaled.service.d", "crewbox-lock.conf")
        self.limits_dropin = os.path.join(self.units, "user@1001.service.d", limits.DROPIN_NAME)
        os.makedirs(os.path.dirname(self.limits_dropin))
        self.write(self.limits_dropin, limits.render(False))
        # The laptop's own (written only by laptop_host()).
        self.run_wsl = os.path.join(t, "run", "WSL")
        self.wslg = (os.path.join(t, "wslg"), os.path.join(t, "wslg", ".X11-unix"))
        self.profile = os.path.join(t, "c", "Users", "alex")
        self.wsl = False
        self.group = False
        self.write(os.path.join(self.rules_dir, "firewall.nft"), firewall.render(1001, [53]))
        self.write(os.path.join(self.rules_dir, "ports.json"), "{}")
        self.write(self.fstab, OTHER + hidepid.FSTAB_COMMENT + "\n" + hidepid.FSTAB_LINE + "\n")
        self.write(self.fstab + ".crewbox-old.bak", OTHER)
        self.write(self.policy, hidepid.render_dbus_policy("agentbox"))
        self.write(self.mountinfo, MOUNTINFO_ON)
        self.account = True
        self.table = True
        self.acl = True
        self.left = 0  # agentbox's processes still running
        self.userdel_works = True
        self.calls = []
        self.acl_writes = []
        self.t3 = []
        self.order = []  # plan-token helper calls, T3 and root commands, in the order they ran
        self.plans = []  # instance ids with a plan token in crewbox's store
        self.revokes = {}  # instance id -> the helper's answer to `revoke` (or an exception)
        patches = [
            mock.patch.object(firewall, "RULES_DIR", self.rules_dir),
            mock.patch.object(firewall, "RULES", os.path.join(self.rules_dir, "firewall.nft")),
            mock.patch.object(firewall, "UNIT_DIR", self.units),
            mock.patch.object(firewall, "TAILSCALE_SOCKETS", (os.path.join(self.ts_folder, "tailscaled.sock"),)),
            mock.patch.object(firewall, "denies", side_effect=lambda folder, uid: self.acl and uid == 1001),
            mock.patch.object(hidepid, "FSTAB", self.fstab),
            mock.patch.object(hidepid, "MOUNTINFO", self.mountinfo),
            mock.patch.object(hidepid, "DBUS_POLICY", self.policy),
            mock.patch.object(uninstall, "_run", side_effect=self.run_root),
            mock.patch.object(uninstall.pwd, "getpwnam", side_effect=self.getpwnam),
            mock.patch.object(uninstall, "process_count", side_effect=lambda uid: self.left),
            mock.patch.object(uninstall, "WAIT_SECONDS", 0),
            mock.patch.object(uninstall.os, "chown"),
            mock.patch.object(uninstall.os, "getxattr", return_value=firewall.acl_blob(
                firewall.with_denial(None, 0o755, 1001))),
            mock.patch.object(uninstall.os, "setxattr", side_effect=self.set_acl),
            mock.patch.object(uninstall.Agentbox, "t3", side_effect=self.agent_t3),
            # The plan-token helper never runs here (it would act as the real agentbox).
            mock.patch.object(uninstall.chatgptplan, "all_status", side_effect=self.plan_status),
            mock.patch.object(uninstall.chatgptplan, "helper", side_effect=self.plan_helper),
            mock.patch.object(uninstall.hostinfo, "is_wsl", side_effect=lambda: self.wsl),
            mock.patch.object(jobs, "CRON_DENY", self.cron_deny),
            mock.patch.object(jobs, "AT_DENY", self.at_deny),
            mock.patch.object(limits, "UNIT_DIR", self.units),
            mock.patch.object(hidepid, "UNIT_DIR", self.units),
            mock.patch.object(wsl, "UNIT_DIR", self.units),
            mock.patch.object(wsl, "RUN_WSL", self.run_wsl),
            mock.patch.object(wsl, "TAILSCALED_DROPIN", self.tailscaled_dropin),
            mock.patch.object(sshd, "CONF", self.sshd_conf),
            mock.patch.object(wsl, "WSLG_DENIED", self.wslg),
            mock.patch.object(wsl, "windows_profile", side_effect=lambda: self.profile if self.wsl else None),
            mock.patch("grp.getgrnam", side_effect=self.getgrnam),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def write(path, text):
        with open(path, "w") as f:
            f.write(text)

    def getgrnam(self, name):
        if name == hidepid.EXEMPT_GROUP and self.group:
            return mock.Mock(gr_name=name, gr_gid=990, gr_mem=["alex"])
        raise KeyError(name)

    def laptop_host(self):
        """What `laptop setup` adds: the lock, the group and its drop-ins, a laptop's fstab line, .wslconfig."""
        self.wsl = True
        self.group = True
        for unit in wsl.LOCK_UNITS:
            self.write(os.path.join(self.units, unit), "[Unit]\n")
        os.makedirs(os.path.dirname(self.tailscaled_dropin))
        self.write(self.tailscaled_dropin, wsl.render_tailscaled_dropin())
        os.makedirs(self.run_wsl)
        os.chmod(self.run_wsl, 0o750)
        os.makedirs(self.wslg[1])
        for unit in hidepid.EXEMPT_SERVICES:
            os.makedirs(os.path.dirname(hidepid.dropin_path(unit)))
            self.write(hidepid.dropin_path(unit), "[Service]\nSupplementaryGroups=crewbox-ps\n")
        line = "proc /proc proc rw,nosuid,nodev,noexec,relatime,hidepid=invisible,gid=990 0 0"
        self.write(self.fstab, OTHER + hidepid.FSTAB_COMMENT_GROUP + "\n" + line + "\n")
        old = os.path.join(self.units, "user@1001.service.d", limits.OLD_DROPINS[0])
        self.write(old, "[Service]\nRestrictAddressFamilies=~AF_VSOCK\n")
        os.makedirs(self.profile)
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(wsl, "is_interactive", return_value=False):
            self.write(os.path.join(self.profile, ".wslconfig"), "[wsl2]\nmemory=8GB\n")
            wsl.setup_wslconfig(self.profile, "yes", False)

    def getpwnam(self, name):
        if not self.account:
            raise KeyError(name)
        return pwd.struct_passwd((name, "x", 1001, 1001, "", "/home/agentbox", "/bin/bash"))

    def run_root(self, cmd):
        self.calls.append(" ".join(cmd))
        self.order.append(" ".join(cmd))
        code = 0
        if cmd[:3] == ["nft", "list", "table"]:
            code = 0 if self.table else 1
        elif cmd[:2] == ["systemctl", "disable"]:
            self.table = False  # the main unit's ExecStop deletes the table
        elif cmd[0] == "userdel":
            self.account = not self.userdel_works
        elif cmd[:2] == ["mount", "-o"]:
            self.write(self.mountinfo, MOUNTINFO_ON.replace("hidepid=invisible,", ""))
        return subprocess.CompletedProcess(cmd, code, "", "")

    def set_acl(self, folder, attr, blob):
        self.acl_writes.append((folder, firewall.acl_entries(blob)))
        self.acl = False

    def agent_t3(self, *args, **kwargs):
        self.t3.append(list(args))
        self.order.append("t3 " + " ".join(args))
        return subprocess.CompletedProcess(args, 0, "", "")

    def plan_status(self, agent):
        if isinstance(self.plans, Exception):
            raise self.plans
        return {i: {"present": True} for i in self.plans}

    def plan_helper(self, agent, command, instance_id=None, **kwargs):
        self.order.append(f"plan {command} {instance_id}")
        answer = self.revokes.get(instance_id, {"present": True, "deleted": True, "revoke_status": 200,
                                                "confirmed": True})
        if isinstance(answer, Exception):
            raise answer
        return answer

    def run_main(self, answer="agentbox", interactive=True, root=True, command=None):
        out = io.StringIO()
        command = command or ("laptop" if self.wsl else "server")
        with mock.patch.object(uninstall.os, "geteuid", return_value=0 if root else 1000), \
                mock.patch.object(uninstall, "is_interactive", return_value=interactive), \
                mock.patch("builtins.input", return_value=answer), contextlib.redirect_stdout(out):
            uninstall.main(argparse.Namespace(command=command, action="uninstall"))
        return out.getvalue()


class Uninstall(Host):
    def test_the_command_exists(self):
        self.assertEqual(cli.COMMANDS[("server", "uninstall")], "uninstall")
        args = cli.build_parser().parse_args(["server", "uninstall"])
        self.assertEqual((args.command, args.action), ("server", "uninstall"))
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            cli.build_parser().parse_args(["server", "uninstall", "--yes"])  # no way past the question

    def test_the_plan_names_every_root_command_and_nothing_runs_without_the_name(self):
        text = self.run_main(answer="")
        for expected in ("t3 connect unlink", "loginctl disable-linger agentbox", "loginctl terminate-user agentbox",
                         "userdel -r agentbox",
                         f"systemctl disable --now {firewall.REFRESH_TIMER} {firewall.OWN_UNIT} {firewall.UNIT}",
                         f"systemctl stop {firewall.REFRESH_UNIT}",
                         "nft delete table inet crewbox", f"rm -r {self.rules_dir}", "systemctl daemon-reload",
                         f"edit {self.cron_deny}: delete the line 'agentbox'", f"rm -f {self.limits_dropin}",
                         f"setfacl -x u:1001 {self.ts_folder}", "mount -o remount,hidepid=0 /proc",
                         f"rm -f {self.policy}", "systemctl reload dbus.service",
                         f"rm -f {self.fstab}.crewbox-old.bak", "revoke the ChatGPT plan tokens",
                         "claude.ai/settings/claude-code", "github.com/settings/personal-access-tokens"):
            self.assertIn(expected, text)
        self.assertIn("Nothing was changed", text)
        self.assertEqual([c for c in self.calls if not c.startswith("nft list")], [])
        self.assertEqual(self.t3, [])
        self.run_main(answer="yes")  # only the account's name goes on
        self.assertTrue(os.path.exists(self.policy))

    def test_needs_root_and_a_terminal(self):
        with self.assertRaises(CrewboxError) as caught:
            self.run_main(root=False)
        self.assertIn("sudo /", str(caught.exception))
        with self.assertRaises(CrewboxError) as caught:
            self.run_main(interactive=False)
        self.assertIn("Nothing was changed", str(caught.exception))
        self.assertTrue(self.account)

    def test_everything_comes_off_account_first(self):
        text = self.run_main()
        self.assertEqual(self.t3, [["connect", "unlink"]])
        ran = [c for c in self.calls if not c.startswith("nft list")]
        self.assertEqual(ran, ["loginctl disable-linger agentbox", "loginctl terminate-user agentbox",
                               "userdel -r agentbox",
                               f"systemctl disable --now {firewall.REFRESH_TIMER} {firewall.OWN_UNIT} {firewall.UNIT}",
                               f"systemctl stop {firewall.REFRESH_UNIT}",
                               "systemctl daemon-reload", "mount -o remount,hidepid=0 /proc",
                               "systemctl reload dbus.service", "systemctl daemon-reload"])
        self.assertFalse(os.path.exists(self.rules_dir))
        self.assertEqual(os.listdir(self.units), [])  # the limits drop-in's folder too
        with open(self.cron_deny) as f:
            self.assertEqual(f.read(), "")  # the file stays (empty): absent and empty differ for at
        with open(self.at_deny) as f:
            self.assertEqual(f.read(), "daemon\n")
        with open(self.fstab) as f:
            self.assertEqual(f.read(), OTHER)  # only crewbox's two lines went
        self.assertFalse(os.path.exists(self.policy))
        self.assertFalse(os.path.exists(self.fstab + ".crewbox-old.bak"))
        self.assertFalse(os.path.exists(self.sshd_conf))  # crewbox's sshd file, without a reload of sshd
        self.assertNotIn("reload ssh", " ".join(self.calls))
        folder, entries = self.acl_writes[0]
        self.assertEqual(folder, self.ts_folder)
        self.assertEqual(sorted(t for t, _, _ in entries), [firewall.USER_OBJ, firewall.GROUP_OBJ, firewall.OTHER])
        self.assertIn("Left for you", text)
        # Run again: nothing left.
        self.assertIn("Nothing of crewbox's is left", self.run_main())

    def test_plan_tokens_are_revoked_before_the_account_goes(self):
        # As `logout` does, before userdel; then what crewbox can't revoke, with where.
        self.plans = ["codex", "codex_alex"]
        text = self.run_main()
        ran = [step for step in self.order if not step.startswith("nft list")]  # the survey's look
        self.assertEqual(ran[:3], ["plan revoke codex", "plan revoke codex_alex", "t3 connect unlink"])
        self.assertLess(self.order.index("plan revoke codex_alex"), self.order.index("userdel -r agentbox"))
        self.assertIn("the ChatGPT plan token of instance codex: crewbox revoked it", text)  # crewbox's words first
        tail = text[text.index("crewbox's root changes are gone"):]
        self.assertIn("claude.ai/settings/claude-code", tail)
        self.assertIn("github.com/settings/personal-access-tokens", tail)

    def test_a_token_that_cant_be_revoked_is_said_plainly_and_the_uninstall_goes_on(self):
        self.plans = ["codex", "codex_alex"]
        self.revokes = {"codex": CrewboxError("crewbox's plan-token helper failed (revoke, exit 1)"),
                        "codex_alex": {"present": True, "deleted": False, "revoke_status": 503,
                                       "revoke_error": "HTTP 503"}}
        text = self.run_main()
        self.assertIn("crewbox couldn't revoke codex's ChatGPT plan token", text)
        self.assertIn("the ChatGPT plan token of instance codex_alex: crewbox couldn't revoke it", text)
        self.assertIn("Login connections", text)  # how to be sure
        self.assertIn("userdel -r agentbox", self.calls)  # and it went on
        self.assertFalse(self.account)

    def test_a_store_that_cant_be_listed_is_said_plainly_too(self):
        self.plans = CrewboxError("crewbox's plan-token helper failed (status, exit 1)")
        text = self.run_main()
        self.assertIn("couldn't list the ChatGPT plan tokens it keeps", text)
        self.assertIn("userdel -r agentbox", self.calls)

    def test_a_table_left_loaded_is_deleted(self):
        for unit in (firewall.UNIT, firewall.OWN_UNIT, firewall.REFRESH_UNIT, firewall.REFRESH_TIMER):
            os.unlink(os.path.join(self.units, unit))
        self.run_main()
        self.assertIn("nft delete table inet crewbox", self.calls)

    def test_processes_left_stop_it_before_the_firewall(self):
        self.left = 3
        with self.assertRaises(CrewboxError) as caught:
            self.run_main()
        self.assertIn("firewall still holds its agents", str(caught.exception))
        self.assertNotIn("userdel -r agentbox", self.calls)
        self.assertTrue(os.path.exists(os.path.join(self.units, firewall.UNIT)))
        self.assertTrue(os.path.exists(self.policy))

    def test_a_failed_userdel_stops_it(self):
        self.userdel_works = False
        with self.assertRaises(CrewboxError):
            self.run_main()
        self.assertTrue(os.path.exists(self.rules_dir))

    def test_with_the_account_gone_the_uid_comes_from_the_rules(self):
        self.account = False
        text = self.run_main(answer="")
        self.assertNotIn("userdel", text)
        self.assertIn(f"setfacl -x u:1001 {self.ts_folder}", text)

    def test_a_folder_reached_two_ways_comes_off_once(self):
        """/var/run is a link to /run on Ubuntu, so tailscaled's folder was listed twice, and taking the
        ACL off the second time raised ENODATA (no ACL left) and stopped uninstall there."""
        t = self.tmp.name
        run = os.path.join(t, "run", "tailscale")
        os.makedirs(run)
        os.makedirs(os.path.join(t, "var"))
        os.symlink(os.path.join(t, "run"), os.path.join(t, "var", "run"))
        sockets = (os.path.join(run, "tailscaled.sock"), os.path.join(t, "var", "run", "tailscale", "tailscaled.sock"))

        def getxattr(folder, attr):
            if not self.acl:
                raise OSError(errno.ENODATA, "No data available")
            return firewall.acl_blob(firewall.with_denial(None, 0o755, 1001))
        with mock.patch.object(firewall, "TAILSCALE_SOCKETS", sockets), \
                mock.patch.object(uninstall.os, "getxattr", side_effect=getxattr):
            self.assertEqual(uninstall.acl_folders(1001), [run])
            text = self.run_main()
        self.assertEqual([folder for folder, _ in self.acl_writes], [run])
        self.assertEqual(text.count("setfacl -x u:1001"), 2)  # once in the plan, once as it runs
        self.assertIn("Left for you", text)

    def test_an_acl_already_gone_is_said_and_uninstall_goes_on(self):
        """ENODATA from getxattr means no ACL on the folder, so no entry of agentbox's: nothing to take."""
        out = io.StringIO()
        with mock.patch.object(uninstall.os, "getxattr", side_effect=OSError(errno.ENODATA, "No data available")), \
                contextlib.redirect_stdout(out):
            uninstall._take_acl(self.ts_folder, 1001)
        self.assertEqual(self.acl_writes, [])
        self.assertIn(f"no ACL entry for uid 1001 on {self.ts_folder}", out.getvalue())
        with mock.patch.object(uninstall.os, "getxattr", side_effect=OSError(errno.EACCES, "Permission denied")), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(OSError):
            uninstall._take_acl(self.ts_folder, 1001)  # any other error still stops it

    def drop_ins_of_others(self):
        """Files beside crewbox's drop-in, and one of crewbox's names that isn't crewbox's text: never removed."""
        others = [os.path.join(self.units, "user@1001.service.d", "someone-else.conf"),
                  os.path.join(self.units, "user@1002.service.d", limits.DROPIN_NAME),
                  os.path.join(self.units, "user@.service.d", limits.DROPIN_NAME)]
        for path in others:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            self.write(path, "[Service]\nMemoryMax=2G\n")
        return others

    def test_with_the_account_and_the_rules_gone_crewbox_drop_in_still_comes_off(self):
        """With no account and no firewall.nft, nothing gave agentbox's uid, so the limits drop-in stayed.
        crewbox's own drop-ins are found by their names and crewbox's first line; nobody else's file is touched."""
        self.account = False
        os.unlink(os.path.join(self.rules_dir, "firewall.nft"))
        others = self.drop_ins_of_others()
        self.assertEqual(limits.own_dropins(), [self.limits_dropin])
        text = self.run_main()
        self.assertIn(f"rm -f {self.limits_dropin}", text)
        self.assertFalse(os.path.exists(self.limits_dropin))
        for path in others:
            self.assertTrue(os.path.exists(path), path)
        self.assertIn("Nothing of crewbox's is left", self.run_main())

    def test_the_old_drop_in_is_crewboxs_too(self):
        old = os.path.join(self.units, "user@1001.service.d", limits.OLD_DROPINS[0])
        self.write(old, "# crewbox: agentbox's services can't open vsock sockets, WSL's channel to Windows "
                        ".\n[Service]\nRestrictAddressFamilies=~AF_VSOCK\n")
        link = os.path.join(self.units, "user@1003.service.d", limits.DROPIN_NAME)
        os.makedirs(os.path.dirname(link))
        os.symlink(self.limits_dropin, link)  # a link is never one of crewbox's files
        self.assertEqual(limits.own_dropins(), [self.limits_dropin, old])

    def test_changes_says_the_drop_in_is_in_place_without_the_account_and_rules(self):
        """`crewbox changes` named user@<uid>.service.d, found nothing there, and said "not in place"
        while crewbox's file was there. The folder of crewbox's own drop-in gives the uid."""
        self.account = False
        os.unlink(os.path.join(self.rules_dir, "firewall.nft"))
        self.drop_ins_of_others()
        with mock.patch.object(changes.hostinfo, "member_account", side_effect=CrewboxError("no member")), \
                mock.patch.object(changes.hostinfo, "human_accounts", return_value=[]):
            ctx = changes.machine_context()
            self.assertEqual(ctx.uid, 1001)
            row = next(c for c in changes.registry(ctx) if c.key == "limits")
            self.assertEqual(row.state(), changes.IN_PLACE)
            os.unlink(self.limits_dropin)
            ctx = changes.machine_context()
            self.assertEqual(ctx.uid, "<uid>")  # user@1002's file isn't crewbox's text, so it names no uid

    def test_someone_elses_proc_line_stays(self):
        self.write(self.fstab, OTHER + "proc /proc proc defaults,hidepid=2 0 0\n")
        self.write(self.mountinfo, MOUNTINFO_ON)
        self.run_main()
        with open(self.fstab) as f:
            self.assertIn("hidepid=2", f.read())
        self.assertNotIn("mount -o remount,hidepid=0 /proc", self.calls)


class Tiers(Host):
    def test_the_command_matches_the_host(self):
        self.assertEqual(cli.COMMANDS[("laptop", "uninstall")], "uninstall")
        with self.assertRaises(CrewboxError) as caught:
            self.run_main(command="laptop")  # a Linux host
        self.assertIn("server uninstall", str(caught.exception))
        self.wsl = True
        with self.assertRaises(CrewboxError) as caught:
            self.run_main(command="server")
        self.assertIn("laptop uninstall", str(caught.exception))
        self.assertTrue(self.account)

    def test_a_laptop_comes_off_whole(self):
        self.laptop_host()
        text = self.run_main(answer="")
        for expected in (f"systemctl disable --now {' '.join(wsl.LOCK_UNITS)}", f"chmod 755 {self.run_wsl}",
                         f"rm -f {self.sshd_conf}", self.tailscaled_dropin,
                         f"setfacl -x u:1001 {self.wslg[0]}", f"groupdel {hidepid.EXEMPT_GROUP}",
                         "put back [wsl2] guiApplications, [general] instanceIdleTimeout",
                         "wsl.conf keeps Windows drives private"):
            self.assertIn(expected, text)
        self.assertEqual([c for c in self.calls if not c.startswith("nft list")], [])
        text = self.run_main()
        ran = [c for c in self.calls if not c.startswith("nft list")]
        self.assertEqual(ran[:4], ["loginctl disable-linger agentbox", "loginctl terminate-user agentbox",
                                   "userdel -r agentbox", f"systemctl disable --now {' '.join(wsl.LOCK_UNITS)}"])
        self.assertLess(ran.index(f"systemctl disable --now {' '.join(wsl.LOCK_UNITS)}"),
                        ran.index(f"systemctl disable --now {firewall.REFRESH_TIMER} {firewall.OWN_UNIT} "
                                  f"{firewall.UNIT}"))
        self.assertIn(f"groupdel {hidepid.EXEMPT_GROUP}", ran)
        self.assertEqual(os.listdir(self.units), [])  # lock units, group drop-ins, both limits drop-ins, tailscaled's
        self.assertEqual(stat.S_IMODE(os.stat(self.run_wsl).st_mode), 0o755)
        with open(self.fstab) as f:
            self.assertEqual(f.read(), OTHER)  # the laptop's group line went too
        conf = wsl.read_wslconfig(os.path.join(self.profile, ".wslconfig"))[0]
        self.assertEqual(conf.replace("\r", ""), "[wsl2]\nmemory=8GB\n")
        self.assertIn("wsl --shutdown", text)
        self.group = False
        self.assertIn("Nothing of crewbox's is left", self.run_main())

    def test_crewbox_fstab_lines(self):
        line = "proc /proc proc rw,nosuid,nodev,noexec,relatime,hidepid=invisible,gid=990 0 0"
        theirs = "proc /proc proc defaults,hidepid=invisible,gid=990 0 0"  # not the options crewbox writes
        text = "\n".join([OTHER.strip(), hidepid.FSTAB_COMMENT_GROUP, line, theirs, hidepid.FSTAB_LINE])
        self.assertEqual(uninstall.crewbox_fstab_lines(text), [hidepid.FSTAB_COMMENT_GROUP, line, hidepid.FSTAB_LINE])


class Registry(unittest.TestCase):
    """`crewbox changes` and uninstall describe the same changes."""

    def test_every_file_setup_writes_is_in_the_registry(self):
        for tier in ("server", "laptop"):
            ctx = changes.Context(tier=tier, uid=1001, member="alex", member_gid=1000, homes=["/home/alex"],
                                  profile="/mnt/c/Users/alex", live=False)
            where = " ".join(w for c in changes.registry(ctx) for w in c.where)
            on_wsl = tier == "laptop"
            files = list(firewall.wanted_files(1001, [53], on_wsl)) + list(limits.wanted_files(1001, on_wsl))
            files += [jobs.CRON_DENY, firewall.PUBLIC_STATE, "/etc/crewbox/ports.json", hidepid.DBUS_POLICY, sshd.CONF]
            if on_wsl:
                files += list(wsl.wanted_files(1000, 1001, tailscaled=True))
                files += [hidepid.dropin_path(u) for u in hidepid.EXEMPT_SERVICES]
                files += [wsl.WSL_CONF, ".wslconfig"]
            else:
                files += [hidepid.FSTAB]
            for path in files:
                with self.subTest(tier=tier, path=path):
                    self.assertIn(path, where)


class Acl(unittest.TestCase):
    def test_without_user_is_setfacl_x(self):
        denied = firewall.with_denial(None, 0o755, 1001)
        self.assertEqual(sorted(uninstall.without_user(denied, 1001)),
                         sorted([(firewall.USER_OBJ, 7, firewall.NO_ID), (firewall.GROUP_OBJ, 5, firewall.NO_ID),
                                 (firewall.OTHER, 5, firewall.NO_ID)]))
        other = firewall.with_denial(firewall.with_denial(None, 0o750, 1001), 0o750, 1002)
        kept = uninstall.without_user(other, 1001)
        self.assertIn((firewall.USER, 0, 1002), kept)
        self.assertNotIn((firewall.USER, 0, 1001), kept)
        self.assertIn((firewall.MASK, 5, firewall.NO_ID), kept)


if __name__ == "__main__":
    unittest.main()
