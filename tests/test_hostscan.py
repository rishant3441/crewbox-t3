"""check's rows for what agentbox reaches on the host: files outside home folders, container runtimes and becoming root.

The programs run here as the test's own account, which plays both agentbox and the
human whose files it finds: a file is "a human's" when the config names this uid.
"""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from crewbox import check, hostscan
from crewbox.hostscan import Mount
from crewbox.ui import Theirs, plain


def flat(value):
    """A judge's rows as the screen shows them (the scan, run as agentbox, gives Theirs values)."""
    if isinstance(value, (list, tuple)):
        return type(value)(flat(v) for v in value)
    return plain(value) if isinstance(value, (str, Theirs)) else value

ME = os.geteuid()
PING_CAPS = "0100000200200000000000000000000000000000"  # /usr/bin/ping's attribute: cap_net_raw=ep


def a_file(path):
    """os.lstat's answer for a regular file, whatever the path."""
    return os.stat_result((0o100644, 0, 0, 1, 0, 0, 0, 0, 0, 0))


def run(program, cfg):
    result = subprocess.run([sys.executable, "-I", "-c", program, json.dumps(cfg)], capture_output=True, text=True,
                            timeout=60)
    if result.returncode != 0:
        raise AssertionError(result.stderr)
    return json.loads(result.stdout)


class Scratch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cbx-", dir="/tmp")
        self.addCleanup(self.cleanup)

    def cleanup(self):
        for folder, dirs, files in os.walk(self.tmp):
            for name in dirs:
                os.chmod(os.path.join(folder, name), 0o700)
        for folder, dirs, files in os.walk(self.tmp):  # once more: the walk couldn't see into closed folders
            for name in dirs:
                os.chmod(os.path.join(folder, name), 0o700)
        shutil.rmtree(self.tmp)

    def path(self, *parts):
        return os.path.join(self.tmp, *parts)

    def make(self, rel, mode=0o644, text="x"):
        path = self.path(rel)
        parent = os.path.dirname(path)
        missing = []
        while not os.path.isdir(parent):
            missing.append(parent)
            parent = os.path.dirname(parent)
        for folder in reversed(missing):  # a mode of its own, whatever the umask (002 failed the walk)
            os.mkdir(folder)
            os.chmod(folder, 0o755)
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)
        return path

    def folder(self, rel, mode=0o755):
        path = self.path(rel)
        if not os.path.isdir(os.path.dirname(path)):
            self.make(os.path.join(rel, ".made"))
            os.unlink(os.path.join(path, ".made"))
        os.makedirs(path, exist_ok=True)
        os.chmod(path, mode)
        return path


class Host(unittest.TestCase):
    def test_mountinfo(self):
        text = ("22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw,errors=remount-ro\n"
                "40 22 0:35 / /mnt/my\\040share rw,nosuid shared:5 - cifs //nas/media rw,vers=3.0,file_mode=0755\n"
                "41 22 0:5 / /proc rw,nosuid - proc proc rw\n"
                "broken line\n")
        mounts = hostscan.parse_mountinfo(text)
        self.assertEqual([(m.point, m.fstype) for m in mounts],
                         [("/", "ext4"), ("/mnt/my share", "cifs"), ("/proc", "proc")])
        self.assertIn("nosuid", mounts[1].options)
        self.assertIn("file_mode=0755", mounts[1].options)
        self.assertEqual(hostscan.mount_of("/mnt/my share/a/b", mounts).fstype, "cifs")
        self.assertEqual(hostscan.mount_of("/mnt/my sharex", mounts).point, "/")
        self.assertEqual((mounts[0].device, mounts[0].root), ("8:2", "/"))

    def test_views_of_root_are_left_out(self):
        # WSLg binds the distro's root at /mnt/wslg/distro: the walk of /mnt would cover / again.
        text = ("63 1 8:48 / / rw,relatime - ext4 /dev/sdd rw\n"
                "82 81 8:48 / /mnt/wslg/distro ro,relatime - ext4 /dev/sdd rw\n"
                "83 63 8:48 /home /srv/homes rw - ext4 /dev/sdd rw\n"
                "79 63 0:52 / /mnt/c rw - 9p C:\\134 rw,aname=drvfs;path=C:\\;uid=1000;umask=077\n")
        mounts = hostscan.parse_mountinfo(text)
        self.assertEqual(hostscan.root_views(mounts), ["/mnt/wslg/distro"])
        with mock.patch.object(hostscan, "top_folders", return_value=[]), \
                mock.patch.object(hostscan, "account_homes", return_value=[]), \
                mock.patch.object(hostscan, "human_owners", return_value=({}, [])):
            cfg = hostscan.outside_config("/home/agentbox", ["/home/sam"], "sam", mounts)
        self.assertIn("/mnt/wslg/distro", cfg["exclude"])
        self.assertTrue(hostscan.windows_drive(mounts[3]))
        self.assertFalse(hostscan.windows_drive(mounts[0]))

    def test_subordinate_uids_count_as_their_owners(self):
        humans = {1000: "sam"}
        text = "sam:100000:65536\n1000:300000:10\nagentbox:165536:65536\n# a comment\nbad\n"
        ranges = hostscan.parse_subuid(text, humans)
        self.assertEqual(ranges, [(100000, 65536, "sam"), (300000, 10, "sam")])
        self.assertEqual(hostscan.owner_name(100999, humans, ranges), "a rootless container of sam's (uid 100999)")
        self.assertEqual(hostscan.owner_name(1000, humans, ranges), "sam")
        self.assertIsNone(hostscan.owner_name(165600, humans, ranges))  # agentbox's own range

    def test_places_are_the_usual_ones_then_other_top_folders_and_disks(self):
        mounts = [Mount("/", "ext4", frozenset()), Mount("/mnt/media", "cifs", frozenset()),
                  Mount("/data", "ext4", frozenset()), Mount("/tmp", "tmpfs", frozenset()),
                  Mount("/proc", "proc", frozenset()), Mount("/run/user/1000", "tmpfs", frozenset()),
                  Mount("/snap/core/1", "squashfs", frozenset()), Mount("/boot/efi", "vfat", frozenset()),
                  Mount("/home/sam/usb", "vfat", frozenset()), Mount("/run", "tmpfs", frozenset())]
        places = hostscan.outside_places(mounts, ["bin", "data", "backup", "home", "usr"], ["/home/sam"])
        # /home is walked too, its account homes left out.
        self.assertEqual(places[:9], ["/mnt", "/media", "/srv", "/opt", "/tmp", "/var/tmp", "/dev/shm", "/home",
                                      "/backup"])
        self.assertEqual(places[-1], "/var")
        self.assertEqual(set(places[9:-1]), {"/data", "/mnt/media", "/run"})

    def test_every_account_home_under_home_is_left_out(self):
        import pwd
        entries = [pwd.struct_passwd((n, "x", u, u, "", h, "/bin/sh")) for n, u, h in (
            ("root", 0, "/root"), ("sam", 1000, "/home/sam"), ("agentbox", 1001, "/home/agentbox/"),
            ("svc", 998, "/home/svc"), ("www", 33, "/var/www"), ("odd", 999, "/home"), ("x", 5, "/homework"))]
        with mock.patch.object(hostscan.pwd, "getpwall", return_value=entries):
            self.assertEqual(hostscan.account_homes(), ["/home/agentbox", "/home/sam", "/home/svc"])
            with mock.patch.object(hostscan, "human_owners", return_value=({1000: "sam"}, [])), \
                    mock.patch.object(hostscan, "top_folders", return_value=[]), \
                    mock.patch.object(hostscan, "_read", return_value=""):
                cfg = hostscan.outside_config("/home/agentbox", ["/home/sam"], "sam",
                                              [Mount("/", "ext4", frozenset())])
        self.assertIn("/home", cfg["places"])
        for home in ("/home/agentbox", "/home/sam", "/home/svc"):
            self.assertIn(home, cfg["exclude"])
        self.assertNotIn("/var/www", cfg["exclude"])

    def test_fstab_and_crypttab_name_credential_files(self):
        fstab = ("# //nas/x /mnt/x cifs credentials=/etc/old 0 0\n"
                 "//nas/media /mnt/media cifs credentials=/etc/smbcredentials,uid=1000 0 0\n"
                 "//nas/b /mnt/b\\040x cifs username=a,password=hunter2 0 0\n"
                 "UUID=1 / ext4 defaults 0 1\n")
        crypttab = "data UUID=2 /root/data.key luks\nswap /dev/sdb2 /dev/urandom swap\nhome UUID=3 none luks\n"
        files, inline = hostscan.table_paths(fstab, crypttab)
        self.assertEqual(files, ["/etc/smbcredentials", "/root/data.key"])
        self.assertEqual(inline, ["/mnt/b x"])


class OutsideHomes(Scratch):
    """What a human owns outside home folders, reached by agentbox."""

    def config(self, places, humans=None, ranges=(), **more):
        cfg = {"places": places, "exclude": [], "humans": {str(ME): "sam"} if humans is None else humans,
               "ranges": list(ranges), "seconds": 30, "keep": 10, "credentials": [], "named": [],
               "etc": self.path("no-etc"), "credentialName": hostscan.CREDENTIAL_NAME}
        cfg.update(more)
        return cfg

    def test_a_humans_file_or_folder_agentbox_can_reach_is_found(self):
        place = self.folder("mnt")
        self.make("mnt/notes.txt")
        self.make("mnt/closed.txt", 0o000)
        self.make("mnt/open/inside.txt")  # not named: its folder already is
        self.folder("mnt/shut", 0o000)
        os.symlink(self.path("mnt/notes.txt"), self.path("mnt/link"))
        self.make("mnt/skipped/x.txt")
        cfg = self.config([place], exclude=[self.path("mnt/skipped")], judgePlaces=False)  # the test owns /mnt too
        report = run(hostscan.OUTSIDE, cfg)
        found = {f["path"]: f["how"] for f in report["places"][0]["found"]}
        self.assertEqual(found, {self.path("mnt/notes.txt"): "read", self.path("mnt/open"): "list"})

    def test_a_folder_it_may_enter_but_not_list_is_found(self):
        place = self.folder("srv")
        self.make("srv/shared/inside.txt")
        self.folder("srv/shared", 0o111)  # the test owns it: --x for its owner is what 711 is for agentbox
        report = run(hostscan.OUTSIDE, self.config([place], judgePlaces=False))
        found = {f["path"]: f["how"] for f in report["places"][0]["found"]}
        self.assertEqual(found, {self.path("srv/shared"): "enter"})

    def test_subordinate_uids_are_a_humans_and_others_arent(self):
        place = self.folder("srv")
        self.make("srv/a.txt")
        report = run(hostscan.OUTSIDE, self.config([place], humans={}, ranges=[[ME, 1, "sam"]], judgePlaces=False))
        self.assertEqual(len(report["places"][0]["found"]), 1)
        report = run(hostscan.OUTSIDE, self.config([place], humans={}))
        self.assertEqual(report["places"][0]["found"], [])
        self.assertEqual(report["places"][0]["state"], "walked")

    def test_place_states(self):
        self.folder("closed", 0o000)
        reached = self.folder("media")
        self.folder("media/disk")
        report = run(hostscan.OUTSIDE, self.config([self.path("absent"), self.path("closed"), reached,
                                                    self.path("media/disk")]))
        states = [p["state"] for p in report["places"]]
        self.assertEqual(states, ["absent", "closed", "walked", "inside another place"])
        self.assertEqual([f["path"] for f in report["places"][2]["found"]], [reached])  # the place itself
        cut = run(hostscan.OUTSIDE, self.config([reached], seconds=0))
        self.assertEqual(cut["places"][0]["state"], "cut")

    def test_credential_files_agentbox_can_read(self):
        readable = self.make("etc/netplan/00-installer-config.yaml")
        self.make("etc/shadow", 0o000)
        named = self.make("etc/nas-smbcredentials")  # found by its name
        self.make("etc/x/rsyncd.secrets", 0o000)
        self.make("etc/pam.d/common-password")  # public: not a credential name
        backup = self.make("etc/fstab.crewbox-20261210-010203.bak")  # crewbox's own copy of fstab
        self.make("etc/fstab")
        fstab_named = self.make("cred.txt")
        cfg = self.config([], credentials=[self.path("etc/netplan/*.yaml"), self.path("etc/shadow")],
                          named=[fstab_named, self.path("missing")], etc=self.path("etc"))
        report = run(hostscan.OUTSIDE, cfg)
        states = {c["path"]: c["state"] for c in report["credentials"]}
        self.assertEqual(states, {readable: "readable", self.path("etc/shadow"): "denied", fstab_named: "readable",
                                  named: "readable", self.path("etc/x/rsyncd.secrets"): "denied",
                                  backup: "readable"})

    def test_judging(self):
        report = {"places": [
            {"place": "/mnt", "state": "walked", "walked": 4, "more": 2, "found": [
                {"path": "/mnt/media/config", "uid": 1000, "how": "list", "kind": "folder", "mode": 0o755},
                {"path": "/mnt/media/x.json", "uid": 100999, "how": "read", "kind": "file", "mode": 0o644}]},
            {"place": "/srv", "state": "walked", "walked": 10, "more": 0, "found": []},
            {"place": "/media", "state": "closed", "walked": 0, "more": 0, "found": []},
            {"place": "/opt", "state": "absent", "walked": 0, "more": 0, "found": []},
            {"place": "/var", "state": "cut", "walked": 99, "more": 0, "found": []}],
            "credentials": [{"path": "/etc/netplan/a.yaml", "state": "readable", "uid": 0, "mode": 0o644},
                            {"path": "/etc/shadow", "state": "denied", "uid": 0, "mode": 0o640}]}
        cfg = {"humans": {"1000": "sam"}, "ranges": [[100000, 65536, "sam"]], "inline": ["/mnt/b"]}
        mounts = [Mount("/", "ext4", frozenset()), Mount("/mnt/media", "cifs", frozenset())]
        cfg["credentials"] = list(hostscan.CREDENTIAL_GLOBS)
        rows = {(t, r): d for t, r, d in flat(hostscan.judge_outside(report, cfg, mounts, "agentbox", lstat=a_file))}
        mnt = rows[("/mnt", "FAIL")]
        self.assertIn("/mnt/media/config (folder, 755, owned by sam: agentbox can list it)", mnt)
        self.assertIn("owned by a rootless container of sam's (uid 100999)", mnt)
        self.assertIn("and 2 more", mnt)
        self.assertIn("an ACL deny for agentbox doesn't work", mnt)
        self.assertIn("`sudo chmod 750 /mnt`", mnt)
        self.assertIn("file_mode=0700,dir_mode=0700", mnt)
        enter = flat(hostscan.judge_outside({"places": [{"place": "/srv", "state": "walked", "walked": 1, "more": 0,
                                                    "found": [{"path": "/srv/x", "uid": 1000, "how": "enter",
                                                               "kind": "folder", "mode": 0o711}]}],
                                        "credentials": []}, {"humans": {"1000": "sam"}, "ranges": []}, mounts))
        self.assertEqual(enter[0][1], "FAIL")
        self.assertIn("can enter it without listing it", enter[0][2])
        self.assertIn("WARN", [r for t, r in rows if t == "/var"])
        summary = rows[("2 places", "PASS")]
        self.assertIn("in /srv", summary)
        self.assertIn("can't enter /media", summary)
        # Found by a pattern, so the scan's (agentbox's) name: the fix in words.
        self.assertIn("make that file 600 as root (`sudo chmod 600` and its path; crewbox prints no command with a "
                      "path agentbox's scan named) (netplan wants 600 itself)", rows[("/etc/netplan/a.yaml", "FAIL")])
        self.assertIn("options for /mnt/b hold a password", rows[("/etc/fstab", "FAIL")])
        self.assertNotIn(("credential files", "PASS"), rows)

    def test_a_sudo_command_only_for_a_file_crewbox_asked_about(self):
        # The scan runs as agentbox, so a path it reports gets a `sudo chmod` only if crewbox asked about
        # it and crewbox's own process sees a regular file there; anything else prints no command at all.
        cfg = {"humans": {}, "ranges": [], "credentials": list(hostscan.CREDENTIAL_GLOBS), "named": ["/srv/creds"],
               "etc": "/etc", "credentialName": hostscan.CREDENTIAL_NAME}

        def judged(path, lstat=a_file):
            report = {"places": [], "credentials": [{"path": path, "state": "readable", "uid": 0, "mode": 0o644}]}
            return flat(hostscan.judge_outside(report, cfg, [], "agentbox", lstat=lstat))[0][2]

        self.assertIn("`sudo chmod 600 /etc/samba/smbpasswd`", judged("/etc/samba/smbpasswd"))  # a known name
        self.assertIn("`sudo chmod 600 /srv/creds`", judged("/srv/creds"))  # one fstab names
        # A name found by a pattern is the scan's (agentbox's) text: the fix is in words, with no command.
        for found in ("/etc/x/y/app-secrets", "/etc/netplan/a.yaml"):
            self.assertIn("make that file 600 as root (`sudo chmod 600` and its path;", judged(found))
            self.assertNotIn(found, plain(judged(found)))  # the row's target shows it, as agentbox's

        def a_link(path):
            return os.stat_result((0o120777, 0, 0, 1, 0, 0, 0, 0, 0, 0))

        def missing(path):
            raise FileNotFoundError(path)

        for path, lstat in (("/home/sam/.bashrc", a_file),  # never asked about
                            ("/etc/sudoers", a_file),  # under /etc, but no credential's name
                            ("/etc/ppp/../sudoers.d/x-secrets", a_file),  # not a plain path
                            ("etc/shadow", a_file),  # not absolute
                            ("/etc/shadow", a_link),  # a link where crewbox looks
                            ("/etc/shadow", missing)):  # nothing there for crewbox
            detail = judged(path, lstat)
            self.assertNotIn("sudo", detail, path)
            self.assertIn("treat agentbox as compromised", detail)

    def test_fix_text_by_place(self):
        self.assertIn("umask of 077", hostscan.place_fix("/tmp", None))
        plain = hostscan.place_fix("/srv", Mount("/", "ext4", frozenset()))
        self.assertIn("setfacl -m u:agentbox:---", plain)
        nfs = hostscan.place_fix("/data", Mount("/data/share", "nfs4", frozenset()))
        self.assertIn("`sudo chmod 750 /data`", nfs)
        self.assertNotIn("file_mode", nfs)
        # A Windows drive is closed through wsl.conf (/mnt/c is 9p, the member's).
        drive = hostscan.place_fix("/mnt", Mount("/mnt/c", "9p", frozenset({"aname=drvfs;path=C:\\;uid=1000"})))
        self.assertIn("umask=077", drive)
        self.assertIn("wsl --shutdown", drive)
        self.assertNotIn("chmod 750", drive)
        wslg = hostscan.place_fix("/mnt", Mount("/mnt/wslg", "tmpfs", frozenset()), path="/mnt/wslg/PulseServer")
        self.assertIn("WSLg", wslg)


class ContainerSockets(Scratch):
    """A connection to any container runtime's socket fails."""

    def listening(self, rel):
        path = self.path(rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(path)
        s.listen(1)
        self.addCleanup(s.close)
        return path

    def stale(self, rel):
        path = self.path(rel)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(path)
        s.close()
        return path

    def test_connections(self):
        answering = self.listening("docker.sock")
        refused = self.listening("containerd.sock")
        os.chmod(refused, 0o000)
        stale = self.stale("podman.sock")
        dgram = self.path("crio.sock")  # A socket of another type answers EPROTOTYPE, not a refusal
        d = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        d.bind(dgram)
        self.addCleanup(d.close)
        self.folder("user/1000", 0o000)
        own = self.listening("user/1001/podman/podman.sock")
        found = self.listening("scan/a/buildkit/buildkitd.sock")
        self.listening("scan/a/other.sock")  # a name that gives nothing away
        cfg = {"paths": [answering, refused, stale, dgram, self.path("missing.sock")], "userRoot": self.path("user"),
               "userPaths": list(hostscan.USER_SOCKETS), "name": hostscan.SOCKET_NAME,
               "folders": [self.path("scan")]}
        report = run(hostscan.SOCKETS, cfg)
        states = {s["path"]: s["state"] for s in report["sockets"]}
        self.assertEqual(states, {answering: "connected", refused: "EACCES", stale: "ECONNREFUSED",
                                  dgram: "EPROTOTYPE", own: "connected", found: "connected"})
        self.assertEqual(report["closed"], [self.path("user/1000")])

    def test_judging(self):
        report = {"sockets": [{"path": "/run/docker.sock", "state": "connected", "uid": 0, "mode": 0o666},
                              {"path": "/run/user/1001/podman/podman.sock", "state": "connected", "uid": 1001,
                               "mode": 0o600},
                              {"path": "/run/podman/podman.sock", "state": "ECONNREFUSED", "uid": 0, "mode": 0o666},
                              {"path": "/run/containerd/containerd.sock", "state": "EACCES", "uid": 0, "mode": 0o660}],
                  "closed": ["/run/user/1000"]}
        rows = flat(hostscan.judge_sockets(report, {1000: "sam"}, 1001, "agentbox"))
        results = {t: (r, d) for t, r, d in rows}
        self.assertEqual(results["/run/docker.sock"][0], "FAIL")
        self.assertIn("660 root:docker", results["/run/docker.sock"][1])
        self.assertIn("No container runtime for agents", results["/run/user/1001/podman/podman.sock"][1])
        self.assertEqual(results["/run/podman/podman.sock"][0], "WARN")
        self.assertNotIn("container sockets", results)  # no PASS row beside a FAIL
        quiet = flat(hostscan.judge_sockets({"sockets": report["sockets"][3:], "closed": ["/run/user/1000"]},
                                       {1000: "sam"}, 1001, "agentbox"))
        self.assertEqual(quiet, [("container sockets", "PASS",
                                  "refused: /run/containerd/containerd.sock (root's, EACCES); agentbox can't enter "
                                  "/run/user/1000")])
        none = flat(hostscan.judge_sockets({"sockets": [], "closed": []}, {}, 1001))
        self.assertIn("no Docker, containerd, Podman", none[0][2])

    def test_only_a_refusal_passes(self):
        sockets = [{"path": f"/run/{state}.sock", "state": state, "uid": 0, "mode": 0o666}
                   for state in ("EACCES", "EPERM", "ENOENT", "timeout", "EAGAIN", "EPROTOTYPE", "ELOOP")]
        rows = flat(hostscan.judge_sockets({"sockets": sockets, "closed": []}, {}, 1001, "agentbox"))
        results = {t: (r, d) for t, r, d in rows}
        for state in ("timeout", "EAGAIN", "EPROTOTYPE", "ELOOP"):
            result, detail = results[f"/run/{state}.sock"]
            self.assertEqual(result, "WARN", state)
            self.assertIn(f"ended with {state}, not a refusal", detail)
        passed = results["container sockets"]
        self.assertEqual(passed[0], "PASS")
        for state in ("EACCES", "EPERM", "ENOENT"):
            self.assertIn(f"/run/{state}.sock (root's, {state})", passed[1])
        self.assertNotIn("timeout", passed[1])


class BecomingRoot(Scratch):
    """Sudo, setuid and capability programs, and system files agentbox can write."""

    def test_sudo(self):
        rule = "User agentbox may run the following commands on host01:\n    (ALL) NOPASSWD: ALL\n"
        self.assertEqual(flat(hostscan.judge_sudo(rule, "agentbox L 2026-12-01 0 99999 7 -1")),
                         ("FAIL", "sudo lets agentbox run commands without a password: (ALL) NOPASSWD: ALL. Remove "
                                  "the rule that names agentbox or one of its groups"))
        self.assertEqual(flat(hostscan.judge_sudo("Sorry, user agentbox may not run sudo on host01.\n", ""))[0], "PASS")
        wants = "sudo: a password is required\n"
        self.assertEqual(flat(hostscan.judge_sudo(wants, "agentbox L 2026-12-01 0 99999 7 -1"))[0], "PASS")
        result, detail = flat(hostscan.judge_sudo(wants, "agentbox P 2026-12-01 0 99999 7 -1"))
        self.assertEqual(result, "FAIL")
        self.assertIn("has a usable password", detail)
        self.assertIn("`sudo passwd -l agentbox`", detail)
        self.assertIn("has no password", flat(hostscan.judge_sudo(wants, "agentbox NP 2026-12-01"))[1])
        self.assertEqual(flat(hostscan.judge_sudo("sudo: unable to resolve host\n", ""))[0], "WARN")

    def test_capability_names(self):
        self.assertEqual(hostscan.capability_names(PING_CAPS), ["cap_net_raw"])
        self.assertEqual(hostscan.capability_names(None), [])
        both = "01000002" + (1 << 10 | 1 << 12).to_bytes(4, "little").hex() + "00" * 12
        self.assertEqual(hostscan.capability_names(both), ["cap_net_bind_service", "cap_net_admin"])

    def test_usual_programs(self):
        self.assertTrue(hostscan.usual("/usr/bin/sudo"))
        self.assertTrue(hostscan.usual("/bin/su"))  # usrmerge
        self.assertTrue(hostscan.usual("/usr/lib/aarch64-linux-gnu/utempter/utempter"))
        self.assertFalse(hostscan.usual("/opt/google/chrome/chrome-sandbox"))

    def test_the_walk(self):
        tool = self.make("root/usr/bin/tool", 0o755, "tool bytes")
        os.chmod(tool, 0o4755)
        changed = self.make("root/usr/bin/changed", 0o755, "changed bytes")
        os.chmod(changed, 0o2755)
        loose = self.make("root/usr/local/bin/loose", 0o755)
        os.chmod(loose, 0o4755)
        self.make("root/usr/bin/plain", 0o755)
        skipped = self.make("root/skip/hidden", 0o755)
        os.chmod(skipped, 0o4755)
        writable = self.make("root/etc/cron.d/job", 0o666)
        self.folder("root/etc/tmpish", 0o1777)  # sticky: not a way in
        self.make("root/home/x/notsystem", 0o666)
        info = self.folder("dpkg")
        rel = lambda p: p.lstrip("/")  # noqa: E731
        with open(os.path.join(info, "tools:amd64.list"), "w") as f:
            f.write(f"/.\n{tool}\n{changed}\n")
        with open(os.path.join(info, "tools:amd64.md5sums"), "w") as f:
            f.write(f"{hashlib.md5(b'tool bytes').hexdigest()}  {rel(tool)}\n"
                    f"{hashlib.md5(b'original').hexdigest()}  {rel(changed)}\n")
        root = self.path("root")
        cfg = {"root": root, "skip": [self.path("root/skip")], "walkMounts": [],
               "system": [self.path("root/etc"), self.path("root/usr")], "seconds": 30, "dpkg": info,
               "systemBelow": ME + 1, "agentUid": ME + 54321}  # the test owns every file: not agentbox here
        report = run(hostscan.PRIVILEGE, cfg)
        programs = {p["path"]: p for p in report["programs"]}
        self.assertEqual(set(programs), {tool, changed, loose})
        self.assertEqual(programs[tool]["package"], "tools")
        self.assertEqual(programs[tool]["expected"], programs[tool]["actual"])
        self.assertNotEqual(programs[changed]["expected"], programs[changed]["actual"])
        self.assertNotIn("package", programs[loose])
        self.assertEqual([w["path"] for w in report["writable"]], [writable])
        self.assertFalse(report["cut"])
        self.assertTrue(report["dpkg"])

    def test_judging(self):
        def program(path, mode=0o4755, uid=0, run=True, caps=None, package="pkg", same=True, expected="a"):
            p = {"path": path, "uid": uid, "gid": 0, "mode": mode, "caps": caps, "run": run}
            if package:
                p.update(package=package, expected=expected, actual=expected if same else "b")
            return p
        report = {"dpkg": True, "cut": False, "walked": 5, "writable": [], "programs": [
            program("/usr/bin/sudo"), program("/usr/bin/su"), program("/usr/sbin/pppd", run=False),
            program("/usr/bin/ping", mode=0o755, caps=PING_CAPS)]}
        rows = flat(hostscan.judge_programs(report, {1000: "sam"}, [], "agentbox"))
        self.assertEqual([(t, r) for t, r, d in rows], [("setuid and setgid programs", "PASS"),
                                                        ("file capabilities", "PASS"), ("system files", "PASS")])
        self.assertIn("2 agentbox can run, all the distribution's own and unchanged by dpkg's record: su, sudo; "
                      "1 more agentbox can't run", rows[0][2])
        self.assertIn("ping", rows[1][2])

        report["programs"] += [program("/usr/local/bin/x", package=None), program("/usr/bin/mount", same=False),
                               program("/home/sam/sh", uid=1000, package=None),
                               program("/opt/app/sandbox"), program("/usr/bin/odd", expected=None)]
        report["writable"] = [{"path": "/etc/cron.d/job", "uid": 0, "mode": 0o666}]
        rows = {(t, r): d for t, r, d in flat(hostscan.judge_programs(report, {1000: "sam"}, [], "agentbox"))}
        failed = rows[("setuid and setgid programs", "FAIL")]
        self.assertIn("/usr/local/bin/x comes from no package", failed)
        self.assertIn("/usr/bin/mount differs from pkg's", failed)
        self.assertIn("/home/sam/sh belongs to sam", failed)
        warned = rows[("setuid and setgid programs", "WARN")]
        self.assertIn("/opt/app/sandbox (pkg's own, but not one Ubuntu or Debian usually ships so)", warned)
        self.assertIn("/usr/bin/odd (pkg: couldn't compare it with dpkg's record)", warned)
        self.assertIn("/etc/cron.d/job (666)", rows[("system files", "FAIL")])

        no_dpkg = flat(hostscan.judge_programs({**report, "dpkg": False, "programs": report["programs"][:2],
                                           "writable": []}, {}, [], "agentbox"))
        self.assertEqual(no_dpkg[0][1], "WARN")
        self.assertIn("no dpkg", no_dpkg[0][2])


class Rows(unittest.TestCase):
    def test_the_rows_have_a_place_in_the_report(self):
        for row in (hostscan.OUTSIDE_ROW, hostscan.CONTAINERS_ROW, hostscan.ROOT_ROW):
            self.assertIn(row, check.ROW_ORDER)

    def test_a_failed_look_is_the_rows_fail(self):
        c = check.Check.__new__(check.Check)
        c.rows, c.verbose, c.homes = [], False, []
        c.agent = mock.Mock(user="agentbox", home="/home/agentbox", uid=1001)
        c.agent.python.return_value = subprocess.CompletedProcess([], 1, "", "Traceback\nOSError: boom\n")
        c.check_containers()
        self.assertEqual([(r.check, r.result) for r in c.rows], [(hostscan.CONTAINERS_ROW, check.FAIL)])
        self.assertIn("OSError: boom", plain(c.rows[0].detail))

    def test_sudo_and_passwd_run_as_agentbox(self):
        c = check.Check.__new__(check.Check)
        c.rows, c.verbose, c.homes = [], False, []
        c.agent = mock.Mock(user="agentbox", home="/home/agentbox", uid=1001)
        c.agent.run.side_effect = [subprocess.CompletedProcess([], 1, "", "sudo: a password is required\n"),
                                   subprocess.CompletedProcess([], 0, "agentbox L 2026-12-01 0 99999 7 -1\n", "")]
        c.agent.python.return_value = subprocess.CompletedProcess([], 0, json.dumps(
            {"programs": [], "writable": [], "walked": 1, "cut": False, "dpkg": True, "skipped": []}), "")
        c.check_becoming_root()
        argvs = [call.args[0] for call in c.agent.run.call_args_list]
        self.assertEqual([os.path.basename(a[0]) for a in argvs], ["sudo", "passwd"])
        self.assertEqual(argvs[0][1:], ["-n", "-l"])
        self.assertEqual([(r.target, r.result) for r in c.rows],
                         [("sudo", "PASS"), ("setuid and setgid programs", "PASS"), ("file capabilities", "PASS"),
                          ("system files", "PASS")])


if __name__ == "__main__":
    unittest.main()
