import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import unittest

from crewbox import hostinfo

# `ss -Hltnp` on a test server as the owner, 2026-12-09, with its Tailscale addresses replaced.
SS_SERVER = """\
LISTEN 0      4096                     127.0.0.1:46209 0.0.0.0:*                                       
LISTEN 0      4096                 127.0.0.53%lo:53    0.0.0.0:*                                       
LISTEN 0      511                      127.0.0.1:3773  0.0.0.0:*                                       
LISTEN 0      4096                  100.64.0.7:60151 0.0.0.0:*                                       
LISTEN 0      4096                       0.0.0.0:8888  0.0.0.0:* users:(("rootlesskit",pid=1161,fd=12))
LISTEN 0      128                        0.0.0.0:22    0.0.0.0:*                                       
LISTEN 0      4096   [fd7a:115c:a1e0::7]:37920    [::]:*                                       
LISTEN 0      4096                          [::]:8888     [::]:* users:(("rootlesskit",pid=1161,fd=14))
LISTEN 0      128                           [::]:22       [::]:*                                       
"""


class ParseSs(unittest.TestCase):
    def test_server_listing(self):
        listeners = hostinfo.parse_ss(SS_SERVER)
        self.assertEqual(len(listeners), 9)
        by = {(l.address, l.port): l for l in listeners}
        self.assertEqual(by[("127.0.0.53", 53)].scope, "loopback")
        self.assertEqual(by[("0.0.0.0", 22)].scope, "all")
        self.assertEqual(by[("::", 22)].scope, "all")
        self.assertEqual(by[("100.64.0.7", 60151)].scope, "other")
        self.assertEqual(by[("fd7a:115c:a1e0::7", 37920)].scope, "other")
        self.assertEqual(by[("0.0.0.0", 8888)].process, "rootlesskit")
        self.assertEqual(by[("::", 8888)].endpoint, "[::]:8888")

    def test_reachable_ports_cover_every_address(self):
        # agentbox connects from the same host to a port on any of its addresses, Tailscale's included.
        ports = hostinfo.reachable_ports(hostinfo.parse_ss(SS_SERVER))
        self.assertEqual(list(ports), [22, 53, 3773, 8888, 37920, 46209, 60151])
        self.assertEqual(len(ports[22]), 2)
        self.assertEqual([l.scope for l in ports[60151]], ["other"])

    def test_other_forms(self):
        text = (
            "LISTEN 0 4096 *:9100 *:*\n"
            "LISTEN 0 4096 [::1]:631 [::]:*\n"
            "LISTEN 0 4096 [::ffff:127.0.0.1]:8080 [::]:*\n"
            "LISTEN 0 4096 192.168.1.5:443 0.0.0.0:*\n"
            "UNCONN 0 0 0.0.0.0:68 0.0.0.0:*\n"
        )
        scopes = {(l.port): l.scope for l in hostinfo.parse_ss(text)}
        self.assertEqual(scopes, {9100: "all", 631: "loopback", 8080: "loopback", 443: "other"})


# `ss -Hltne` as an ordinary account on a test laptop, 2026-12-09: other accounts'
# sockets show `uid:`; root's (tailscaled here) leave it out.
SS_E_LAPTOP = """\
LISTEN 0      4096                               127.0.0.54:53    0.0.0.0:* uid:991 ino:35147 sk:2001 cgroup:/system.slice/systemd-resolved.service <->
LISTEN 0      128                                 127.0.0.1:38473 0.0.0.0:* uid:1000 ino:18096 sk:2002 cgroup:/init.scope <->
LISTEN 0      4096                100.64.0.42%tailscale0:43569 0.0.0.0:* ino:18714 sk:2 cgroup:/system.slice/tailscaled.service <->
LISTEN 0      511                                 127.0.0.1:3873  0.0.0.0:* uid:1001 ino:24647 sk:4 cgroup:/user.slice/user-1001.slice/user@1001.service/app.slice/t3code.service <->
LISTEN 0      4096   [fd7a:115c:a1e0::42]%tailscale0:33250    [::]:* ino:18716 sk:7 cgroup:/system.slice/tailscaled.service v6only:1 <->
"""


class SocketOwners(unittest.TestCase):
    def test_uids_from_ss_e(self):
        uids = {(l.address, l.port): l.uid for l in hostinfo.parse_ss(SS_E_LAPTOP)}
        self.assertEqual(uids[("127.0.0.54", 53)], 991)
        self.assertEqual(uids[("127.0.0.1", 3873)], 1001)
        self.assertEqual(uids[("100.64.0.42", 43569)], 0)  # root: ss prints no uid
        self.assertEqual(uids[("fd7a:115c:a1e0::42", 33250)], 0)

    def test_no_details_means_unknown(self):
        self.assertIsNone(hostinfo.parse_ss(SS_SERVER)[0].uid)

    def test_text_after_ino_is_not_an_owner(self):
        line = "LISTEN 0 1 127.0.0.1:9 0.0.0.0:* ino:5 sk:1 cgroup:/x uid:1001 <->\n"
        self.assertEqual(hostinfo.parse_ss(line)[0].uid, 0)


class Accounts(unittest.TestCase):
    def test_human_accounts_exclude_system_and_agent(self):
        for account in hostinfo.human_accounts():
            self.assertGreaterEqual(account.uid, 1000)
            self.assertNotEqual(account.uid, hostinfo.NOBODY_UID)
            self.assertNotEqual(account.name, "agentbox")


if __name__ == "__main__":
    unittest.main()
