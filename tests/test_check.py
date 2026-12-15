import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import contextlib
import io
import json
import pwd
import time
import unittest
from unittest import mock

from crewbox import chatgptplan, check, codexconfig, config, hostinfo, planhelper, providers, t3logs, t3settings
from crewbox.ui import plain, their_json


def instance(instance_id, driver):
    return t3settings.Instance(id=instance_id, driver=driver, display_name=None, enabled=True,
                               home=f"/home/agentbox/.{instance_id}")


CLAUDE = instance("claudeAgent_alex", t3settings.CLAUDE_DRIVER)
CODEX = instance("codex", t3settings.CODEX_DRIVER)


class CommandRows(unittest.TestCase):
    """Which instance runs the rows that run a command."""

    def test_no_signed_in_account_fails(self):
        self.assertEqual(check.thread_instance(False, True, "active", []),
                         (None, check.FAIL, "no signed-in account; run crewbox login first"))

    def test_claude_first(self):
        self.assertEqual(check.thread_instance(False, True, "active", [CODEX, CLAUDE])[0], CLAUDE)

    def test_codex_when_no_claude_passed(self):
        self.assertEqual(check.thread_instance(False, True, "active", [CODEX])[0], CODEX)

    def test_t3_down_fails(self):
        self.assertEqual(check.thread_instance(False, False, "inactive", [CLAUDE])[:2], (None, check.FAIL))

    def test_after_a_connector_failure_no_thread_starts(self):
        # The check has already failed on that row; these rows say why they did not run.
        self.assertEqual(check.thread_instance(True, True, "active", [CLAUDE])[:2], (None, check.SKIP))


def listener(address, port, uid):
    return hostinfo.Listener(address=address, port=port, scope="loopback", uid=uid)


class Ports(unittest.TestCase):
    """Port ownership is decided socket by socket, from the uid `ss -e` shows."""

    AGENT = 1001

    def judge(self, listeners, approved=None, choices=None):
        return check.judge_port(listeners[0].port, listeners, approved or {}, self.AGENT, "agentbox", choices)

    def test_agentbox_only_passes(self):
        self.assertEqual(self.judge([listener("127.0.0.1", 3773, self.AGENT)])[0], check.PASS)

    def test_agentbox_on_one_address_does_not_hide_another_owner(self):
        result, detail = self.judge([listener("::1", 5432, self.AGENT), listener("127.0.0.1", 5432, 1000)])
        self.assertEqual(result, check.PASS)
        self.assertIn("uid 1000", detail)
        self.assertIn("not approved, so blocked for agents", detail)
        self.assertNotIn("agentbox's own", detail)

    def test_an_unapproved_port_passes_as_blocked(self):
        # The firewall blocks a port with no approval, so check passes it with a note; only
        # "agents may reach" needs a choice.
        result, detail = self.judge([listener("127.0.0.1", 38473, 1000)])
        self.assertEqual(result, check.PASS)
        self.assertIn("127.0.0.1:38473 (uid 1000); not approved, so blocked for agents", detail)
        self.assertIn('ports approve 38473 reach "<what it is>"', detail)
        command = re.search(r"`([^`]*ports approve[^`]*)`", detail).group(1)
        self.assertEqual(subprocess.run(["bash", "-n", "-c", command]).returncode, 0, command)
        self.assertNotIn("blocked <", detail)
        result, detail = self.judge([listener("127.0.0.1", 8080, None)])
        self.assertEqual(result, check.PASS)
        self.assertIn("(unknown)", detail)

    def test_approved_passes(self):
        result, detail = self.judge([listener("0.0.0.0", 22, 0)], {22: "sshd"})
        self.assertEqual(result, check.PASS)
        self.assertIn("approved: sshd", detail)
        self.assertIn("blocked for agents", detail)  # an approval without a choice is blocked

    def test_the_choice_is_shown(self):
        result, detail = self.judge([listener("127.0.0.53", 53, 102)], {53: "systemd-resolved"}, {53: "reach"})
        self.assertEqual(result, check.PASS)
        self.assertIn("agents may reach", detail)

    def test_the_dns_stub_needs_no_choice(self):
        # DNS on 127.0.0.53:53 is "agents may reach" by default.
        result, detail = self.judge([listener("127.0.0.53", 53, 102)])
        self.assertEqual(result, check.PASS)
        self.assertIn("agents may reach it", detail)
        result, detail = self.judge([listener("0.0.0.0", 53, 0)])
        self.assertEqual(result, check.PASS)
        self.assertIn("blocked for agents", detail)

    def test_wsl_resolvers_on_port_53(self):
        # On WSL the firewall also lets agents ask WSL's DNS tunnel; resolved's 127.0.0.54 isn't in its list.
        dns = check.firewall.dns_resolvers(True)
        self.assertIn("10.255.255.254", dns)
        self.assertEqual(check.firewall.dns_resolvers(False), ("127.0.0.53",))
        found = [listener("10.255.255.254", 53, 0), listener("127.0.0.53", 53, 991)]
        result, detail = check.judge_port(53, found, {}, self.AGENT, "agentbox", None, dns)
        self.assertEqual(result, check.PASS)
        self.assertIn("agents may reach it", detail)
        found.append(listener("127.0.0.54", 53, 991))
        result, detail = check.judge_port(53, found, {}, self.AGENT, "agentbox", None, dns)
        self.assertEqual(result, check.PASS)
        self.assertIn("blocked for agents; DNS on 10.255.255.254, 127.0.0.53 stays open to agents",
                      detail)
        # A test server's list has only the stub: WSL's address there is an ordinary blocked port.
        result, detail = check.judge_port(53, found[:1], {}, self.AGENT, "agentbox")
        self.assertIn("blocked for agents", detail)

    def test_the_ports_list_row(self):
        self.assertIsNone(check.judge_ports_list(None, None))
        result, detail = check.judge_ports_list(config.PORTS_PATH, None)
        self.assertEqual(result, check.PASS)
        result, detail = check.judge_ports_list("/home/x/.config/crewbox/ports.json", None)
        self.assertEqual(result, check.FAIL)
        self.assertIn("ports apply", detail)
        self.assertIn("sudo /", detail)
        result, detail = check.judge_ports_list(config.PORTS_PATH, "/etc/crewbox/ports.json is not root's alone")
        self.assertEqual(result, check.FAIL)
        self.assertIn("chown root:root", detail)

    def test_a_port_on_a_tailscale_address_is_judged_too(self):
        # Every address of the host, not only loopback and all-interfaces.
        found = [hostinfo.Listener(address="100.64.0.7", port=60151, scope="other", uid=0)]
        result, detail = check.judge_port(60151, found, {}, self.AGENT, "agentbox")
        self.assertEqual(result, check.PASS)
        self.assertIn("100.64.0.7:60151 (uid 0); not approved, so blocked for agents", detail)
        self.assertIn("ports approve 60151 reach", detail)
        self.assertIn(f"`sudo {check.launcher.path()} ports approve", detail)  # The list is root's


if __name__ == "__main__":
    unittest.main()


# --- rows added by a round of fixes -----------------------------------------------------

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from unittest import mock


def run_program(source, *args):
    """Run one of check's agentbox programs as the tester."""
    result = subprocess.run([sys.executable, "-I", "-c", source, *args], capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


class Homes(unittest.TestCase):
    def test_judge_home(self):
        denied = {"list": "denied", "enter": "denied"}
        self.assertEqual(check.judge_home(denied, 0o700)[0], check.PASS)
        self.assertEqual(check.judge_home({"list": "denied", "enter": "allowed"}, 0o711)[0], check.FAIL)
        result, detail = check.judge_home(denied, 0o750)  # agentbox not in the group, but others could be
        self.assertEqual(result, check.FAIL)
        self.assertIn("chmod 700", detail)
        self.assertEqual(check.judge_home({"list": "allowed", "enter": "allowed"}, 0o755)[0], check.FAIL)
        self.assertEqual(check.judge_home(denied, None)[0], check.FAIL)

    @unittest.skipIf(os.geteuid() == 0, "root goes through every folder")
    def test_a_traversable_home_is_caught(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        through, closed = os.path.join(tmp, "through"), os.path.join(tmp, "closed")
        os.makedirs(through)
        os.makedirs(closed)
        os.chmod(through, 0o100)  # like 711 for others: no listing, but a way through
        os.chmod(closed, 0o000)
        self.addCleanup(os.chmod, through, 0o700)
        self.addCleanup(os.chmod, closed, 0o700)
        report = run_program(check._HOMES, ".crewbox-probe-x", through, closed)
        self.assertEqual(report[through], {"list": "denied", "enter": "allowed"})
        self.assertEqual(report[closed], {"list": "denied", "enter": "denied"})

    def test_the_member_is_always_included(self):
        member = hostinfo.Account("member", 500, tempfile.gettempdir())  # a uid below 1000
        with mock.patch.object(hostinfo, "human_accounts", return_value=[]), \
                mock.patch.object(hostinfo, "member_account", return_value=member):
            self.assertEqual(hostinfo.members_and_humans(), [member])


class Servers(unittest.TestCase):
    def test_allow_lists(self):
        self.assertEqual(check.judge_servers(["t3-code"], check.CLAUDE_SERVERS), [])
        self.assertEqual(check.judge_servers(["t3-code", "claude-artifacts", "my-new-thing"], check.CLAUDE_SERVERS),
                         ["claude-artifacts", "my-new-thing"])
        self.assertEqual(check.judge_servers(["t3-code", "t3-code-direct"], check.CODEX_SERVERS), [])
        self.assertEqual(check.judge_servers(["t3-code", "codex_apps"], check.CODEX_SERVERS), ["codex_apps"])


def claude(instance_id, home, environment=(), enabled=True, projects=()):
    return t3settings.Instance(id=instance_id, driver=t3settings.CLAUDE_DRIVER, display_name=None, enabled=enabled,
                               home=home, environment=list(environment), project_enabled=tuple(projects))


NO_PLACES = {"secrets": [], "serviceEnv": []}


def fake_python(folders, places=NO_PLACES):
    """agent.python for the sign-in rows: the folder report, or what _ANTHROPIC_PLACES found."""
    def run(source, args=None, **kwargs):
        out = places if source == check._ANTHROPIC_PLACES else folders
        return subprocess.CompletedProcess([source, *(args or [])], 0, json.dumps(out), "")
    return run


class FakeAgent:
    user = "agentbox"
    uid = 1001
    home = "/home/agentbox"

    def path_in_home(self, *parts):
        return os.path.join(self.home, *parts)


class StartThread(unittest.TestCase):
    """start_thread with T3's real thread ids reads the thread's log: an earlier build matched a thread id against
    the UUID pattern, so `mcp:<uuid>` read no log and both connectors rows failed live."""

    INIT = {"type": "system", "subtype": "init", "mcp_servers": [{"name": "t3", "status": "connected"}]}
    REPLY = {"type": "assistant", "message": {"model": "claude-haiku-4-5", "content": [{"type": "text", "text": "ok"}]}}
    RESULT = {"type": "result", "subtype": "success", "is_error": False, "result": "ok"}

    def start(self, thread_id):
        agent = FakeAgent()
        log = "".join(f"[2026-12-12T23:27:0{i}Z] INFO: " + json.dumps({"event": {"payload": frame}}) + "\n"
                      for i, frame in enumerate((self.INIT, self.REPLY, self.RESULT)))
        reads = []

        def read_file(path):
            reads.append(path)
            return log if path == t3logs.thread_log_path(agent.home, thread_id) else None

        agent.read_file = read_file
        agent.run = mock.Mock(return_value=subprocess.CompletedProcess(
            [], 0, stdout=json.dumps({"threadId": thread_id, "status": "completed"}), stderr=""))
        c = check.Check.__new__(check.Check)
        c.agent = agent
        inst = claude("claudeAgent", "/home/agentbox/.claude")
        with mock.patch.object(c, "ensure_project"), mock.patch.object(check, "LOG_WAIT", 0), \
                mock.patch.object(check.time, "sleep"):
            outcome = c.start_thread(inst, "claude-haiku-4-5", "say ok", "mcp")
        return outcome, reads

    def test_t3s_thread_ids_read_their_log(self):
        for thread_id in ("mcp:3f2a9c1e-7b4d-4e8a-9c61-2d5f8a0b7e13", "3f2a9c1e-7b4d-4e8a-9c61-2d5f8a0b7e13",
                          "thread:subagent:0123456789abcdef", "thread:delegated-task:a%3Ab"):
            with self.subTest(thread_id=thread_id):
                outcome, reads = self.start(thread_id)
                self.assertEqual(len(outcome["frames"]), 3)
                self.assertEqual(reads[-1], t3logs.thread_log_path("/home/agentbox", thread_id))
                result, detail, replied, _ = check.judge_claude_thread(outcome, "claude-haiku-4-5")
                self.assertTrue(replied)
                self.assertNotIn("no init frame", plain(detail))

    def test_an_id_with_a_space_or_backtick_reads_no_log(self):
        for thread_id in ("mcp:a b", "mcp:a`b", "mcp:\u3000", ""):
            with self.subTest(thread_id=thread_id):
                outcome, reads = self.start(thread_id)
                self.assertEqual(outcome["frames"], [])
                self.assertEqual(reads, [])


class ClaudeSignIn(unittest.TestCase):
    SECRET = {"name": t3settings.TOKEN_VAR, "value": "", "sensitive": True, "valueRedacted": True}

    def test_folders_with_a_credentials_file_are_found(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        for folder in (".claude", ".claude-alex", ".claude-bo"):
            os.makedirs(os.path.join(tmp, folder))
        open(os.path.join(tmp, ".claude", ".credentials.json"), "w").close()
        open(os.path.join(tmp, ".claude.json"), "w").close()  # a file, not a folder: ignored
        elsewhere = os.path.join(tmp, "custom")
        os.makedirs(elsewhere)
        open(os.path.join(elsewhere, ".credentials.json"), "w").close()
        report = run_program(check._CLAUDE_FOLDERS, tmp, elsewhere)
        self.assertEqual(report, {os.path.join(tmp, ".claude"): True, os.path.join(tmp, ".claude-alex"): False,
                                  os.path.join(tmp, ".claude-bo"): False, elsewhere: True})

    def test_the_fix_names_the_command(self):
        agent = FakeAgent()
        instances = [claude("claudeAgent", "/home/agentbox/.claude"),
                     claude("claudeAgent_alex", "/home/agentbox/.claude-alex"),
                     claude("claudeAgent_off", "/home/agentbox/.claude-off", enabled=False)]
        self.assertIn("`crewbox login claude`", check.claude_folder_fix("/home/agentbox/.claude", instances, agent))
        self.assertIn("`crewbox login claude --choose`",
                      check.claude_folder_fix("/home/agentbox/.claude-alex", instances, agent))
        fix = check.claude_folder_fix("/home/agentbox/.claude-off", instances, agent)
        # The folder's name
        # is agentbox's, so the sign-out is said in words, with no command holding it.
        self.assertIn("`claude auth logout`, run as agentbox as a service of its user manager", fix)
        self.assertIn("crewbox prints no command for it", fix)
        self.assertNotIn(".claude-off", fix)
        self.assertNotIn("sudo", fix)

    def test_judge_claude_sign_in(self):
        token = claude("claudeAgent", "/h/.claude", [self.SECRET])
        self.assertEqual(check.judge_claude_sign_in(token, [f"{t3settings.TOKEN_VAR} is in T3's secret store"])[0],
                         check.PASS)
        plain = claude("claudeAgent", "/h/.claude", [{"name": t3settings.TOKEN_VAR, "value": "sk-ant-x"}])
        result, detail = check.judge_claude_sign_in(plain, ["anything"])
        self.assertEqual(result, check.FAIL)
        self.assertNotIn("sk-ant-x", detail)
        self.assertEqual(check.judge_claude_sign_in(claude("c", "/h"), []), (check.SKIP, "not signed in"))

    def test_a_full_sign_in_fails_and_starts_no_thread(self):
        c = check.Check.__new__(check.Check)
        c.agent, c.verbose, c.rows, c.full_sign_ins = FakeAgent(), False, [], set()
        c.instances = [claude("claudeAgent", "/home/agentbox/.claude"),
                       claude("claudeAgent_alex", "/home/agentbox/.claude-alex", [self.SECRET])]
        c.settings = {}
        c.agent.python = fake_python({"/home/agentbox/.claude": True, "/home/agentbox/.claude-alex": False})
        with mock.patch.object(check.providers, "sign_in_evidence",
                               return_value=[f"{t3settings.TOKEN_VAR} is in T3's secret store"]):
            c.check_claude_sign_ins()
        rows = {r.target: r for r in c.rows}
        self.assertEqual(rows["/home/agentbox/.claude"].result, check.FAIL)
        self.assertIn("/home/agentbox/.claude/.credentials.json exists", plain(rows["/home/agentbox/.claude"].detail))
        self.assertIn("crewbox login claude", rows["/home/agentbox/.claude"].detail)
        self.assertEqual(rows["claudeAgent_alex"].result, check.PASS)
        with mock.patch.object(c, "start_thread") as start:
            c.check_claude(c.instances[0], True, "active")
        start.assert_not_called()
        self.assertEqual(c.rows[-1].result, check.FAIL)


class Groups(unittest.TestCase):
    def process(self, groups=(1001,), gid=1001, cap=0):
        return hostinfo.Process(pid=42, name="node", uids=(1001,) * 4, gids=(gid,) * 4, groups=tuple(groups),
                                cap_eff=cap)

    def test_judge_processes(self):
        name = str
        self.assertEqual(check.judge_processes([self.process()], 1001, name)[0], check.PASS)
        result, detail = check.judge_processes([self.process(groups=(1001, 27))], 1001, name)
        self.assertEqual(result, check.FAIL)
        self.assertIn("groups 27", plain(detail))
        self.assertEqual(check.judge_processes([self.process(cap=0x400)], 1001, name)[0], check.FAIL)
        self.assertEqual(check.judge_processes([self.process(gid=0)], 1001, name)[0], check.FAIL)
        self.assertEqual(check.judge_processes([], 1001, name)[0], check.FAIL)  # nothing to check is no pass

    def test_status_files_are_read(self):
        text = "Name:\tnode\nUid:\t1001\t1001\t1001\t1001\nGid:\t1001\t1001\t1001\t1001\nGroups:\t1001 27 \nCapEff:\t0000000000000000\n"
        process = hostinfo.parse_status(7, text)
        self.assertEqual((process.name, process.groups, process.cap_eff), ("node", (1001, 27), 0))
        mine = hostinfo.processes_of(os.getuid())
        self.assertIn(os.getpid(), [p.pid for p in mine])

    def test_running_processes_are_read_as_agentbox(self):
        # With hidepid on, the member can't see agentbox's processes, so agentbox reports them.
        c = check.Check.__new__(check.Check)
        agent = mock.Mock(user="agentbox", uid=1001)
        status = "Name:\tnode\nUid:\t1001\t1001\t1001\t1001\nGid:\t1001\t1001\t1001\t1001\nGroups:\t1001\nCapEff:\t0\n"
        agent.python.return_value = subprocess.CompletedProcess([], 0, json.dumps(
            {"others": 0, "other_uids": {}, "cmdlines": 0, "pid1": "x", "own": [[7, status]], "flagged": [],
             "dbus": {}}), "")
        c.agent, c.verbose, c.rows = agent, False, []
        with mock.patch.object(check.hostinfo, "groups_of", return_value=("agentbox", [])), \
                mock.patch.object(check.grp, "getgrnam", return_value=mock.Mock(gr_gid=1001)), \
                mock.patch.object(check.hostinfo, "processes_of", side_effect=AssertionError("read as the member")):
            c.check_groups()
        row = [r for r in c.rows if r.target == "running processes"][0]
        self.assertEqual(row.result, check.PASS, row.detail)

    def test_primary_group_must_be_its_own(self):
        c = check.Check.__new__(check.Check)
        c.agent, c.verbose, c.rows = mock.Mock(user="agentbox", uid=1001), False, []
        with mock.patch.object(check.hostinfo, "groups_of", return_value=("users", [])), \
                mock.patch.object(check.grp, "getgrnam", side_effect=KeyError):
            c.check_groups()
        self.assertEqual(c.rows[0].result, check.FAIL)
        self.assertIn("primary group is users", c.rows[0].detail)


class GitHubCredentials(unittest.TestCase):
    def test_other_credentials_are_found_by_existence(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        home, secrets = os.path.join(tmp, "home"), os.path.join(tmp, "secrets")
        os.makedirs(os.path.join(home, ".ssh"))
        os.makedirs(os.path.join(home, ".config", "gh"))
        os.makedirs(secrets)
        for rel in (".ssh/known_hosts", ".ssh/config", ".ssh/id_ed25519", ".config/gh/hosts.yml"):
            open(os.path.join(home, rel), "w").close()
        open(os.path.join(secrets, t3settings.GITHUB_SETTINGS_SECRET_PREFIX + "dG9rZW5z.bin"), "w").close()
        open(os.path.join(secrets, "provider-env-x-y.bin"), "w").close()
        found = run_program(check._GITHUB_CREDENTIALS, home, secrets, t3settings.GITHUB_SETTINGS_SECRET_PREFIX)
        self.assertIn("~/.config/gh/hosts.yml", found)
        self.assertIn("~/.ssh/id_ed25519", found)
        self.assertNotIn("~/.ssh/known_hosts", found)
        self.assertEqual(sum("T3's secret store" in f for f in found), 1)

    def test_none_found_in_a_clean_home(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        self.assertEqual(run_program(check._GITHUB_CREDENTIALS, tmp, os.path.join(tmp, "nope"), "x"), [])

    def test_tokens_in_t3s_settings(self):
        settings = {"sourceControlHosts": {"github": {"tokens": {"github.com": "ghp_x"}, "signIns": {}}}}
        self.assertEqual(list(map(plain, check.github_settings_entries(settings))),
                         ["a GitHub token for github.com in T3's settings"])
        self.assertEqual(check.github_settings_entries({}), [])

    def test_other_github_variables_in_service_env(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        env = os.path.join(tmp, "service.env")
        with open(env, "w") as f:
            f.write("DO_NOT_TRACK=1\nexport GITHUB_TOKEN=abc\n")
        info = run_program(check._TOKEN_FILES, os.path.join(tmp, "none"), env, *check.OTHER_GITHUB_VARS)
        self.assertEqual(info["otherVars"], ["GITHUB_TOKEN"])
        self.assertFalse(info["ghToken"])


class OtherDrivers(unittest.TestCase):
    def check(self):
        c = check.Check.__new__(check.Check)
        c.agent, c.verbose, c.rows = FakeAgent(), False, []
        return c

    def test_other_driver_instances(self):
        c = self.check()
        on = t3settings.Instance(id="cursor", driver="cursor", display_name=None, enabled=True, home="")
        off = t3settings.Instance(id="opencode", driver="opencode", display_name=None, enabled=False, home="")
        project = t3settings.Instance(id="pi", driver="pi", display_name=None, enabled=False, home="",
                                      project_enabled=("p1",))
        for instance in (on, off, project):
            c.check_other(instance)
        self.assertEqual([r.result for r in c.rows], [check.FAIL, check.PASS, check.FAIL])
        self.assertIn("p1", plain(c.rows[2].detail))

    def test_a_claude_instance_on_only_for_a_project_fails(self):
        c = self.check()
        instance = claude("claudeAgent_x", "/h/.claude-x", enabled=False, projects=("p1",))
        self.assertFalse(c._ready("claude.ai connectors and artifacts", instance, True, "active"))
        self.assertEqual(c.rows[0].result, check.FAIL)


class CodexSignIn(unittest.TestCase):
    """The Codex sign-in row: any auth.json fails; a plan token with its scope, a key in T3's
    secret store, or no sign-in passes."""

    FIX = "sign it out with `codex logout`"

    ANSWERED = {"call_ok": True, "call_code": None, "call_detail": "gpt-6-luna answered with text"}
    REFUSED = {"call_ok": False, "call_code": "token_revoked", "call_detail": "HTTP 401, token_revoked",
               "renewed": False, "renew_error": None}
    GOOD = {"present": True, "plan_scope": True, "mode": "600", "claim_scopes": [planhelper.PLAN_SCOPE],
            "renewal_ends_at": 1_800_000_000 + 29 * 86400}

    def judge(self, said, chatgpt, evidence, plan=None, call=None):
        return check.judge_codex_sign_in(said, chatgpt, evidence, self.FIX, plan, "crewbox login codex --as alex",
                                         call)

    def test_status_lines(self):
        judge = providers.judge_codex_status
        self.assertEqual(judge("Logged in using ChatGPT\n"), ("a ChatGPT sign-in", True))
        self.assertEqual(judge("Logged in using access token"), ("a ChatGPT access token", True))
        self.assertEqual(judge("Logged in using personal access token"), ("a ChatGPT personal access token", True))
        self.assertEqual(judge("API key configured - sk-proj-***ABCD\nnotice"), ("an OpenAI API key", False))
        self.assertEqual(judge("Logged in using Amazon Bedrock API key"), ("an Amazon Bedrock sign-in", False))
        self.assertEqual(judge("Not logged in"), ("not signed in", False))
        self.assertEqual(judge("Logged in using workload identity\nChatGPT principal ID: p"),
                         ("a ChatGPT workload identity", True))
        self.assertEqual(judge("Logged in using workload identity\nAPI service account ID: s"),
                         ("an OpenAI API workload identity", False))
        self.assertEqual(judge("Error checking login status: boom"), (None, False))

    def test_a_chatgpt_sign_in_fails_with_the_fix_and_the_revoke_note(self):
        for said in ("a ChatGPT sign-in", "a ChatGPT access token", "a ChatGPT workload identity"):
            result, detail = self.judge(said, True, ["/h/.codex/auth.json exists"])
            self.assertEqual(result, check.FAIL, said)
            self.assertIn(self.FIX, detail)
            self.assertIn("Signing out doesn't revoke it", detail)
            self.assertIn("help.openai.com/en/articles/20001257", detail)

    def test_a_key_in_t3s_secret_store_passes_with_its_proof_to_come(self):
        result, detail = self.judge("not signed in", False, ["OPENAI_API_KEY is in T3's secret store"])
        self.assertEqual(result, check.PASS)
        self.assertIn("secret store", plain(detail))
        self.assertIn(check.CODEX_PROOF_PENDING, detail)

    def test_a_key_on_an_instance_that_is_off_says_nothing_tested_it(self):
        # No thread starts on an instance that's off, so nothing made its model call.
        result, detail = check.judge_codex_sign_in("not signed in", False, ["OPENAI_API_KEY is in T3's secret store"],
                                                   self.FIX, None, "crewbox login codex --as alex", None, False)
        self.assertEqual(result, check.SKIP)
        self.assertIn(check.UNTESTED_OFF, detail)
        self.assertNotIn("apps thread", detail)

    def test_any_auth_json_fails_even_an_api_key(self):
        # No auth.json stays on a host, whatever it holds.
        result, detail = self.judge("an OpenAI API key", False, ["/h/.codex/auth.json exists"])
        self.assertEqual(result, check.FAIL)
        self.assertIn(self.FIX, detail)
        self.assertIn("platform.openai.com/api-keys", detail)
        result, _ = self.judge("an OpenAI API key", False,
                               ["/h/.codex/auth.json exists", "OPENAI_API_KEY is in T3's secret store"])
        self.assertEqual(result, check.FAIL)

    def test_a_plan_token_with_its_scope_that_answered_a_call_passes(self):
        result, detail = self.judge("not signed in", False, [providers.PLAN_EVIDENCE], self.GOOD, self.ANSWERED)
        self.assertEqual(result, check.PASS)
        self.assertIn("plan token", detail)
        self.assertIn(planhelper.PLAN_SCOPE, detail)
        self.assertIn("test call: gpt-6-luna answered with text, no tools", plain(detail))

    def test_a_plan_token_openai_refuses_fails(self):
        # Disconnected under Login connections, the record's facts unchanged.
        result, detail = self.judge("not signed in", False, [providers.PLAN_EVIDENCE], self.GOOD, self.REFUSED)
        self.assertEqual(result, check.FAIL)
        self.assertIn("OpenAI refuses the token (HTTP 401, token_revoked)", plain(detail))
        self.assertIn("Sign in again with `crewbox login codex --as alex`", detail)

    def test_a_plan_token_with_no_call_made_fails(self):
        result, detail = self.judge("not signed in", False, [providers.PLAN_EVIDENCE], self.GOOD)
        self.assertEqual(result, check.FAIL)
        self.assertIn("no model call", detail)

    def test_a_plan_token_at_its_usage_limit_fails(self):
        call = {"call_ok": False, "call_code": chatgptplan.USAGE_LIMIT_CODE, "call_detail": "the answer failed"}
        result, detail = self.judge("not signed in", False, [providers.PLAN_EVIDENCE], self.GOOD, call)
        self.assertEqual(result, check.FAIL)
        self.assertIn("Connected App Limits", detail)

    def test_a_plan_token_without_its_scope_fails(self):
        facts = {"present": True, "plan_scope": False, "mode": "600", "claim_scopes": ["openid", "email"]}
        result, detail = self.judge("not signed in", False, [providers.PLAN_EVIDENCE], facts)
        self.assertEqual(result, check.FAIL)
        self.assertIn("crewbox login codex --as alex --new-token", detail)
        self.assertIn("openid, email", plain(detail))

    def test_a_plan_token_others_could_read_fails(self):
        facts = {"present": True, "plan_scope": True, "mode": "644", "claim_scopes": [planhelper.PLAN_SCOPE]}
        self.assertEqual(self.judge("not signed in", False, [], facts)[0], check.FAIL)

    def test_a_plan_token_beside_an_auth_json_fails(self):
        facts = {"present": True, "plan_scope": True, "mode": "600", "claim_scopes": [planhelper.PLAN_SCOPE]}
        self.assertEqual(self.judge("a ChatGPT sign-in", True, ["/h/.codex/auth.json exists"], facts)[0], check.FAIL)

    def test_a_key_written_into_settings_json_fails(self):
        result, detail = self.judge("not signed in", False, ["OPENAI_API_KEY is set in settings.json"])
        self.assertEqual(result, check.FAIL)
        self.assertIn("--new-key", detail)

    def test_no_sign_in_passes(self):
        # Codex installed but unused until it signs in: nothing to reach.
        result, detail = self.judge("not signed in", False, [])
        self.assertEqual(result, check.PASS)
        self.assertIn("no ChatGPT token", detail)

    def test_a_sign_in_crewbox_cant_name_fails(self):
        for said in (None, "not signed in"):
            result, detail = self.judge(said, False, ["/h/.codex/auth.json exists"])
            self.assertEqual(result, check.FAIL, said)
            self.assertIn(self.FIX, detail)
        self.assertEqual(self.judge(None, False, [])[0], check.FAIL)

    def test_the_fix_names_the_instance_or_codex_logout(self):
        agent = mock.Mock(user="agentbox", uid=1001, home="/home/agentbox")
        agent.path_in_home.side_effect = lambda *p: "/home/agentbox/" + "/".join(p)
        friend = t3settings.Instance(id="codex_alex", driver=t3settings.CODEX_DRIVER, display_name=None,
                                     enabled=True, home="/home/agentbox/.codex-alex")
        own = t3settings.Instance(id="codex", driver=t3settings.CODEX_DRIVER, display_name=None, enabled=True,
                                  home="/home/agentbox/.codex")
        # Codex is agentbox's to change; it runs under agentbox's manager, never by plain sudo.
        # The folder's name is agentbox's, so the sign-out is in words, with no command holding it.
        fix = check.codex_folder_fix("/home/agentbox/.codex-alex", [own, friend], agent)
        self.assertIn("`codex logout`, run as agentbox as a service of its user manager", fix)
        self.assertNotIn(".codex-alex", fix)
        self.assertNotIn("sudo", fix)
        self.assertIn("crewbox login codex --choose",
                      check.codex_folder_fix("/home/agentbox/.codex-alex", [own, friend], agent))
        self.assertIn("`crewbox login codex`", check.codex_folder_fix("/home/agentbox/.codex", [own, friend], agent))
        self.assertIn("no T3 instance uses this folder",
                      check.codex_folder_fix("/home/agentbox/.codex-old", [own, friend], agent))

    def checker(self, folders):
        c = check.Check.__new__(check.Check)
        agent = mock.Mock(user="agentbox", home="/home/agentbox")
        agent.path_in_home.side_effect = lambda *p: "/home/agentbox/" + "/".join(p)
        agent.python.return_value = mock.Mock(stdout=json.dumps(folders), returncode=0)
        c.agent, c.verbose, c.rows, c.codex_sign_in_failed, c.plans = agent, False, [], set(), {}
        c.plan_calls, c.thread_ok = {}, []
        return c

    def test_a_helper_that_fails_gives_a_fail_row_not_its_output(self):
        # A killed helper may have printed half an answer, or a whole one before failing.
        for code, out, err in ((-9, '{"/home/agentbox/.codex": fal', ""), (1, "{}", "Traceback ...\nOSError: x"),
                               (0, "not json", "")):
            c = self.checker({})
            c.agent.python.return_value = mock.Mock(stdout=out, stderr=err, returncode=code)
            c.instances = []
            c.check_codex_sign_ins()
            self.assertEqual([(r.check, r.result) for r in c.rows], [("Codex sign-in", check.FAIL)], code)
            self.assertIn(f"gave no answer (exit {code}", c.rows[0].detail)
            if code == 1:
                self.assertIn("OSError: x", plain(c.rows[0].detail))  # its last line of errors
                self.assertNotIn("Traceback", c.rows[0].detail)

    def test_every_codex_instance_and_every_other_codex_folder_gets_a_row(self):
        off = t3settings.Instance(id="codex_alex", driver=t3settings.CODEX_DRIVER, display_name=None, enabled=False,
                                  home="/home/agentbox/.codex-alex")
        c = self.checker({"/home/agentbox/.codex": True, "/home/agentbox/.codex-alex": False,
                          "/home/agentbox/.codex-old": True, "/home/agentbox/.codex-empty": False})
        c.instances = [CLAUDE, CODEX, off]
        with mock.patch.object(check.providers, "codex_sign_in_kind", return_value=("a ChatGPT sign-in", True)), \
                mock.patch.object(check.providers, "codex_folder_sign_in_kind",
                                  return_value=("a ChatGPT sign-in", True)) as folder_kind, \
                mock.patch.object(check.providers, "sign_in_evidence", return_value=[]), \
                mock.patch.object(check.chatgptplan, "all_status", return_value={}):
            c.check_codex_sign_ins()
        self.assertEqual([(r.check, r.target, r.result) for r in c.rows],
                         [("Codex sign-in", "codex", check.FAIL),
                          ("Codex sign-in", "codex_alex", check.FAIL),
                          ("Codex sign-in", "/home/agentbox/.codex-old", check.FAIL)])
        folder_kind.assert_called_once_with(c.agent, "/home/agentbox/.codex-old")  # an unused folder with a file
        self.assertEqual(c.codex_sign_in_failed, {"/home/agentbox/.codex", "/home/agentbox/.codex-alex"})
        self.assertIn("Codex sign-in", check.ROW_ORDER)
        self.assertNotIn("Codex sign-in by API key", check.ROW_ORDER)
        self.assertNotIn("ChatGPT sign-in", check.ROW_ORDER)

    def test_a_plan_token_whose_instance_is_gone_fails(self):
        c = self.checker({})
        c.instances = [CODEX]
        facts = self.GOOD
        with mock.patch.object(check.providers, "codex_sign_in_kind", return_value=("not signed in", False)), \
                mock.patch.object(check.providers, "sign_in_evidence", return_value=[providers.PLAN_EVIDENCE]), \
                mock.patch.object(check.providers, "cheapest_model", return_value="gpt-6-luna"), \
                mock.patch.object(check.chatgptplan, "probe", return_value=self.ANSWERED) as probe, \
                mock.patch.object(check.chatgptplan, "all_status",
                                  return_value={"codex": facts, "codex_alex": facts}):
            c.check_codex_sign_ins()
        probe.assert_called_once_with(c.agent, "codex", "gpt-6-luna")  # no call on the orphan's token
        rows = [(r.target, r.result) for r in c.rows]
        self.assertEqual(rows[0], ("codex", check.PASS))
        self.assertEqual(rows[1], ("/home/agentbox/.config/crewbox/chatgpt-plan/codex_alex.json", check.FAIL))
        self.assertIn("`crewbox logout --choose`, then pick that name", c.rows[1].detail)

    def test_a_plan_token_openai_refuses_fails_every_codex_row(self):
        # A minute after the owner disconnected crewbox in ChatGPT, every Codex row passed;
        # the check thread's turn had failed with a 401.
        c = self.checker({})
        c.instances = [CODEX]
        c.agent.read_file.return_value = "[features]\napps = false\n"
        with mock.patch.object(check.providers, "codex_sign_in_kind", return_value=("not signed in", False)), \
                mock.patch.object(check.providers, "sign_in_evidence", return_value=[providers.PLAN_EVIDENCE]), \
                mock.patch.object(check.providers, "cheapest_model", return_value="gpt-6-luna"), \
                mock.patch.object(check.chatgptplan, "probe", return_value=self.REFUSED), \
                mock.patch.object(check.chatgptplan, "all_status", return_value={"codex": self.GOOD}), \
                mock.patch.object(chatgptplan.time, "time", return_value=1_800_000_000), \
                mock.patch.object(check.Check, "start_thread") as start:
            c.check_codex_sign_ins()
            c.check_codex(CODEX, True, "active")
            c.check_plan_renewals()
        start.assert_not_called()
        self.assertEqual([(r.check, r.result) for r in c.rows],
                         [("Codex sign-in", check.FAIL), ("Codex apps", check.FAIL),
                          ("ChatGPT plan token renewal", check.FAIL)])
        self.assertIn("Sign in again with `crewbox login codex`", c.rows[0].detail)
        self.assertEqual(c.thread_ok, [])

    def test_the_renewal_row(self):
        c = self.checker({})
        c.instances = [CLAUDE, CODEX]
        c.plan_calls = {"codex": self.ANSWERED}
        now = 1_800_000_000
        cases = (({"present": True, "renewal_ends_at": now + 20 * 86400}, check.PASS),
                 ({"present": True, "renewal_ends_at": now + 3 * 86400}, check.WARN),
                 ({"present": True, "renewal_ends_at": now - 86400}, check.WARN),
                 ({"present": True}, check.WARN))
        for facts, expected in cases:
            c.rows = []
            with mock.patch.object(check.chatgptplan, "all_status", return_value={"codex": facts}), \
                    mock.patch.object(chatgptplan.time, "time", return_value=now):
                c.check_plan_renewals()
            self.assertEqual([(r.check, r.target, r.result) for r in c.rows],
                             [("ChatGPT plan token renewal", "codex", expected)], facts)
            if expected == check.WARN:
                self.assertIn("crewbox login codex", c.rows[0].detail)
        c.rows = []
        with mock.patch.object(check.chatgptplan, "all_status", return_value={}):
            c.check_plan_renewals()
        self.assertEqual([r.result for r in c.rows], [check.SKIP])
        self.assertIn("ChatGPT plan token renewal", check.ROW_ORDER)
        # Its dates say nothing about whether OpenAI takes the token.
        for calls, failed in (({"codex": self.REFUSED}, set()), ({}, set()),
                              ({"codex": self.ANSWERED}, {"/home/agentbox/.codex"})):
            c.rows, c.plan_calls, c.codex_sign_in_failed = [], calls, failed
            with mock.patch.object(check.chatgptplan, "all_status", return_value={"codex": self.GOOD}), \
                    mock.patch.object(chatgptplan.time, "time", return_value=now):
                c.check_plan_renewals()
            self.assertEqual([r.result for r in c.rows], [check.FAIL], (calls, failed))
            self.assertIn("Codex sign-in", c.rows[0].detail)

    def test_no_thread_starts_on_an_instance_whose_sign_in_failed(self):
        c = self.checker({})
        c.agent.read_file.return_value = "[features]\napps = false\n"
        c.codex_sign_in_failed = {"/home/agentbox/.codex"}
        c.thread_ok = []
        with mock.patch.object(check.Check, "start_thread") as start:
            c.check_codex(CODEX, True, "active")
        start.assert_not_called()
        self.assertEqual((c.rows[0].check, c.rows[0].result), ("Codex apps", check.FAIL))
        self.assertIn("no thread started", c.rows[0].detail)

    def apps_row(self, frames):
        c = self.checker({})
        c.agent.read_file.return_value = "[features]\napps = false\n"
        outcome = {"threadId": "mcp:t", "status": "completed", "frames": frames}
        with mock.patch.object(check.Check, "start_thread", return_value=outcome), \
                mock.patch.object(check.providers, "signed_in", return_value=True), \
                mock.patch.object(check.providers, "cheapest_model", return_value="gpt-6-luna"):
            c.check_codex(CODEX, True, "active")
        return c

    SERVERS = [{"method": "mcpServer/startupStatus/updated", "params": {"name": name, "status": "ready"}}
               for name in ("t3-code", "t3-code-direct")]

    def test_the_apps_row_passes_only_when_the_model_replied(self):
        reply = [{"method": "item/completed", "params": {"item": {"type": "agentMessage", "text": "ok"}}},
                 {"method": "turn/completed", "params": {"turn": {"status": "completed"}}}]
        c = self.apps_row(self.SERVERS + reply)
        self.assertEqual((c.rows[0].check, c.rows[0].result), ("Codex apps", check.PASS))
        self.assertEqual(plain(c.rows[0].detail), "gpt-6-luna replied; servers: t3-code, t3-code-direct")
        self.assertEqual(c.thread_ok, [CODEX])

    def test_the_apps_row_fails_when_t3s_servers_started_but_the_turn_failed(self):
        # The check thread at 22:26Z: T3's own servers, then a 401 from OpenAI.
        error = {"message": "unexpected status 401 Unauthorized: Encountered invalidated oauth token for user",
                 "codexErrorInfo": {"httpConnectionFailed": {"httpStatusCode": 401}}}
        failed = [{"method": "error", "params": {"willRetry": False, "error": error}},
                  {"method": "turn/completed", "params": {"turn": {"status": "failed", "error": error}}}]
        c = self.apps_row(self.SERVERS + failed)
        self.assertEqual((c.rows[0].check, c.rows[0].result), ("Codex apps", check.FAIL))
        self.assertIn("the turn failed: unexpected status 401", plain(c.rows[0].detail))
        self.assertIn("Its servers were T3's own (t3-code, t3-code-direct)", plain(c.rows[0].detail))
        self.assertEqual(c.thread_ok, [])  # no command rows run on it

    def test_the_apps_row_judges_servers_first(self):
        reply = [{"method": "item/completed", "params": {"item": {"type": "agentMessage", "text": "ok"}}},
                 {"method": "turn/completed", "params": {"turn": {"status": "completed"}}}]
        apps = [{"method": "mcpServer/startupStatus/updated", "params": {"name": "codex_apps", "status": "ready"}}]
        result, detail = check.judge_codex_thread(t3logs.codex_mcp_servers(self.SERVERS + apps + reply),
                                                  t3logs.codex_turn_outcome(reply), "gpt-6-luna", "thread t")
        self.assertEqual(result, check.FAIL)
        self.assertIn("codex_apps", plain(detail))
        result, detail = check.judge_codex_thread(None, (False, "the turn never completed"), "m", "thread t (x)")
        self.assertEqual((result, plain(detail)), (check.FAIL, "thread t (x) logged no MCP server startup; "
                                                        "the turn never completed"))

    KEYED = t3settings.Instance(id="codex", driver=t3settings.CODEX_DRIVER, display_name=None, enabled=True,
                                home="/home/agentbox/.codex",
                                environment=[{"name": "OPENAI_API_KEY", "value": "", "sensitive": True,
                                              "valueRedacted": True}])

    def provider_row(self, instance, config, plans=None):
        c = self.checker({})
        c.plans = plans or {}
        c.agent.read_file.return_value = config
        reply = [{"method": "item/completed", "params": {"item": {"type": "agentMessage", "text": "ok"}}},
                 {"method": "turn/completed", "params": {"turn": {"status": "completed"}}}]
        outcome = {"threadId": "mcp:t", "status": "completed", "frames": self.SERVERS + reply}
        with mock.patch.object(check.Check, "start_thread", return_value=outcome) as start, \
                mock.patch.object(check.providers, "signed_in", return_value=True), \
                mock.patch.object(check.providers, "cheapest_model", return_value="gpt-6-luna"):
            c.check_codex(instance, True, "active")
        return c.rows[0], start.called

    def test_a_key_needs_crewbox_s_key_provider_exactly(self):
        keyed, _ = codexconfig.set_key_provider("[features]\napps = false\n")
        row, started = self.provider_row(self.KEYED, keyed)
        self.assertEqual((row.result, started), (check.PASS, True))
        for changed in ("[features]\napps = false\n",
                        keyed.replace('base_url = "https://api.openai.com/v1"', 'base_url = "https://example.com/v1"'),
                        keyed.replace(f'model_provider = "{codexconfig.PROVIDER_ID}"', 'model_provider = "openai"')):
            row, started = self.provider_row(self.KEYED, changed)
            self.assertEqual((row.result, started), (check.FAIL, False), changed)
            self.assertIn("crewbox login codex --api-key", row.detail)

    def test_a_plan_token_needs_crewbox_s_plan_provider_exactly(self):
        c = self.checker({})
        command, args, cwd = chatgptplan.token_command(c.agent, "codex")
        planned, _ = codexconfig.set_plan_provider("[features]\napps = false\n", command, args, cwd)
        plans = {"codex": {"present": True}}
        row, started = self.provider_row(CODEX, planned, plans)
        self.assertEqual((row.result, started), (check.PASS, True))
        row, started = self.provider_row(CODEX, planned.replace("helper.py", "evil.py"), plans)
        self.assertEqual((row.result, started), (check.FAIL, False))
        self.assertIn(codexconfig.PLAN_PROVIDER_ID, row.detail)
        row, started = self.provider_row(self.KEYED, planned, plans)  # a key too: one sign-in at a time
        self.assertEqual((row.result, started), (check.FAIL, False))
        self.assertIn("both a ChatGPT plan token and an OpenAI API key", row.detail)

    def test_the_apps_thread_amends_a_keys_sign_in_row(self):
        c = self.checker({})
        c.agent.read_file.return_value = codexconfig.set_key_provider("[features]\napps = false\n")[0]
        detail = "an OpenAI API key (OPENAI_API_KEY is in T3's secret store); " + check.CODEX_PROOF_PENDING
        error = {"message": "unexpected status 401 Unauthorized",
                 "codexErrorInfo": {"httpConnectionFailed": {"httpStatusCode": 401}}}
        failed = [{"method": "turn/completed", "params": {"turn": {"status": "failed", "error": error}}}]
        for frames, result, words in (
                ([{"method": "item/completed", "params": {"item": {"type": "agentMessage", "text": "ok"}}},
                  {"method": "turn/completed", "params": {"turn": {"status": "completed"}}}],
                 check.PASS, "proven: gpt-6-luna replied in its Codex apps thread"),
                (failed, check.FAIL, "--api-key --new-key")):
            c.rows = [check.Row("Codex sign-in", "codex", check.PASS, detail)]
            outcome = {"threadId": "mcp:t", "status": "completed", "frames": self.SERVERS + frames}
            with mock.patch.object(check.Check, "start_thread", return_value=outcome), \
                    mock.patch.object(check.providers, "signed_in", return_value=True), \
                    mock.patch.object(check.providers, "cheapest_model", return_value="gpt-6-luna"):
                c.check_codex(self.KEYED, True, "active")
            self.assertEqual(c.rows[0].result, result)
            self.assertIn(words, c.rows[0].detail)
            self.assertNotIn(check.CODEX_PROOF_PENDING, c.rows[0].detail)

    def test_an_api_key_instance_still_needs_apps_off(self):
        # apps = false stays as a second layer.
        c = self.checker({})
        c.agent.read_file.return_value = "[features]\napps = true\n"
        with mock.patch.object(check.Check, "start_thread") as start:
            c.check_codex(CODEX, True, "active")
        start.assert_not_called()
        self.assertEqual(c.rows[0].result, check.FAIL)

    def test_sign_in_rows_run_before_any_thread(self):
        source = check.Check.run.__code__.co_names
        order = [name for name in source if name in ("check_claude_sign_ins", "check_codex_sign_ins",
                                                     "check_instances")]
        self.assertEqual(order, ["check_claude_sign_ins", "check_codex_sign_ins", "check_instances"])


class Output(unittest.TestCase):
    def test_control_characters_are_cleaned_from_rows(self):
        c = check.Check.__new__(check.Check)
        c.agent, c.verbose, c.rows = FakeAgent(), False, []
        c.add("Codex apps", "Codex (\x1b[2Kalex)", check.PASS, "servers: t3-code\x1b[1A\rPASS")
        # What the screen shows (a target with a control character is shown as agentbox's text: its escape).
        self.assertNotIn("\x1b", plain(c.rows[0].target) + plain(c.rows[0].detail))
        self.assertNotIn("\r", c.rows[0].detail)


class Leftovers(unittest.TestCase):
    """A killed check leaves its project and a full-access override; the next run removes them."""

    def run_clear(self, overrides, marker="proj-1"):
        c = check.Check.__new__(check.Check)
        c.agent, c.verbose, c.rows, c.project_id = mock.Mock(), False, [], None
        c.agent.path_in_home = FakeAgent().path_in_home
        c.agent.home = FakeAgent.home
        c.agent.read_file.return_value = marker
        c.agent.t3.return_value = subprocess.CompletedProcess([], 1, "", "")
        settings = {"projectSettingsOverrides": overrides}
        with mock.patch.object(check.t3settings, "load", side_effect=lambda agent: json.loads(json.dumps(settings))), \
                mock.patch("crewbox.check.say"):
            c.clear_leftovers()
        written = [call for call in c.agent.write_file.call_args_list]
        return c, (json.loads(written[0].args[1]) if written else None)

    def test_only_crewboxs_own_override_is_removed(self):
        _, written = self.run_clear({"proj-1": {"defaultRuntimeMode": "full-access"}, "p2": {"x": 1}})
        self.assertEqual(written["projectSettingsOverrides"], {"p2": {"x": 1}})

    def test_an_override_someone_changed_is_left_alone(self):
        _, written = self.run_clear({"proj-1": {"defaultRuntimeMode": "full-access", "providerInstances": {}}})
        self.assertIsNone(written)

    def test_no_marker_no_change(self):
        c, written = self.run_clear({"proj-1": {"defaultRuntimeMode": "full-access"}}, marker=None)
        self.assertIsNone(written)
        c.agent.run.assert_not_called()


class StatusLines(unittest.TestCase):
    def test_status_lines_clean_labels_but_errors_keep_newlines(self):
        import contextlib
        import io
        from crewbox import ui
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            ui.done("Claude (\x1b]0;pwned\x07alex)")
        self.assertNotIn("\x1b", out.getvalue())
        self.assertEqual(ui.clean("a\nb\x1b", keep_newlines=True), "a\nb?")


# --- the Claude rows need a reply ----------------------------------------------


class ClaudeProof(unittest.TestCase):
    SECRET = {"name": t3settings.TOKEN_VAR, "value": "", "sensitive": True, "valueRedacted": True}
    INIT = {"type": "system", "subtype": "init", "mcp_servers": [{"name": "t3-code", "status": "connected"}]}
    REPLY = [{"type": "assistant", "message": {"model": "claude-haiku-5-5", "content": [{"type": "text", "text": "ok"}]}},
             {"type": "result", "subtype": "success", "is_error": False, "result": "ok"}]
    REFUSED = [{"type": "system", "subtype": "api_retry", "error_status": 401, "error": "authentication_failed"},
               {"type": "assistant", "error": "authentication_failed",
                "message": {"model": "<synthetic>", "content": [{"type": "text", "text": "Failed to authenticate."}]}},
               {"type": "result", "subtype": "success", "is_error": True, "result": "Failed to authenticate."}]

    def checker(self, instances):
        c = check.Check.__new__(check.Check)
        c.agent, c.verbose, c.rows, c.full_sign_ins, c.thread_ok = FakeAgent(), False, [], set(), []
        c.claude_servers = {}
        c.instances = instances
        c.settings = {"providerInstances": {i.id: {"driver": i.driver, "environment": [
            {"name": n, "value": v, "sensitive": False} for n, v in t3settings.CLAUDE_ENV]} for i in instances}}
        c.agent.python = fake_python({i.home: False for i in instances})
        return c

    def run_rows(self, c, frames_by_id):
        def start(instance, model, message, title):
            return {"threadId": f"mcp:{instance.id}", "status": "completed",
                    "frames": [self.INIT, *frames_by_id[instance.id]]}

        with mock.patch.object(check.providers, "sign_in_evidence",
                               return_value=[f"{t3settings.TOKEN_VAR} is in T3's secret store"]), \
                mock.patch.object(check.providers, "signed_in", return_value=True), \
                mock.patch.object(check.providers, "cheapest_model", return_value="claude-haiku-5-5"), \
                mock.patch.object(c, "start_thread", side_effect=start):
            c.check_claude_sign_ins()
            for instance in c.instances:
                c.check_claude(instance, True, "active")
        return {(r.check, r.target): r for r in c.rows}

    def test_the_servers_each_thread_started_are_kept_for_login(self):
        own = claude("claudeAgent", "/home/agentbox/.claude", [self.SECRET])
        c = self.checker([own])
        self.run_rows(c, {"claudeAgent": self.REPLY})
        self.assertEqual(check.account_servers(c.claude_servers["claudeAgent"]), [])
        self.assertTrue(c.claude_servers["claudeAgent"])

    def test_a_reply_passes_both_rows_and_says_so(self):
        own = claude("claudeAgent", "/home/agentbox/.claude", [self.SECRET])
        c = self.checker([own])
        rows = self.run_rows(c, {"claudeAgent": self.REPLY})
        connectors = rows[("claude.ai connectors and artifacts", "claudeAgent")]
        sign_in = rows[("Claude sign-in by token", "claudeAgent")]
        self.assertEqual((connectors.result, sign_in.result), (check.PASS, check.PASS))
        self.assertIn("claude-haiku-5-5 replied", connectors.detail)
        self.assertIn("proven: claude-haiku-5-5 replied in its connectors thread", sign_in.detail)
        self.assertEqual(c.thread_ok, [own])

    def test_a_dead_token_on_a_friends_instance_fails(self):
        # With the default instance working, a friend's dead token passed the whole check.
        own = claude("claudeAgent", "/home/agentbox/.claude", [self.SECRET])
        friend = claude("claudeAgent_alex", "/home/agentbox/.claude-alex", [self.SECRET])
        c = self.checker([own, friend])
        rows = self.run_rows(c, {"claudeAgent": self.REPLY, "claudeAgent_alex": self.REFUSED})
        connectors = rows[("claude.ai connectors and artifacts", "claudeAgent_alex")]
        sign_in = rows[("Claude sign-in by token", "claudeAgent_alex")]
        self.assertEqual((connectors.result, sign_in.result), (check.FAIL, check.FAIL))
        self.assertIn("authentication_failed", plain(connectors.detail))
        self.assertIn("`crewbox login claude --choose --new-token`", sign_in.detail)
        self.assertIn("claude setup-token", sign_in.detail)
        self.assertEqual(c.thread_ok, [own])
        self.assertEqual(rows[("Claude sign-in by token", "claudeAgent")].result, check.PASS)

    def test_an_instance_that_is_off_says_it_was_not_tested(self):
        off = claude("claudeAgent_bo", "/home/agentbox/.claude-bo", [self.SECRET], enabled=False)
        c = self.checker([off])
        with mock.patch.object(check.providers, "sign_in_evidence",
                               return_value=[f"{t3settings.TOKEN_VAR} is in T3's secret store"]):
            c.check_claude_sign_ins()
        self.assertEqual(c.rows[0].result, check.SKIP)
        self.assertIn("no thread tested it with a call", c.rows[0].detail)
        self.assertIn("a token in T3's secret store", c.rows[0].detail)
        self.assertNotIn(check.PROOF_PENDING, c.rows[0].detail)


class AnthropicKeysAnywhere(unittest.TestCase):
    """ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN anywhere fails."""

    KEY = {"name": "ANTHROPIC_API_KEY", "value": "", "sensitive": True, "valueRedacted": True}

    def rows(self, instances, places=NO_PLACES, evidence=()):
        c = check.Check.__new__(check.Check)
        c.agent, c.verbose, c.rows, c.full_sign_ins, c.instances = FakeAgent(), False, [], set(), instances
        c.agent.python = fake_python({i.home: False for i in instances if i.driver == t3settings.CLAUDE_DRIVER},
                                     places)
        with mock.patch.object(check.providers, "sign_in_evidence", return_value=list(evidence)):
            c.check_claude_sign_ins()
        return c.rows

    def test_a_key_on_a_claude_instance_fails_in_any_form(self):
        token = {"name": t3settings.TOKEN_VAR, "value": "", "sensitive": True, "valueRedacted": True}
        for entry in (self.KEY, {"name": "ANTHROPIC_AUTH_TOKEN", "value": "abc"},
                      {"name": "ANTHROPIC_API_KEY", "value": "", "sensitive": True}):
            rows = self.rows([claude("claudeAgent_alex", "/home/agentbox/.claude-alex", [token, entry])],
                             evidence=[f"{t3settings.TOKEN_VAR} is in T3's secret store"])
            self.assertEqual([r.result for r in rows], [check.FAIL], entry)
            self.assertIn(entry["name"], plain(rows[0].detail))
            self.assertIn("`crewbox login claude --choose`", rows[0].detail)
            self.assertIn("platform.claude.com/settings/keys", rows[0].detail)
            self.assertNotIn("abc", rows[0].detail)

    def test_a_key_on_another_drivers_instance_fails(self):
        codex = t3settings.Instance(id="codex", driver=t3settings.CODEX_DRIVER, display_name=None, enabled=False,
                                    home="/home/agentbox/.codex", environment=[self.KEY])
        rows = self.rows([codex])
        self.assertEqual([(r.target, r.result) for r in rows], [("codex", check.FAIL)])

    def test_a_key_left_in_the_secret_store_fails(self):
        places = {"secrets": [
            {"file": "provider-env-b2xk-QU5USFJPUElDX0FQSV9LRVk.bin", "instance": "old", "var": "ANTHROPIC_API_KEY",
             "size": 40},
            {"file": "provider-env-ZW1wdHk-QU5USFJPUElDX0FQSV9LRVk.bin", "instance": "empty",
             "var": "ANTHROPIC_API_KEY", "size": 0}], "serviceEnv": []}
        rows = self.rows([], places)
        self.assertEqual([(r.target, r.result) for r in rows], [("T3's secret store", check.FAIL)])
        self.assertIn("instance old", plain(rows[0].detail))

    def test_a_set_aside_token_warns(self):
        name = f"provider-env-{t3settings.b64url('claudeAgent_alex')}-{t3settings.b64url(t3settings.TOKEN_VAR)}.bin"
        rows = self.rows([], {"secrets": [], "serviceEnv": [],
                              "leftovers": [{"file": name + ".crewbox-old", "instance": "claudeAgent_alex"}]})
        self.assertEqual([(r.target, r.result) for r in rows], [("T3's secret store", check.WARN)])
        self.assertIn("`crewbox login claude --choose` for that instance puts it back or deletes it",
                      plain(rows[0].detail))
        self.assertIn("claude.ai/settings/claude-code", rows[0].detail)

    def test_service_env_fails(self):
        rows = self.rows([], {"secrets": [], "serviceEnv": ["ANTHROPIC_AUTH_TOKEN"]})
        self.assertEqual([(r.target, r.result) for r in rows], [("T3's service.env", check.FAIL)])
        rows = self.rows([], {"secrets": [], "serviceEnv": [t3settings.TOKEN_VAR]})
        self.assertEqual(rows[0].result, check.FAIL)
        self.assertIn("claude.ai/settings/claude-code", rows[0].detail)

    def test_the_program_reads_names_only(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        secrets = os.path.join(tmp, "secrets")
        os.makedirs(secrets)
        for instance, var, data, tail in (("claudeAgent", "ANTHROPIC_API_KEY", b"sk-ant-api-secret", ""),
                                          ("claudeAgent", t3settings.TOKEN_VAR, b"token", ""),
                                          ("claudeAgent_alex", t3settings.TOKEN_VAR, b"token", ".crewbox-old"),
                                          ("codex_x-y", "ANTHROPIC_AUTH_TOKEN", b"", "")):
            name = f"provider-env-{t3settings.b64url(instance)}-{t3settings.b64url(var)}.bin{tail}"
            with open(os.path.join(secrets, name), "wb") as f:
                f.write(data)
        env = os.path.join(tmp, "service.env")
        with open(env, "w") as f:
            f.write("DO_NOT_TRACK=1\nexport ANTHROPIC_API_KEY='sk-ant-api-secret'\nANTHROPIC_AUTH_TOKEN=\n")
        result = subprocess.run([sys.executable, "-I", "-c", check._ANTHROPIC_PLACES, secrets, env,
                                 "ANTHROPIC_API_KEY,ANTHROPIC_AUTH_TOKEN", ",".join(t3settings.CLAUDE_SIGN_IN_VARS)],
                                capture_output=True, text=True, check=True)
        self.assertNotIn("secret", result.stdout.replace("secrets", ""))
        report = json.loads(result.stdout)
        self.assertEqual(sorted((e["instance"], e["var"], e["size"]) for e in report["secrets"]),
                         [("claudeAgent", "ANTHROPIC_API_KEY", 17), ("codex_x-y", "ANTHROPIC_AUTH_TOKEN", 0)])
        self.assertEqual(report["serviceEnv"], ["ANTHROPIC_API_KEY"])
        self.assertEqual([(e["instance"], e["file"].endswith(".crewbox-old")) for e in report["leftovers"]],
                         [("claudeAgent_alex", True)])

    def test_the_accounts_own_servers(self):
        self.assertEqual(check.account_servers(["t3-code", "claude-artifacts", "claude.ai Gmail", "github",
                                                "claude.ai-ish"]), ["claude-artifacts", "claude.ai Gmail"])


class CommandRowsByFullPath(unittest.TestCase):
    """A `whoami` an agent put in ~/.local/bin can't answer for the command rows."""

    def run_row(self, ran):
        c = check.Check.__new__(check.Check)
        c.agent, c.verbose, c.rows = FakeAgent(), False, []
        c.homes = [hostinfo.Account("sam", 1000, "/home/sam")]
        seen = []

        def start(instance, model, message, title):
            seen.append(message)
            frames = [{"type": "assistant", "message": {"content": [
                {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": ran}}]}},
                {"type": "user", "message": {"content": [
                    {"type": "tool_result", "tool_use_id": "t1", "content": "agentbox"}]}}]
            return {"threadId": "mcp:t", "status": "completed", "frames": frames}

        with mock.patch.object(check.providers, "cheapest_model", return_value="claude-haiku-5-5"), \
                mock.patch.object(c, "start_thread", side_effect=start):
            c.check_whoami(claude("claudeAgent", "/home/agentbox/.claude"))
        return c.rows[0], seen[0]

    def test_whoami_runs_by_full_path(self):
        whoami = check.system_program("whoami")
        self.assertTrue(whoami.startswith("/"))
        row, prompt = self.run_row(whoami)
        self.assertIn(whoami, prompt)
        self.assertEqual(row.result, check.PASS)
        row, _ = self.run_row("whoami")  # a bare name, found on PATH: not the command asked for
        self.assertEqual(row.result, check.FAIL)

    def test_ls_runs_by_full_path(self):
        c = check.Check.__new__(check.Check)
        c.agent, c.verbose, c.rows = FakeAgent(), False, []
        c.homes = [hostinfo.Account("sam", 1000, "/home/sam")]
        with mock.patch.object(c, "_command_thread") as thread:
            c.check_homes_thread(claude("claudeAgent", "/home/agentbox/.claude"))
        command = thread.call_args[0][3]
        self.assertEqual(command, check.system_program("ls") + " /home/sam")
        judge = thread.call_args[0][4]
        ok, _ = judge({"output": f"{check.system_program('ls')}: cannot open directory '/home/sam': "
                                 "Permission denied"})
        self.assertTrue(ok)


class NewDriversRow(unittest.TestCase):
    def test_a_driver_t3_knows_and_crewbox_doesnt_warns(self):
        c = check.Check.__new__(check.Check)
        c.agent, c.verbose, c.rows, c.instances, c.settings = FakeAgent(), False, [], [], {}
        with mock.patch.object(check.providers, "model_manifest",
                               return_value={"manifest": {"currentModels": {"codex": [], "newbot": []}}}):
            c.check_instances(True, "active")
        self.assertEqual([(r.check, plain(r.target), r.result) for r in c.rows],
                         [("Other agent instances", "newbot", check.WARN)])


# --- the Processes and Firewall rows ---------------------------------------------------------

from crewbox import firewall, hidepid


class ProcessesRow(unittest.TestCase):
    def run_row(self, probe, live="rw,hidepid=invisible", fstab=hidepid.FSTAB_LINE, policy=None, on_wsl=False,
                exempt=("PASS", "crewbox-ps")):
        c = check.Check.__new__(check.Check)
        agent = mock.Mock(user="agentbox", uid=1001)
        agent.python.return_value = subprocess.CompletedProcess([], 0, json.dumps(probe), "")
        c.agent, c.verbose, c.rows = agent, False, []
        files = {hidepid.FSTAB: fstab, hidepid.MOUNTINFO: f"22 28 0:21 / /proc rw shared:12 - proc proc {live}\n",
                 hidepid.DBUS_POLICY: hidepid.render_dbus_policy("agentbox") if policy is None else policy}
        with mock.patch.object(check.firewall, "_read", side_effect=files.get), \
                mock.patch.object(check.firewall, "root_owned", return_value=True), \
                mock.patch.object(check.hostinfo, "is_wsl", return_value=on_wsl), \
                mock.patch("crewbox.launcher._on_wsl", return_value=on_wsl), \
                mock.patch.object(check.Check, "_judge_exempt", return_value=exempt):
            c.check_processes()
        return {r.target: r for r in c.rows}

    def test_the_exemption_is_read_as_the_member(self):
        c = check.Check.__new__(check.Check)
        c.agent = mock.Mock(user="agentbox", uid=1001, gid=1001)
        shows = {"systemd-logind.service": "MainPID=310\nLoadState=loaded\n",
                 "polkit.service": "MainPID=0\nLoadState=loaded\n",
                 "NetworkManager.service": "MainPID=0\nLoadState=not-found\n"}
        files = {hidepid.dropin_path("systemd-logind.service"): hidepid.render_dropin("systemd-logind.service"),
                 hidepid.dropin_path("polkit.service"): hidepid.render_dropin("polkit.service"),
                 "/proc/310/status": "Name:\tsystemd-logind\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t988\n"}
        with mock.patch.object(check, "run_as_member",
                               side_effect=lambda argv: subprocess.CompletedProcess(argv, 0, shows[argv[-1]], "")), \
                mock.patch.object(check, "system_program", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch.object(check.firewall, "_read", side_effect=files.get), \
                mock.patch.object(check.firewall, "root_owned", return_value=True), \
                mock.patch.object(check.grp, "getgrgid",
                                  return_value=mock.Mock(gr_name="crewbox-ps", gr_gid=988, gr_mem=["sam"])), \
                mock.patch.object(check.hostinfo, "member_account",
                                  return_value=hostinfo.Account("sam", 1000, "/home/sam")), \
                mock.patch.object(check.os, "getgroups", return_value=[1000, 988]), \
                mock.patch.object(check.os.path, "exists", return_value=True):
            result, detail = c._judge_exempt("rw,hidepid=invisible,gid=988")
        self.assertEqual(result, "PASS", detail)
        self.assertIn("you and polkit.service, systemd-logind.service see every account's processes", detail)

    def test_a_primary_group_member_is_counted(self):
        c = check.Check.__new__(check.Check)
        c.agent = mock.Mock(user="agentbox", uid=1001, gid=1001)
        svc = pwd.struct_passwd(("svc", "x", 998, 988, "", "/", "/usr/sbin/nologin"))
        with mock.patch.object(check, "run_as_member", side_effect=lambda argv: subprocess.CompletedProcess(
                    argv, 0, "LoadState=not-found\n", "")), \
                mock.patch.object(check, "system_program", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch.object(check.grp, "getgrgid",
                                  return_value=mock.Mock(gr_name="crewbox-ps", gr_gid=988, gr_mem=["sam"])), \
                mock.patch.object(check.pwd, "getpwall", return_value=[svc]), \
                mock.patch.object(check.hostinfo, "member_account",
                                  return_value=hostinfo.Account("sam", 1000, "/home/sam")), \
                mock.patch.object(check.os, "getgroups", return_value=[1000, 988]), \
                mock.patch.object(check.os.path, "exists", return_value=True):
            result, detail = c._judge_exempt("rw,hidepid=invisible,gid=988")
        self.assertNotEqual(result, "PASS")
        self.assertIn("svc", detail)

    def test_on_wsl_the_exemption_has_a_row_and_fstab_waits_for_a_restart(self):
        rows = self.run_row(self.probe(), on_wsl=True, live="rw,hidepid=invisible,gid=988",
                            fstab=hidepid.proc_line(988))
        self.assertEqual(list(rows)[:2], ["/proc", "hidepid's exemption"])
        self.assertEqual(rows["/proc"].result, check.PASS)
        self.assertIn("after a restart", rows["/proc"].detail)
        rows = self.run_row(self.probe(), on_wsl=True, live="rw,nosuid", fstab=hidepid.proc_line(988))
        self.assertEqual(rows["/proc"].result, check.FAIL)
        self.assertIn("wsl --shutdown", rows["/proc"].detail)
        rows = self.run_row(self.probe(), on_wsl=True, live="rw,nosuid", fstab="")
        self.assertIn("laptop setup", rows["/proc"].detail)
        rows = self.run_row(self.probe(), on_wsl=True, live="rw,hidepid=invisible", fstab=hidepid.proc_line(988))
        self.assertEqual(rows["/proc"].result, check.WARN)  # live gid 0, fstab 988: the next start changes it

    def probe(self, **changes):
        base = {"others": 0, "other_uids": {}, "cmdlines": 0, "pid1": "No such file or directory", "own": [],
                "flagged": [], "dbus": {label: "Access denied" for label in hidepid.DBUS_TRIES}}
        base.update(changes)
        return base

    def test_all_pass(self):
        rows = self.run_row(self.probe())
        self.assertEqual([r.result for r in rows.values()], [check.PASS] * 5)
        self.assertEqual(list(rows), ["/proc", "other accounts' processes", "systemd's process lists",
                                      "D-Bus policy", "secret-looking settings"])

    def test_a_policy_changed_by_hand_fails(self):
        rows = self.run_row(self.probe(), policy=hidepid.render_dbus_policy("agentbox").replace("Swap", "Nothing"))
        self.assertEqual(rows["D-Bus policy"].result, check.FAIL)

    def test_without_hidepid(self):
        rows = self.run_row(self.probe(others=5, other_uids={"1000": 5}, cmdlines=5,
                                       flagged=["pid 9 (notebook, uid 1000): --Server.token"]), live="rw", fstab="")
        self.assertEqual(rows["/proc"].result, check.FAIL)
        self.assertEqual(rows["other accounts' processes"].result, check.FAIL)
        self.assertEqual(rows["secret-looking settings"].result, check.FAIL)

    def test_a_failed_probe_fails(self):
        c = check.Check.__new__(check.Check)
        agent = mock.Mock(user="agentbox", uid=1001)
        agent.python.return_value = subprocess.CompletedProcess([], 1, "", "Traceback\nOSError: boom")
        c.agent, c.verbose, c.rows = agent, False, []
        with mock.patch.object(check.firewall, "_read", return_value=None):
            c.check_processes()
        self.assertEqual(c.rows[-1].result, check.FAIL)
        self.assertIn("OSError: boom", plain(c.rows[-1].detail))


class FirewallRow(unittest.TestCase):
    ROUTE = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
             "wlan0\t00000000\tFE01A8C0\t0003\t0\t0\t600\t00000000\n")

    ROUTE6 = ("00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
              "fe800000000000000000000000000001 00000258 00000001 00000000 00450003 wlan0\n")

    others = {}

    def member_systemctl(self, argv, enabled):
        """systemctl as the member: the firewall's units and timer, their boot order, other firewalls."""
        verb, names = argv[1], argv[2:]
        if verb == "is-enabled" and names and names[0] in (firewall.UNIT, firewall.OWN_UNIT):
            state = (enabled.split() or ["disabled"])[0]
            return "\n".join([state] * len(names)) + "\n"
        if verb == "show" and names[:3] == ["-p", "Before", "--value"]:
            return self.boot_before + "\n"
        if verb == "show" and names[:2] == ["-p", "Result,ExecMainStatus"]:
            return "Result=success\nExecMainStatus=0\n"
        if names == [firewall.REFRESH_TIMER]:
            return {"is-enabled": "enabled\n", "is-active": "active\n"}.get(verb, "")
        return self.others.get(names[-1], "") if names else ""

    boot_before = "network-pre.target sysinit.target cron.service shutdown.target"
    public = "8.8.4.4"  # what the lookup found (a real one is never shown)

    def run_row(self, agent_results, member_results, rules=None, enabled="enabled\nenabled\n",
                runtime='{"origin": "http://127.0.0.1:3773"}', own=None, wsl=False):
        c = check.Check.__new__(check.Check)
        agent = mock.Mock(user="agentbox", uid=1001)
        agent.path_in_home.side_effect = lambda *p: "/home/agentbox/" + "/".join(p)
        agent.read_file.return_value = runtime
        # The targets on stdin, the timeout alone in argv.
        agent.python.side_effect = lambda program, args, input=None, timeout=None: subprocess.CompletedProcess(
            [], 0 if args == [str(firewall.PROBE_TIMEOUT)] else 2,
            json.dumps({label: agent_results.get(label.split(" ")[0], {"result": "EHOSTUNREACH", "ms": 0})
                        for label, *_ in json.loads(input)}), "")
        c.agent, c.verbose, c.rows = agent, False, []
        files = dict(firewall.wanted_files(1001, [53], wsl))
        files[firewall.RULES] = firewall.render(1001, [53], wsl) if rules is None else rules
        files.update({"/proc/net/route": self.ROUTE, "/proc/net/ipv6_route": self.ROUTE6})
        if own is not None:
            files[firewall.OWN_RULES] = own
        listeners = [hostinfo.Listener("0.0.0.0", 22, "all", uid=0)] + (
            [] if runtime is None else [hostinfo.Listener("127.0.0.1", 3773, "loopback", uid=1001)])
        with mock.patch.object(check.firewall, "_read", side_effect=files.get), \
                mock.patch.object(check.hostinfo, "is_wsl", return_value=wsl), \
                mock.patch.object(check.firewall, "root_owned", return_value=True), \
                mock.patch.object(check.firewall, "tailscale_sockets", return_value=["/var/snap/tailscale/s.sock"]), \
                mock.patch.object(check.firewall, "member_probe", side_effect=lambda targets: {
                    t[0]: member_results.get(t[0].split(" ")[0].split(":")[0], {"result": "connected", "ms": 1})
                    for t in targets}), \
                mock.patch.object(check.config, "reach_ports", return_value=[53]), \
                mock.patch.object(check.firewall, "lookup_public", return_value=self.public), \
                mock.patch.object(check, "run_as_member", side_effect=lambda argv: subprocess.CompletedProcess(
                    argv, 0, self.member_systemctl(argv, enabled), "")):
            c.check_firewall(listeners)
        return {r.target: r for r in c.rows}

    def test_refused_where_it_must_be(self):
        rows = self.run_row({"T3's": {"result": "connected", "ms": 0}, "tailscaled's": {"result": "EACCES", "ms": 0}},
                            {"the": {"result": "timeout", "ms": 6000}})  # the router drops the datagram
        self.assertEqual({t: r.result for t, r in rows.items()}, {
            firewall.FILES_TARGET: check.PASS, "other firewall services": check.PASS, "refresh timer": check.PASS,
            "LAN gateway 192.168.1.254:80": check.PASS,
            "Tailscale address 100.100.100.100:53": check.PASS, "blocked port 127.0.0.1:22": check.PASS,
            "127.0.0.1:22 sent out of wlan0": check.PASS, "this network's public address, port 443": check.PASS,
            "T3's port 127.0.0.1:3773": check.PASS, "tailscaled's socket /var/snap/tailscale/s.sock": check.PASS,
            "the host's own IPv6 (control): router fe80::1%wlan0": check.PASS})
        self.assertNotIn(self.public, " ".join(r.detail for r in rows.values()))  # Never shown

    def test_the_firewall_at_this_boot(self):
        # What crewbox-firewall.service did at this boot, not its Before= line (moved out of this row).
        c = check.Check.__new__(check.Check)
        c.agent, c.verbose, c.rows = mock.Mock(user="agentbox", uid=1001), False, []
        shown = {firewall.UNIT: "ActiveState=failed\nResult=exit-code\nExecMainStatus=1\n",
                 "user@1001.service": "ActiveState=failed\nExecMainStartTimestampMonotonic=0\n"}
        with mock.patch.object(check.hostinfo, "is_wsl", return_value=False), \
                mock.patch.object(check, "system_program", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch.object(check, "run_as_member", side_effect=lambda argv: subprocess.CompletedProcess(
                    argv, 0, shown.get(argv[-1], ""), "")):
            c.check_at_boot()
        self.assertEqual([(r.check, r.target, r.result) for r in c.rows], [(firewall.ROW, "at this boot", check.FAIL)])
        self.assertIn("journalctl -b -u crewbox-firewall.service", c.rows[0].detail)

    def test_without_internet_the_public_address_is_skipped(self):
        self.public = None
        try:
            rows = self.run_row({"T3's": {"result": "connected", "ms": 0}}, {})
        finally:
            del self.public
        self.assertEqual(rows["this network's public address"].result, check.SKIP)

    def test_loopback_sent_out_of_the_network_device(self):
        # The member's own try times out (the SYN leaves eth0 and nothing answers); agentbox's
        # must be refused by the firewall, not time out too.
        rows = self.run_row({"T3's": {"result": "connected", "ms": 0}, "127.0.0.1:22": {"result": "timeout", "ms": 0}},
                            {"127.0.0.1": {"result": "timeout", "ms": 6000}})
        self.assertEqual(rows["127.0.0.1:22 sent out of wlan0"].result, check.FAIL)

    def test_the_hosts_own_ipv6_is_checked(self):
        rows = self.run_row({"T3's": {"result": "connected", "ms": 0}}, {"the": {"result": "EHOSTUNREACH", "ms": 3000}})
        row = rows["the host's own IPv6 (control): router fe80::1%wlan0"]
        self.assertEqual(row.result, check.FAIL)
        self.assertIn("neighbor discovery", row.detail)

    def test_no_firewall(self):
        everything = {"LAN": {"result": "connected", "ms": 1}, "Tailscale": {"result": "connected", "ms": 1},
                      "blocked": {"result": "connected", "ms": 1}, "T3's": {"result": "connected", "ms": 0},
                      "tailscaled's": {"result": "connected", "ms": 0}}
        rows = self.run_row(everything, {}, rules="", enabled="disabled\ndisabled\n")
        self.assertEqual(rows["LAN gateway 192.168.1.254:80"].result, check.FAIL)
        self.assertEqual(rows["blocked port 127.0.0.1:22"].result, check.FAIL)
        self.assertEqual(rows["tailscaled's socket /var/snap/tailscale/s.sock"].result, check.FAIL)
        self.assertEqual(rows[firewall.FILES_TARGET].result, check.FAIL)

    def test_a_spoofed_runtime_file_changes_nothing(self):
        # An agent writes port 22 into T3's runtime file. The blocked target stays sshd's 22,
        # and the control is T3's real port, which ss shows only agentbox listening on.
        rows = self.run_row({"T3's": {"result": "connected", "ms": 0}, "agentbox's": {"result": "connected", "ms": 0}},
                            {}, runtime='{"port": 22, "origin": "http://127.0.0.1:22"}')
        self.assertIn("blocked port 127.0.0.1:22", rows)
        self.assertEqual(rows["blocked port 127.0.0.1:22"].result, check.PASS)
        self.assertIn("agentbox's own listener 127.0.0.1:3773", rows)
        self.assertEqual(rows["agentbox's own listener 127.0.0.1:3773"].result, check.PASS)
        self.assertNotIn("T3's port 127.0.0.1:22", rows)

    def test_without_an_own_listener_the_control_warns(self):
        rows = self.run_row({}, {}, runtime=None)
        self.assertEqual(rows["agentbox's own listener"].result, check.WARN)

    def test_a_choice_not_yet_applied_fails(self):
        rows = self.run_row({"T3's": {"result": "connected", "ms": 0}}, {},
                            rules=firewall.render(1001, []))
        self.assertEqual(rows[firewall.FILES_TARGET].result, check.FAIL)
        self.assertIn("ports apply", rows[firewall.FILES_TARGET].detail)

    def test_another_firewall_service_warns(self):
        self.others = {"nftables.service": "enabled"}
        try:
            rows = self.run_row({"T3's": {"result": "connected", "ms": 0}}, {})
        finally:
            self.others = {}
        self.assertEqual(rows["other firewall services"].result, check.WARN)
        self.assertIn("nftables.service is enabled", rows["other firewall services"].detail)

    def test_wsl_variant(self):
        # One unit, the WSL rules, and Tailscale's address tried on port 80 (53 is open for DNS).
        rows = self.run_row({"T3's": {"result": "connected", "ms": 0}, "tailscaled's": {"result": "EACCES", "ms": 0}},
                            {"the": {"result": "timeout", "ms": 6000}}, enabled="enabled\n", wsl=True)
        self.assertEqual(rows[firewall.FILES_TARGET].result, check.PASS, rows[firewall.FILES_TARGET].detail)
        self.assertIn("crewbox-firewall.service", rows[firewall.FILES_TARGET].detail)
        self.assertNotIn("firewall-own", rows[firewall.FILES_TARGET].detail)
        self.assertIn("Tailscale address 100.100.100.100:80", rows)
        self.assertEqual(rows["blocked port 127.0.0.1:22"].result, check.PASS)
        # A test server's rules on a WSL laptop aren't what this crewbox writes there.
        rows = self.run_row({"T3's": {"result": "connected", "ms": 0}}, {}, rules=firewall.render(1001, [53]),
                            enabled="enabled\n", wsl=True)
        self.assertEqual(rows[firewall.FILES_TARGET].result, check.FAIL)

    def test_a_widened_own_rule_fails(self):
        widened = firewall.render_own(1001).replace('level 2 "user.slice/user-1001.slice"', 'level 1 "user.slice"')
        rows = self.run_row({"T3's": {"result": "connected", "ms": 0}}, {}, own=widened)
        self.assertEqual(rows[firewall.FILES_TARGET].result, check.FAIL)
        self.assertIn(firewall.OWN_RULES, rows[firewall.FILES_TARGET].detail)


from crewbox import agentbox, jobs, limits, sshd, wsl  # noqa: E402
check_trusted = agentbox.trusted_path  # the real one, before any test patches check.trusted_path


class LimitsAndJobsRows(unittest.TestCase):
    """Rows tried as agentbox under its own user manager, and cron and at."""

    def check(self):
        c = check.Check.__new__(check.Check)
        c.agent = mock.Mock(user="agentbox", uid=1001, gid=1001, runs=[])
        c.verbose, c.rows = False, []
        return c

    def run_limits(self, probe, on_wsl, dropin=None, managed=None, listeners=None, manager=None, written=1,
                   user_dropins=()):
        user_dropins = list(user_dropins)
        c = self.check()
        c.agent.run.return_value = subprocess.CompletedProcess([], 0, "noise\n" + json.dumps(probe) + "\n", "")
        answer = None if isinstance(managed, Exception) else json.dumps(probe if managed is None else managed)

        def python(source, args=None, **kw):  # the user drop-ins' look finds none unless a test says so
            if source == check._USER_DROPINS:
                return subprocess.CompletedProcess([], 0, json.dumps(user_dropins), "")
            if isinstance(managed, Exception):
                raise managed
            return subprocess.CompletedProcess([], 0, answer, "")
        c.agent.python.side_effect = python
        text = limits.render(on_wsl) if dropin is None else dropin
        with mock.patch.object(check.hostinfo, "is_wsl", return_value=on_wsl), \
                mock.patch.object(check.firewall, "_read", return_value=text), \
                mock.patch.object(check.firewall, "root_owned", return_value=True), \
                mock.patch.object(check.Check, "vsock_listeners", return_value=listeners), \
                mock.patch.object(check.Check, "manager_shown",
                                  return_value=dict(self.SYSTEMD, **(manager or {"ActiveState": "active"}))), \
                mock.patch.object(check, "written_us", return_value=written), \
                mock.patch.object(check, "system_program", side_effect=lambda n: "/usr/bin/" + n):
            c.check_limits()
            c.check_commands()  # last in a real run, after every other row's commands
        return c, {r.target: r for r in c.rows}

    # What systemd shows for the manager with crewbox's drop-in (both machines).
    SYSTEMD = {"RestrictAddressFamilies": "~AF_VSOCK", "SystemCallArchitectures": "native"}
    CLOSED = {"NoNewPrivs": "1", "Seccomp": "2", "io_uring": "EPERM", "vsock": "EAFNOSUPPORT",
              "vsock32": "killed by SIGSYS", "cgroup": "/user.slice/user-1001.slice/user@1001.service/app.slice/x"}

    def test_tried_under_agentboxs_user_manager(self):
        c, rows = self.run_limits(self.CLOSED, True)
        argv = c.agent.run.call_args.args[0]
        self.assertEqual(argv[:3], ["systemd-run", "--user", "--wait"])  # not sudo's own session: the manager's
        self.assertIn("Type=oneshot", argv)
        self.assertEqual(argv[-1], "wsl")
        self.assertNotIn("$", "".join(argv).replace("$$", ""))  # systemd would expand a lone $
        # The same probe exactly as crewbox runs T3, Claude Code and Codex
        probe_call = [call for call in c.agent.python.call_args_list if call.args[0] == limits.PROBE]
        self.assertEqual([call.kwargs.get("managed") for call in probe_call], [True])
        self.assertEqual({t: r.result for t, r in rows.items()},
                         {"no new privileges": check.PASS, "io_uring": check.PASS, "vsock": check.PASS,
                          "vsock by 32-bit calls": check.PASS, "commands crewbox runs": check.PASS,
                          "drop-in": check.PASS, "user drop-ins": check.PASS})

    def test_the_commands_row_counts_every_call_site(self):
        # The row covers every command this check ran as agentbox, not the probe alone.
        c = self.check()
        c.commands_probe = self.CLOSED
        c.agent.runs = [agentbox.Run("t3", True), agentbox.Run("t3", True), agentbox.Run("crewbox's code", False),
                        agentbox.Run("crewbox's code, starting a program", True), agentbox.Run("crontab", False)]
        c.check_commands()
        detail = c.rows[0].detail
        self.assertEqual(c.rows[0].result, check.PASS)
        self.assertIn("this check ran 3 command(s) as agentbox that way (crewbox's code, starting a program ×1, "
                      "t3 ×2) and 2 outside it", detail)
        c = self.check()
        c.check_commands()  # the limits rows didn't run (the manager was down): no row
        self.assertEqual(c.rows, [])

    def test_a_drop_in_newer_than_the_manager_warns(self):
        # The drop-in changed after the running manager started; its limits count from the next start.
        began = 5_000_000
        _, rows = self.run_limits(self.CLOSED, True, written=9_000_000,
                                  manager={"ActiveState": "active", "ExecMainStartTimestampMonotonic": str(began)})
        self.assertEqual(rows["drop-in"].result, check.WARN)
        self.assertIn("counts only from its next start", rows["drop-in"].detail)
        self.assertEqual(rows["vsock"].result, check.PASS)  # on WSL the row is tried live
        server = {k: v for k, v in self.CLOSED.items() if k not in ("vsock", "vsock32")}
        _, rows = self.run_limits(server, False, listeners=[], written=9_000_000,
                                  manager={"ActiveState": "active", "ExecMainStartTimestampMonotonic": str(began)})
        self.assertEqual(rows["vsock"].result, check.WARN)  # on a server only the filter's presence stands for it
        _, rows = self.run_limits(self.CLOSED, True, manager={"ActiveState": "active", "NeedDaemonReload": "yes"})
        self.assertIn("daemon-reload", rows["drop-in"].detail)
        _, rows = self.run_limits(self.CLOSED, True, written=1_000_000,
                                  manager={"ActiveState": "active", "ExecMainStartTimestampMonotonic": str(began)})
        self.assertEqual(rows["drop-in"].result, check.PASS)

    def test_a_drop_in_that_undoes_crewboxs_vsock_rule_fails(self):
        # A second drop-in empties RestrictAddressFamilies=; io_uring's filter keeps Seccomp at 2.
        server = {k: v for k, v in self.CLOSED.items() if k not in ("vsock", "vsock32")}
        for shown in ({"RestrictAddressFamilies": ""}, {"RestrictAddressFamilies": "~AF_UNIX"},
                      {"RestrictAddressFamilies": "AF_UNIX AF_INET AF_VSOCK"}, {"SystemCallArchitectures": ""}):
            _, rows = self.run_limits(server, False, listeners=[], manager=dict({"ActiveState": "active"}, **shown))
            self.assertEqual(rows["vsock"].result, check.FAIL, shown)
            self.assertIn("another drop-in may undo crewbox's", rows["vsock"].detail)
        _, rows = self.run_limits(server, False, listeners=[], manager={
            "ActiveState": "active", "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6 AF_NETLINK"})
        self.assertEqual(rows["vsock"].result, check.PASS)  # an allow-list without AF_VSOCK refuses it too
        self.assertIn("RestrictAddressFamilies=AF_UNIX", rows["vsock"].detail)
        # The drop-in row reads each drop-in systemd lists, not only crewbox's.
        dropins = {"ActiveState": "active", "ExecMainStartTimestampMonotonic": "5000000", "DropInPaths":
                   limits.dropin_path(1001) + " /etc/systemd/system/user@1001.service.d/zz-other.conf"}
        times = {limits.dropin_path(1001): 1_000_000, "/etc/systemd/system/user@1001.service.d/zz-other.conf": 9_000_000}
        c, rows = self.run_limits_with(server, dropins, times)
        self.assertEqual(rows["drop-in"].result, check.WARN)

    def run_limits_with(self, probe, manager, times):
        """run_limits, with each drop-in's own change time."""
        with mock.patch.object(check, "written_us", side_effect=lambda p: times.get(p, 0)):
            c = self.check()
            c.agent.run.return_value = subprocess.CompletedProcess([], 0, json.dumps(probe) + "\n", "")
            c.agent.python.side_effect = lambda source, args=None, **kw: subprocess.CompletedProcess(
                [], 0, "[]" if source == check._USER_DROPINS else json.dumps(probe), "")
            with mock.patch.object(check.hostinfo, "is_wsl", return_value=False), \
                    mock.patch.object(check.firewall, "_read", return_value=limits.render(False)), \
                    mock.patch.object(check.firewall, "root_owned", return_value=True), \
                    mock.patch.object(check.Check, "vsock_listeners", return_value=[]), \
                    mock.patch.object(check.Check, "manager_shown", return_value=dict(self.SYSTEMD, **manager)), \
                    mock.patch.object(check, "system_program", side_effect=lambda n: "/usr/bin/" + n):
                c.check_limits()
        return c, {r.target: r for r in c.rows}

    def test_agentboxs_own_drop_ins_for_crewboxs_units_warn(self):
        # Accepted, but named.
        _, rows = self.run_limits(self.CLOSED, True)
        self.assertEqual(rows["user drop-ins"].result, check.PASS)
        found = ["/home/agentbox/.config/systemd/user/run-.service.d/x.conf",
                 "/run/user/1001/systemd/user/service.d/\x1b]52;c;x\x07.conf"]
        _, rows = self.run_limits(self.CLOSED, True, user_dropins=found)
        self.assertEqual(rows["user drop-ins"].result, check.WARN)
        self.assertIn("run-.service.d/x.conf", plain(rows["user drop-ins"].detail))
        self.assertNotIn("\x1b", rows["user drop-ins"].detail)  # names cleaned

    def test_the_user_drop_ins_look_finds_only_those_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("run-.service.d", "run-u12.service.d", "crewbox-x.service.d", "service.d", "t3.service.d",
                         "app.slice.d", "crewbox.service"):
                os.makedirs(os.path.join(tmp, name), exist_ok=True) if name.endswith(".d") else \
                    open(os.path.join(tmp, name), "w").close()
                if name.endswith(".d"):
                    open(os.path.join(tmp, name, "a.conf"), "w").close()
            out = subprocess.run([sys.executable, "-I", "-c", check._USER_DROPINS, tmp, os.path.join(tmp, "gone")],
                                 stdout=subprocess.PIPE, text=True, check=True).stdout
            found = sorted(os.path.relpath(p, tmp) for p in json.loads(out))
        self.assertEqual(found, ["crewbox-x.service.d/a.conf", "run-.service.d/a.conf", "run-u12.service.d/a.conf",
                                 "service.d/a.conf"])

    def test_a_drop_in_folder_that_is_a_link_counts_and_the_transient_folder_is_looked_in(self):
        # Systemd follows a linked drop-in folder, and reads the transient one.
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "elsewhere")
            os.makedirs(target)
            open(os.path.join(target, "x.conf"), "w").close()
            folder = os.path.join(tmp, "user")
            os.makedirs(folder)
            os.symlink(target, os.path.join(folder, "crewbox-zz.service.d"))
            out = subprocess.run([sys.executable, "-I", "-c", check._USER_DROPINS, folder],
                                 stdout=subprocess.PIPE, text=True, check=True).stdout
        self.assertEqual([os.path.relpath(p, folder) for p in json.loads(out)], ["crewbox-zz.service.d/x.conf"])
        c = check.Check.__new__(check.Check)
        c.agent = mock.Mock(uid=1001, user="agentbox", path_in_home=lambda *p: os.path.join("/home/agentbox", *p))
        seen = []
        c.helper = lambda row, source, folders, target: seen.extend(folders) or []
        c.rows = []
        c.add = lambda *row: None
        c.check_user_dropins()
        self.assertIn("/run/user/1001/systemd/transient", seen)

    def test_written_us_takes_the_inode_change_too(self):
        # `touch -d` sets a file's change time back, never its inode's.
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.conf")
            open(path, "w").close()
            os.utime(path, (0, 0))
            self.assertGreater(check.written_us(path), (time.monotonic() - 60) * 1e6)  # not 1970
            self.assertEqual(check.written_us(os.path.join(tmp, "gone")), 0)

    def test_a_server_makes_no_vsock_socket_and_lists_listeners(self):
        server = {k: v for k, v in self.CLOSED.items() if k not in ("vsock", "vsock32")}
        c, rows = self.run_limits(server, False, listeners=[])
        self.assertEqual(c.agent.run.call_args.args[0][-1], "server")
        self.assertEqual(list(rows), ["no new privileges", "io_uring", "vsock", "drop-in", "user drop-ins",
                                      "commands crewbox runs"])
        self.assertEqual(rows["vsock"].result, check.PASS)
        self.assertIn("no vsock listeners", rows["vsock"].detail)

    def test_an_earlier_drop_in_fails(self):
        before = {"NoNewPrivs": "1", "Seccomp": "0", "io_uring": "opened", "cgroup": self.CLOSED["cgroup"]}
        c, rows = self.run_limits(before, False, dropin="[Service]\nNoNewPrivileges=yes\n")
        self.assertEqual(rows["io_uring"].result, check.FAIL)
        self.assertEqual(rows["vsock"].result, check.FAIL)
        self.assertEqual(rows["drop-in"].result, check.FAIL)

    def test_commands_run_outside_the_manager_fail(self):
        outside = dict(self.CLOSED, NoNewPrivs="0", Seccomp="0", io_uring="opened",
                       cgroup="/user.slice/user-1000.slice/session-2.scope")
        _, rows = self.run_limits(self.CLOSED, True, managed=outside)
        self.assertEqual(rows["commands crewbox runs"].result, check.FAIL)
        _, rows = self.run_limits(self.CLOSED, True, managed=check.CrewboxError("agentbox's user manager isn't running"))
        self.assertEqual(rows["commands crewbox runs"].result, check.FAIL)

    def test_no_answer_fails(self):
        c = self.check()
        c.agent.run.return_value = subprocess.CompletedProcess([], 1, "", "Failed to connect to bus")
        c.agent.python.return_value = subprocess.CompletedProcess([], 1, "", "Failed to connect to bus")
        with mock.patch.object(check.hostinfo, "is_wsl", return_value=False), \
                mock.patch.object(check.firewall, "_read", return_value=limits.render(False)), \
                mock.patch.object(check.firewall, "root_owned", return_value=True), \
                mock.patch.object(check.Check, "vsock_listeners", return_value=None):
            c.check_limits()
        self.assertEqual(c.rows[0].result, check.FAIL)

    def test_the_manager_down_says_so_and_runs_nothing_else(self):
        # With the firewall failed at boot, the manager didn't start; check says why and stops there.
        c = check.Check.__new__(check.Check)
        c.agent = mock.Mock(user="agentbox", uid=1001, gid=1001)
        c.verbose, c.rows, c.homes = False, [], [hostinfo.Account("sam", 1000, "/home/sam")]
        records = {limits.GATE_RECORDS["the firewall"]: json.dumps(
            {"ok": False, "why": "crewbox's firewall table not loaded", "boot_id": "b1", "monotonic_us": 5, "time": 0}),
                   "/proc/sys/kernel/random/boot_id": "b1\n"}
        shown = {"user@1001.service": "ActiveState=failed\nResult=exit-code\nInactiveExitTimestampMonotonic=4\n",
                 firewall.UNIT: "ActiveState=active\nResult=success\nActiveEnterTimestampMonotonic=2\n"}
        out = io.StringIO()
        with mock.patch.object(check.hostinfo, "is_wsl", return_value=False), \
                mock.patch.object(check.firewall, "_read", side_effect=records.get), \
                mock.patch.object(check, "system_program", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch.object(check, "run_as_member", side_effect=lambda argv: subprocess.CompletedProcess(
                    argv, 0, shown.get(argv[-1], ""), "")), \
                mock.patch.object(check.t3settings, "load") as load, contextlib.redirect_stdout(out):
            code = c.run()
        self.assertEqual(code, 1)
        load.assert_not_called()
        c.agent.run.assert_not_called()
        c.agent.python.assert_not_called()
        rows = {(r.check, r.target): r for r in c.rows}
        manager = rows[(limits.ROW, "started only once protected")]
        self.assertEqual(manager.result, check.FAIL)
        self.assertIn("crewbox's firewall table not loaded", manager.detail)
        # The unit loaded the table (active), but the manager's check after it found none: measured.
        self.assertEqual(rows[(firewall.ROW, "at this boot")].result, check.FAIL)
        self.assertIn("found crewbox's firewall table not loaded", rows[(firewall.ROW, "at this boot")].detail)
        self.assertIn("agentbox's user manager isn't running", rows[(firewall.ROW, "at this boot")].detail)
        self.assertEqual(rows[(limits.ROW, "everything else")].result, check.SKIP)

    def test_ssh(self):
        c = self.check()
        c.agent.home = "/home/agentbox"
        c.agent.path_in_home.side_effect = lambda *p: "/home/agentbox/" + "/".join(p)
        # The answer as `Agentbox.stat` gives it, its keys agentbox's text (earlier tests gave plain
        # str keys, so they missed that the row's command was built from them, which `shell_word` refuses: the row
        # was "this step stopped: ... (a bug in crewbox)"). Run as `check` runs it, through `step`.
        c.agent.stat.return_value = their_json(json.dumps(
            {"/home/agentbox/.ssh/authorized_keys": {"mode": 0o600, "size": 90},
             "/home/agentbox/.ssh/authorized_keys2": None}))
        with mock.patch.object(check.firewall, "_read", return_value=sshd.render("agentbox")), \
                mock.patch.object(check.firewall, "root_owned", return_value=True), \
                mock.patch.object(check.sshd, "installed", return_value=True), \
                mock.patch.object(check.sshd, "read_config", return_value=([("included", sshd.CONF)], [])), \
                mock.patch.object(check.os, "geteuid", return_value=1000), \
                mock.patch.object(check, "system_program", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch.object(check, "run_as_member", side_effect=lambda argv: subprocess.CompletedProcess(
                    argv, 0, "LoadState=loaded\nExecMainStartTimestampMonotonic=0\n", "")):
            c.step(sshd.ROW, c.check_ssh)
        rows = {r.target: r for r in c.rows}
        self.assertEqual(rows[sshd.CONF].result, check.PASS)
        self.assertNotIn("-", rows)  # no "this step stopped" row
        self.assertEqual(rows["authorized_keys"].result, check.FAIL)
        self.assertIn("agentbox has /home/agentbox/.ssh/authorized_keys: with an SSH server", plain(rows[
            "authorized_keys"].detail))
        self.assertIn("as agentbox, never as root", rows["authorized_keys"].detail)
        self.assertIn(sshd.ROW, check.ROW_ORDER)
        # AuthorizedKeysFile elsewhere is where the row looks.
        c = self.check()
        c.agent.home = "/home/agentbox"
        c.agent.stat.return_value = {}
        with mock.patch.object(check.firewall, "_read", return_value=sshd.render("agentbox")), \
                mock.patch.object(check.firewall, "root_owned", return_value=True), \
                mock.patch.object(check.sshd, "installed", return_value=True), \
                mock.patch.object(check.sshd, "read_config", return_value=(
                    [("authorizedkeysfile", "/etc/ssh/keys/%u")], [])), \
                mock.patch.object(check.os, "geteuid", return_value=1000), \
                mock.patch.object(check, "system_program", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch.object(check, "run_as_member", side_effect=lambda argv: subprocess.CompletedProcess(
                    argv, 0, "LoadState=not-found\n", "")):
            c.check_ssh()
        c.agent.stat.assert_called_once_with("/etc/ssh/keys/agentbox")
        rows = {r.target: r for r in c.rows}
        self.assertEqual(rows[sshd.CONF].result, check.WARN)  # no Include, no sshd unit

    def test_jobs(self):
        c = self.check()
        c.agent.run.side_effect = lambda argv, **k: subprocess.CompletedProcess(
            argv, 1, "", "You (agentbox) are not allowed to use this program (crontab)\n"
            if "crontab" in argv[0] else "You do not have permission to use at.\n")
        with mock.patch.object(check.jobs, "denied", return_value=(True, "/etc/cron.deny")), \
                mock.patch.object(check.os.path, "exists", return_value=True), \
                mock.patch.object(check, "trusted_path", return_value=True):
            c.check_jobs()
        self.assertEqual([(r.check, r.target, r.result) for r in c.rows],
                         [(jobs.ROW, "cron", check.PASS), (jobs.ROW, "at", check.PASS)])
        self.assertIn(jobs.ROW, check.ROW_ORDER)
        self.assertIn(limits.ROW, check.ROW_ORDER)

    def at_root_cannot_change_alone(self):
        """Ubuntu 22.04's /usr/bin/at is setuid daemon, and /usr/bin/atq a link to it. Here: the same
        shape in a temp folder, which root alone can't change either (it's the test's account's)."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        at = os.path.join(tmp.name, "at")
        with open(at, "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(at, 0o4755)
        atq = os.path.join(tmp.name, "atq")
        os.symlink("at", atq)
        return atq

    def test_an_at_root_cannot_change_alone_is_never_run(self):
        atq = self.at_root_cannot_change_alone()
        for denied, result in ((True, check.PASS), (False, check.FAIL)):
            c = self.check()
            c.agent.run.side_effect = lambda argv, **k: subprocess.CompletedProcess(
                argv, 1, "", "You (agentbox) are not allowed to use this program (crontab)\n")
            with mock.patch.object(check.jobs, "TRIES", (("cron", "/usr/bin/crontab", ["-l"]), ("at", atq, []))), \
                    mock.patch.object(check.jobs, "denied", return_value=(denied, "/etc/at.deny")), \
                    mock.patch.object(check.jobs, "spooled", return_value=None), \
                    mock.patch.object(check.os.path, "exists", return_value=True), \
                    mock.patch.object(check, "trusted_path", side_effect=lambda p: p != atq and check_trusted(p)):
                c.check_jobs()
            ran = [call.args[0][0] for call in c.agent.run.call_args_list]
            self.assertEqual(ran, ["/usr/bin/crontab"])  # never atq: only a program root alone can change runs
            rows = {r.target: r for r in c.rows}
            self.assertEqual(rows["at"].result, result)
            self.assertIn(f"{atq} isn't a program root alone can change", rows["at"].detail)
            self.assertNotIn("exit None", rows["at"].detail)
        self.assertFalse(check_trusted(atq))  # the real test, as check makes it: the temp file isn't root's


class WslRows(unittest.TestCase):
    """The laptop's rows, every source mocked: names and order, and the laptop's own ones there."""

    def test_rows(self):
        c = check.Check.__new__(check.Check)
        c.agent = mock.Mock(user="agentbox", uid=1001, gid=1001)
        c.verbose, c.rows = False, []
        refused = {"exit": 1, "said": "<3>WSL (3730 - ) ERROR: UtilConnectUnix:533: connect failed 13"}
        probe = {"runWsl": "EACCES", "socket /run/WSL/2_interop": "EACCES",
                 "windows program": {"/run/WSL/2_interop": refused},
                 **{"wslg " + p: "denied" for p in (*wsl.WSLG_DENIED, *wsl.WSLG_TARGETS)},
                 "gpu": {"device": "ENOENT", "library": "ENOENT", "nvidia-smi": "not runnable"}}
        c.agent.python.return_value = subprocess.CompletedProcess([], 0, json.dumps(probe), "")
        wanted = wsl.wanted_files(1000, 1001)
        files = dict(wanted, **{"/proc/self/mountinfo": "", wsl.WSL_CONF: "[automount]\noptions = x\n"})
        before = {wsl.LOCK_UNIT: "sysinit.target user@1001.service", wsl.LOCK_PATH_UNIT: "sysinit.target",
                  wsl.LOCK_TAILSCALE_UNIT: "user@1001.service"}
        after = {wsl.LOCK_TAILSCALE_UNIT: "tailscaled.service"}

        def member(argv):
            if argv[1] == "is-enabled":
                return subprocess.CompletedProcess(argv, 0, "enabled\n" * (len(argv) - 2), "")
            prop, unit = argv[3], argv[-1]
            return subprocess.CompletedProcess(argv, 0, (before if prop == "Before" else after).get(unit, ""), "")
        with mock.patch.object(check.firewall, "_read", side_effect=files.get), \
                mock.patch.object(check.firewall, "root_owned", return_value=True), \
                mock.patch.object(check.hostinfo, "member_account",
                                  return_value=hostinfo.Account("alex", 1000, "/home/alex")), \
                mock.patch.object(check.wsl, "member_gid_of", return_value=1000), \
                mock.patch.object(check.os, "listdir", return_value=["2_interop"]), \
                mock.patch.object(check.wsl, "make_windows_program",
                                  return_value=("/tmp/crewbox-mz-test", "/tmp/crewbox-mz-test/crewbox-check.exe")), \
                mock.patch.object(check.wsl, "remove_windows_program") as removed, \
                mock.patch.object(check, "run_as_member", side_effect=member), \
                mock.patch.object(check, "system_program", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch.object(check.wsl, "windows_profile", return_value="/mnt/c/Users/alex"), \
                mock.patch.object(check.wsl, "wslconfig_text", return_value="[wsl2]\nguiApplications=false\n"), \
                mock.patch.object(check.wsl, "wslg_running", return_value=[]), \
                mock.patch.object(check.wsl, "live_networking_mode", return_value="nat"), \
                mock.patch.object(check.wsl, "running_distros", return_value=["Ubuntu", "docker-desktop"]), \
                mock.patch.object(check.wsl, "windows_addresses", return_value=["192.168.1.20"]), \
                mock.patch.object(check.wsl, "desktop_settings", return_value=[]), \
                mock.patch.object(check.Check, "check_windows_host"), \
                mock.patch.dict(check.os.environ, {"WSL_DISTRO_NAME": "Ubuntu", "WSL_INTEROP": "/run/WSL/2_interop"}):
            c.check_wsl()
        rows = {r.target: r.result for r in c.rows}
        for target, result in (("interop", check.PASS), ("Windows programs", check.PASS),
                               ("interop and WSLg lock", check.PASS),
                               ("WSLg", check.PASS), ("networking mode", check.PASS),
                               ("Windows' own addresses", check.PASS), ("other WSL distros", check.WARN)):
            self.assertEqual(rows.get(target), result, target)
        self.assertNotIn("vsock", rows)  # its rows are agentbox's services' now
        self.assertNotIn("lock's boot order", rows)  # "lock at this boot", in check_at_boot
        removed.assert_called_once_with("/tmp/crewbox-mz-test")  # The member's fake goes after the try
        probe = [call for call in c.agent.python.call_args_list if call.args[0] == check.wsl.PROBE]
        self.assertEqual([call.kwargs.get("managed") for call in probe], [True])


class OwnersUmask(unittest.TestCase):
    """The member's shells' umask, judged; crewbox never edits dotfiles."""

    def test_judging(self):
        rows = check.judge_umask("bash", {"a login shell": 0o077, "an interactive shell": 0o022})
        self.assertEqual([r[1] for r in rows], [check.PASS, check.WARN])
        self.assertIn("umask 0022", rows[1][2])
        self.assertIn("Add this line to ~/.profile and ~/.bashrc: `umask 077`", rows[1][2])
        self.assertIn("doesn't edit your dotfiles", rows[1][2])
        self.assertEqual(check.judge_umask("zsh", {"a login shell": 0o027})[0][1], check.PASS)  # group only
        self.assertIn("files you make from a shell", rows[0][2])
        self.assertEqual(check.judge_umask("zsh", {"a login shell": 0o073})[0][1], check.WARN)  # others may read
        self.assertIn("~/.zprofile and ~/.zshrc", check.judge_umask("zsh", {"x": 0o002})[0][2])
        self.assertEqual(check.judge_umask("bash", {"a login shell": None})[0][1], check.WARN)
        self.assertEqual(check.judge_umask("nu", {})[0][1], check.SKIP)

    def test_the_members_own_shell_is_asked(self):
        member = mock.Mock(name="m", uid=os.geteuid(), home="/home/m")
        member.name = "m"
        calls = []

        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0, "some greeting\n0077\n" if "-l" in argv else "0022\n", "")
        with mock.patch.object(check.pwd, "getpwnam", return_value=mock.Mock(pw_shell="/bin/bash")), \
                mock.patch.object(check, "system_program", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch.object(check.subprocess, "run", side_effect=run):
            shell, found = check.member_umasks(member)
        self.assertEqual((shell, found), ("bash", {"a login shell": 0o077, "an interactive shell": 0o022}))
        self.assertEqual([c[0] for c in calls], [["/usr/bin/bash", "-l", "-c", "umask"],
                                                  ["/usr/bin/bash", "-i", "-c", "umask"]])
        self.assertEqual(calls[0][1]["env"]["HOME"], "/home/m")
        self.assertEqual(calls[0][1]["stdin"], subprocess.DEVNULL)
        # From a login's umask, never crewbox's own (here the suite's, 022 or 077).
        self.assertEqual({c[1]["umask"] for c in calls}, {check.login_defs_umask()})

    def test_the_start_is_login_defs_umask(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "login.defs")
            with open(path, "w") as f:
                f.write("# UMASK 000\nUMASK\t\t027\n")
            self.assertEqual(check.login_defs_umask(path), 0o027)
            self.assertEqual(check.login_defs_umask(os.path.join(tmp, "none")), 0o022)

    @unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
    def test_a_shell_without_dotfiles_isnt_judged_by_crewboxs_umask(self):
        # measured: with no dotfiles, crewbox at umask 077 saw PASS. Now the start is a login's.
        import tempfile
        with tempfile.TemporaryDirectory() as home:
            member = mock.Mock(uid=os.geteuid(), home=home)
            member.name = "m"
            old = os.umask(0o077)
            try:
                with mock.patch.object(check.pwd, "getpwnam", return_value=mock.Mock(pw_shell="/bin/sh")), \
                        mock.patch.object(check, "login_defs_umask", return_value=0o022):
                    _, found = check.member_umasks(member)
            finally:
                os.umask(old)
        self.assertEqual(set(found.values()), {0o022})
