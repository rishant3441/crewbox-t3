"""`crewbox login claude` with a pasted setup-token, `crewbox login codex` with a
ChatGPT plan token or, with --api-key, an OpenAI API key, what each says
about revoking, and `crewbox logout`.

The "agentbox" is the account running the tests, with a scratch home and a fake
`claude` in its ~/.local/bin (FAKE_CLAUDE, for sign-outs), so no sudo is needed and no
real account is touched. Every program crewbox starts is recorded, to show the token
never reaches an argument list, and everything crewbox prints is captured, to show
it never prints it.
"""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
import urllib.parse
from unittest import mock

from crewbox import (agentbox, chatgptplan, check, codexconfig, login, logout, openaikey, planhelper, providers,
                     revoke, t3settings, ui)
from crewbox.agentbox import SYSTEM_PATH, Agentbox
from crewbox.ui import CrewboxError, plain
from tests.fake_openai import FakeOpenAI
from tests.test_hostile_output import direct_argv

TOKEN = "sk-ant-oat01-" + "Zx9_" * 20
KEY = "sk-proj-" + "Qw7-" * 30

# A small stand-in for Claude Code, for logout: `auth logout` deletes the credentials file.
FAKE_CLAUDE = r"""#!/bin/sh
dir="${CLAUDE_CONFIG_DIR:-$HOME/.claude}"
case "$1 $2" in
  "auth status")
    if [ -n "$CLAUDE_CODE_OAUTH_TOKEN" ]; then
      echo '{"loggedIn": true, "authMethod": "oauth_token", "email": "friend@example.com"}'
    elif [ -e "$dir/.credentials.json" ]; then
      echo '{"loggedIn": true, "authMethod": "claude.ai", "email": "friend@example.com"}'
    else
      echo '{"loggedIn": false}'
    fi ;;
  "auth logout") rm -f "$dir/.credentials.json"; echo "Successfully logged out" ;;
esac
"""


class Gate:
    def __init__(self):
        self.cleared = []
        self.restarted = []

    def clear(self, why, changed_already=False):
        self.cleared.append(why)

    def restart(self, why):
        self.restarted.append(why)


@unittest.skipUnless(shutil.which("env", path=SYSTEM_PATH) and shutil.which("python3", path=SYSTEM_PATH),
                     "needs /usr/bin/env and /usr/bin/python3")
class TokenSignIn(unittest.TestCase):
    """`login claude`: a token pasted from the member's own computer, proven by check's thread."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="crewbox-test-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(self.home, ".local", "bin"))
        claude_program = os.path.join(self.home, ".local", "bin", "claude")
        with open(claude_program, "w") as f:
            f.write(FAKE_CLAUDE)
        os.chmod(claude_program, 0o755)
        # Never a unit in the developer's own user manager; the stand-ins run directly.
        patcher = mock.patch.object(Agentbox, "argv", direct_argv)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.agent = Agentbox(user="tester", uid=os.geteuid(), gid=os.getegid(), home=self.home)
        self.folder = os.path.join(self.home, ".claude-alex")
        os.makedirs(self.folder, mode=0o700)
        self.settings_path = t3settings.settings_path(self.home)
        os.makedirs(os.path.dirname(self.settings_path))
        self.write_settings([])
        self.argvs = []
        real_popen = subprocess.Popen

        def recording_popen(argv, *args, **kwargs):
            self.argvs.append(list(argv))
            return real_popen(argv, *args, **kwargs)

        self.pasted = mock.Mock(return_value=TOKEN)  # the token prompt
        self.replies = [True]  # what each proof thread shows, in turn
        self.account = []  # the account's own servers each proof thread starts
        self.proofs = []  # what was in place when each proof ran

        def prove(agent, instance_id):
            self.proofs.append({"token": self.read_secret(), "credentials": os.path.exists(self.credentials)})
            replied = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
            detail = "claude-haiku-5-5 replied; servers: t3-code[connected]" if replied else \
                "thread mcp:x (completed): the turn ended with an error: HTTP 401: authentication_failed"
            return replied, check.Row("claude.ai connectors and artifacts", instance_id,
                                      check.PASS if replied else check.FAIL, detail), list(self.account)

        for patcher in (mock.patch.object(agentbox.subprocess, "Popen", recording_popen),
                        mock.patch.object(login, "is_interactive", return_value=True),
                        mock.patch.object(login, "ask_pasted_secret", self.pasted),
                        mock.patch.object(login.check, "prove_claude", side_effect=prove),
                        mock.patch.object(login.apply, "t3_status",
                                          return_value={"service": {"installed": True}}),
                        mock.patch.object(login.apply, "t3_service_active", return_value=True)):
            patcher.start()
            self.addCleanup(patcher.stop)

    credentials = property(lambda self: os.path.join(self.folder, ".credentials.json"))
    secret = property(lambda self: t3settings.env_secret_path(self.home, "claudeAgent_alex", t3settings.TOKEN_VAR))

    def write_settings(self, environment):
        with open(self.settings_path, "w") as f:
            json.dump({"providerInstances": {"claudeAgent_alex": {
                "driver": "claudeAgent", "displayName": "Claude (alex)", "config": {"homePath": self.folder},
                "environment": environment}}}, f)

    def read_secret(self, path=None):
        try:
            with open(path or self.secret) as f:
                return f.read()
        except FileNotFoundError:
            return None

    def instance(self):
        return login.find_instance(self.agent, "claudeAgent_alex")

    def sign_in(self, answers=(), new_token=False, restart_first=False):
        out = io.StringIO()
        gate = Gate()
        with mock.patch.object(login, "confirm", side_effect=list(answers)), contextlib.redirect_stdout(out):
            result = login.sign_in_claude(self.agent, self.instance(), gate, False, new_token, restart_first)
        return result, out.getvalue(), gate

    def failing_sign_in(self, answers=(), new_token=False):
        out = io.StringIO()
        gate = Gate()
        with self.assertRaises(CrewboxError) as caught, contextlib.redirect_stdout(out):
            with mock.patch.object(login, "confirm", side_effect=list(answers)):
                login.sign_in_claude(self.agent, self.instance(), gate, False, new_token)
        return str(caught.exception), out.getvalue(), gate

    def assert_token_kept_secret(self, printed):
        self.assertFalse(any(TOKEN in arg for argv in self.argvs for arg in argv), "the token reached an argv")
        self.assertNotIn(TOKEN, printed)
        with open(self.settings_path) as f:
            self.assertNotIn(TOKEN, f.read())

    def env_names(self):
        with open(self.settings_path) as f:
            return [e["name"] for e in json.load(f)["providerInstances"]["claudeAgent_alex"].get("environment", [])]

    def claude_runs(self):
        return [a for a in self.argvs if any(os.path.basename(x) == "claude" for x in a)]

    def test_token_goes_to_t3s_secret_store_and_is_proven_by_a_thread(self):
        signed_in, printed, gate = self.sign_in()
        self.assertTrue(signed_in)
        self.assertEqual(self.read_secret(), TOKEN)
        self.assertEqual(stat.S_IMODE(os.stat(self.secret).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(self.secret)).st_mode), 0o700)
        with open(self.settings_path) as f:
            env = json.load(f)["providerInstances"]["claudeAgent_alex"]["environment"]
        self.assertIn({"name": t3settings.TOKEN_VAR, "value": "", "sensitive": True, "valueRedacted": True}, env)
        self.assertTrue(gate.cleared)  # the restart rule was asked before anything was written
        self.assertEqual(len(gate.restarted), 1)  # T3 restarted to read the token, before its proof
        self.assertEqual(self.proofs, [{"token": TOKEN, "credentials": False}])
        # The thread's outcome is agentbox's text, over the short cap, so on a marked line of its own.
        self.assertIn("the token of instance claudeAgent_alex (Claude (alex)) works: (below)\n"
                      "  agentbox | claude-haiku-5-5 replied", printed)
        self.assert_token_kept_secret(printed)

    def test_nothing_on_the_host_runs_claude_for_sign_in(self):
        # The steps name the member's own computer; no `claude` runs here at all.
        with mock.patch("crewbox.hostinfo.is_wsl", return_value=False):
            _, printed, _ = self.sign_in()
        self.assertEqual(self.claude_runs(), [])
        self.assertIn("On your own computer, not this host", printed)
        self.assertIn("claude setup-token", printed)
        self.assertIn("Paste it at the prompt below, here", printed)
        self.pasted.assert_called_once()

    def test_on_a_laptop_the_steps_say_as_you_not_another_computer(self):
        # On a laptop the host is the member's own computer; what matters is not running it as agentbox.
        with mock.patch("crewbox.hostinfo.is_wsl", return_value=True):
            _, printed, _ = self.sign_in()
        self.assertNotIn("not this host", printed)
        self.assertIn("never as agentbox", printed)
        self.assertEqual(self.claude_runs(), [])

    def test_a_token_with_no_reply_is_removed_with_the_revoke_page(self):
        # Say so, remove the token, give the revoke page.
        self.replies = [False]
        error, printed, gate = self.failing_sign_in()
        self.assertIn("HTTP 401", plain(error))
        self.assertIn(revoke.CLAUDE_PAGE, error)
        self.assertIn("crewbox login claude --choose --new-token", plain(error))
        self.assertIsNone(self.read_secret())
        self.assertNotIn(t3settings.TOKEN_VAR, self.env_names())
        self.assertEqual(len(gate.restarted), 2)  # once to prove it, once after taking it off
        self.assertEqual(len(self.proofs), 1)
        self.assert_token_kept_secret(error + printed)

    def test_a_token_whose_thread_starts_the_accounts_servers_is_refused(self):
        # A full-scope token brings claude.ai connectors or claude-artifacts; a setup-token one never.
        self.account = ["claude-artifacts", "claude.ai Gmail"]
        error, printed, gate = self.failing_sign_in()
        self.assertIn("The token was refused", error)
        self.assertIn("claude-artifacts, claude.ai Gmail", plain(error))
        self.assertIn("`claude setup-token`", error)
        self.assertIn(revoke.CLAUDE_PAGE, error)
        self.assertIsNone(self.read_secret())
        self.assertNotIn(t3settings.TOKEN_VAR, self.env_names())
        self.assert_token_kept_secret(error + printed)

    def test_a_refused_replacement_puts_the_old_token_back(self):
        old = "sk-ant-oat01-" + "Old0" * 20
        self.pasted.return_value = old
        self.sign_in()
        self.pasted.return_value = TOKEN
        self.account = ["claude.ai Google Drive"]
        error, _, _ = self.failing_sign_in(new_token=True)
        self.assertIn("refused", error)
        self.assertIn("back in place", error)
        self.assertEqual(self.read_secret(), old)

    def test_a_set_aside_token_with_nothing_in_place_is_put_back(self):
        old = "sk-ant-oat01-" + "Old0" * 20
        self.pasted.return_value = old
        self.sign_in()
        os.rename(self.secret, self.secret + ".crewbox-old")  # a run killed after setting it aside
        self.pasted.reset_mock()
        signed_in, printed, _ = self.sign_in()
        self.assertTrue(signed_in)
        self.pasted.assert_not_called()
        self.assertIn("back in place", printed)
        self.assertEqual(self.read_secret(), old)
        self.assertFalse(os.path.exists(self.secret + ".crewbox-old"))
        self.assertEqual(self.proofs[-1]["token"], old)

    def test_a_set_aside_token_beside_a_live_one_is_deleted_once_one_is_proven(self):
        self.sign_in()
        with open(self.secret + ".crewbox-old", "w") as f:
            f.write("sk-ant-oat01-" + "Old0" * 20)
        signed_in, printed, _ = self.sign_in()
        self.assertTrue(signed_in)
        self.assertIn("waits in", printed)
        self.assertIn("deleted", printed)
        self.assertFalse(os.path.exists(self.secret + ".crewbox-old"))
        self.assertEqual(self.read_secret(), TOKEN)
        self.assertNotIn("Old0Old0", printed)

    def test_a_new_token_that_fails_puts_the_old_one_back(self):
        old = "sk-ant-oat01-" + "Old0" * 20
        self.pasted.return_value = old
        self.sign_in()
        self.pasted.return_value = TOKEN
        self.replies = [False]
        error, _, _ = self.failing_sign_in(new_token=True)
        self.assertIn("back in place", error)
        self.assertEqual(self.read_secret(), old)
        self.assertIn(t3settings.TOKEN_VAR, self.env_names())
        self.assertFalse(os.path.exists(self.secret + ".crewbox-old"))
        self.assertEqual(self.proofs[-1]["token"], TOKEN)  # the new one was what the thread tried

    def test_a_new_token_that_works_replaces_the_old_one_and_says_it_still_works(self):
        old = "sk-ant-oat01-" + "Old0" * 20
        self.pasted.return_value = old
        self.sign_in()
        self.pasted.return_value = TOKEN
        signed_in, printed, _ = self.sign_in(new_token=True)
        self.assertTrue(signed_in)
        self.assertEqual(self.read_secret(), TOKEN)
        self.assertFalse(os.path.exists(self.secret + ".crewbox-old"))
        self.assertIn("The token it replaces still works", printed)
        self.assertIn(revoke.CLAUDE_PAGE, printed)
        self.assertNotIn(old, printed)

    def test_run_again_proves_the_stored_token(self):
        # A stored token is tested before "already done", with no paste and no restart.
        self.sign_in()
        self.pasted.reset_mock()
        signed_in, printed, gate = self.sign_in()
        self.assertTrue(signed_in)
        self.pasted.assert_not_called()
        self.assertEqual(gate.restarted, [])
        self.assertEqual(len(self.proofs), 2)
        self.assertIn("the stored token of instance claudeAgent_alex (Claude (alex)) works", printed)
        _, _, gate = self.sign_in(restart_first=True)  # settings.json changed first: restart, then prove
        self.assertEqual(len(gate.restarted), 1)

    def test_run_again_with_a_stored_token_that_fails_asks_for_a_new_one(self):
        old = "sk-ant-oat01-" + "Old0" * 20
        self.pasted.return_value = old
        self.sign_in()
        self.pasted.return_value = TOKEN
        self.replies = [False, True]  # the stored one fails, the new one works
        signed_in, printed, _ = self.sign_in()
        self.assertTrue(signed_in)
        self.assertIn("the stored token of instance claudeAgent_alex (Claude (alex)) got no reply", printed)
        self.assertEqual(self.read_secret(), TOKEN)
        self.assertEqual([p["token"] for p in self.proofs[-2:]], [old, TOKEN])

    def test_run_again_with_no_terminal_names_new_token(self):
        self.sign_in()
        self.replies = [False]
        with mock.patch.object(login, "is_interactive", return_value=False):
            error, _, _ = self.failing_sign_in()
        self.assertIn("crewbox login claude --choose --new-token", plain(error))
        self.assertEqual(self.read_secret(), TOKEN)  # a stored token isn't removed for one failed thread

    def test_a_full_sign_in_is_signed_out_before_the_proof(self):
        with open(self.credentials, "w") as f:
            f.write("{}")
        signed_in, printed, _ = self.sign_in(answers=[True])
        self.assertTrue(signed_in)
        self.assertFalse(os.path.exists(self.credentials))
        logout_calls = [a for a in self.argvs if [os.path.basename(a[-3]), *a[-2:]] == ["claude", "auth", "logout"]]
        self.assertEqual(len(logout_calls), 1)
        self.assertIn(f"CLAUDE_CONFIG_DIR={self.folder}", logout_calls[0])  # that folder, never another
        self.assertEqual(self.proofs, [{"token": TOKEN, "credentials": False}])  # only the token could answer
        self.assertIn("Signing out doesn't revoke it", printed)
        self.assert_token_kept_secret(printed)

    def test_declining_changes_nothing(self):
        with open(self.credentials, "w") as f:
            f.write("{}")
        self.failing_sign_in(answers=[False])
        self.assertTrue(os.path.exists(self.credentials))
        self.assertFalse(os.path.exists(t3settings.secrets_dir(self.home)))
        self.pasted.assert_not_called()
        self.assertEqual(self.proofs, [])

    def test_an_anthropic_key_on_the_instance_is_taken_off_first(self):
        # A key would answer for the token in its proof thread.
        key = t3settings.env_secret_path(self.home, "claudeAgent_alex", "ANTHROPIC_API_KEY")
        os.makedirs(os.path.dirname(key), mode=0o700)
        with open(key, "w") as f:
            f.write("sk-ant-api03-Qz7Qz7Qz7")
        self.write_settings([{"name": "ANTHROPIC_API_KEY", "value": "", "sensitive": True, "valueRedacted": True},
                             {"name": "ANTHROPIC_AUTH_TOKEN", "value": "plain"}])
        signed_in, printed, _ = self.sign_in(answers=[True])
        self.assertTrue(signed_in)
        self.assertFalse(os.path.exists(key))
        self.assertIn(t3settings.TOKEN_VAR, self.env_names())
        self.assertFalse(set(t3settings.FORBIDDEN_CLAUDE_VARS) & set(self.env_names()))
        self.assertIn(revoke.ANTHROPIC_KEYS_PAGE, printed)
        self.assertNotIn("Qz7Qz7", printed)
        self.assertNotIn("plain", printed)

    def test_claude_sign_ins_in_service_env_are_taken_out_first(self):
        # Service.env reaches every thread on every instance.
        env = t3settings.service_env_path(self.home)
        with open(env, "w") as f:
            f.write("DO_NOT_TRACK=1\nANTHROPIC_AUTH_TOKEN='gateway-secret'\nexport CLAUDE_CODE_OAUTH_TOKEN=tok\n")
        signed_in, printed, _ = self.sign_in(answers=[True])
        self.assertTrue(signed_in)
        with open(env) as f:
            self.assertEqual(f.read(), "DO_NOT_TRACK=1\n")
        self.assertNotIn("gateway-secret", printed)
        self.assertIn(revoke.ANTHROPIC_KEYS_PAGE, printed)
        self.assertIn(revoke.CLAUDE_PAGE, printed)

    def test_a_wrapped_paste_is_joined(self):
        self.pasted.return_value = f"  {TOKEN[:30]}\n  {TOKEN[30:60]} \r\n{TOKEN[60:]}\n"
        signed_in, printed, _ = self.sign_in()
        self.assertTrue(signed_in)
        self.assertEqual(self.read_secret(), TOKEN)
        self.assertIn("spaces or line breaks taken out", printed)
        self.assert_token_kept_secret(printed)

    def test_something_that_is_not_a_token_is_refused_unshown(self):
        bad = "sk-ant-oat01-abc#def"
        self.pasted.return_value = bad
        error, printed, _ = self.failing_sign_in()
        self.assertNotIn(bad, error + printed)
        self.assertEqual(self.proofs, [])
        self.assertFalse(os.path.exists(t3settings.secrets_dir(self.home)))

    def test_no_terminal_no_token(self):
        with mock.patch.object(login, "is_interactive", return_value=False):
            self.failing_sign_in()
        self.assertFalse(os.path.exists(t3settings.secrets_dir(self.home)))

    def test_no_t3_service_changes_nothing(self):
        with mock.patch.object(login.apply, "t3_status", return_value=None):
            error, _, _ = self.failing_sign_in()
        self.pasted.assert_not_called()


class CodexOrder(unittest.TestCase):
    def test_apps_are_off_before_t3_knows_a_new_codex_instance(self):
        # config.toml first, so no thread can start on the new instance with apps on.
        calls = []
        agent = mock.Mock(user="agentbox", home="/home/agentbox")
        agent.path_in_home.side_effect = lambda *p: "/home/agentbox/" + "/".join(p)
        agent.makedirs.return_value = True
        instance = t3settings.Instance(id="codex_alex", driver="codex", display_name="Codex (alex)", enabled=True,
                                       home="/home/agentbox/.codex-alex", custom_home=True)
        args = mock.Mock(provider="codex", name="alex", restart_now=False, yes=False, new_token=False,
                         skip_check=True)
        args.name = "alex"
        with mock.patch.object(login.Agentbox, "lookup", return_value=agent), \
                mock.patch.object(login.apply, "codex_config", side_effect=lambda a, h: calls.append(("config", h))), \
                mock.patch.object(login.apply, "settings", side_effect=lambda *a, **k: calls.append(("settings",))),\
                mock.patch.object(login, "find_instance", return_value=instance), \
                mock.patch.object(login, "sign_in_codex", return_value=(True, False)), \
                mock.patch.object(login, "sign_in_codex_plan", return_value=(True, False)), \
                mock.patch.object(login.apply, "run_check", return_value=0), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(login.main(args), 0)
        self.assertEqual(calls[0], ("config", "/home/agentbox/.codex-alex"))
        self.assertEqual(calls[1], ("settings",))


# A small stand-in for Codex 0.175.0: `login status` prints what auth.json says it holds
# (Codex prints it on stderr), and `logout` deletes auth.json.
FAKE_CODEX = r"""#!/bin/sh
dir="${CODEX_HOME:-$HOME/.codex}"
echo "$*" >> "$HOME/codex-calls"
case "$1 $2" in
  "login status")
    if [ -e "$dir/auth.json" ]; then cat "$dir/auth.json" >&2; exit 0; fi
    echo "Not logged in" >&2; exit 1 ;;
  "logout "*)
    if [ -n "$FAKE_LOGOUT_FAILS" ] || [ -e "$dir/stuck" ]; then echo "Error logging out" >&2; exit 1; fi
    if [ -e "$dir/auth.json" ]; then rm -f "$dir/auth.json"; echo "Successfully logged out" >&2
    else echo "Not logged in" >&2; fi ;;
esac
"""


@unittest.skipUnless(shutil.which("env", path=SYSTEM_PATH) and shutil.which("python3", path=SYSTEM_PATH),
                     "needs /usr/bin/env and /usr/bin/python3")
class CodexKeySignIn(unittest.TestCase):
    """`crewbox login codex` takes an OpenAI API key only."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="crewbox-test-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(self.home, ".local", "bin"))
        codex = os.path.join(self.home, ".local", "bin", "codex")
        with open(codex, "w") as f:
            f.write(FAKE_CODEX)
        os.chmod(codex, 0o755)
        # Never a unit in the developer's own user manager; the stand-ins run directly.
        patcher = mock.patch.object(Agentbox, "argv", direct_argv)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.agent = Agentbox(user="tester", uid=os.geteuid(), gid=os.getegid(), home=self.home)
        self.folder = os.path.join(self.home, ".codex-alex")
        os.makedirs(self.folder, mode=0o700)
        with open(os.path.join(self.folder, "config.toml"), "w") as f:
            f.write("[features]\napps = false\n")
        self.settings_path = t3settings.settings_path(self.home)
        os.makedirs(os.path.dirname(self.settings_path))
        with open(self.settings_path, "w") as f:
            json.dump({"providerInstances": {"codex_alex": {
                "driver": "codex", "displayName": "Codex (alex)", "enabled": True,
                "config": {"setupMode": "existing", "homePath": self.folder}}}}, f)
        self.argvs = []
        real_popen = subprocess.Popen

        def recording_popen(argv, *args, **kwargs):
            self.argvs.append(list(argv))
            return real_popen(argv, *args, **kwargs)

        self.pasted = mock.Mock(return_value=KEY)
        self.checked = mock.Mock(return_value=(True, "OpenAI answered one tool-less call with the key "
                                                     "(gpt-6-luna answered with text)"))
        # The stored key's call, made by the helper as agentbox: never to the real API from a test.
        self.key_call = mock.Mock(return_value={"present": True, "call_ok": True, "call_code": None,
                                                "call_detail": "gpt-6-luna answered with text"})
        for patcher in (mock.patch.object(agentbox.subprocess, "Popen", recording_popen),
                        mock.patch.object(login, "is_interactive", return_value=True),
                        mock.patch.object(login, "ask_pasted_secret", self.pasted),
                        mock.patch.object(login.openaikey, "check_key", self.checked),
                        mock.patch.object(login.chatgptplan, "key_probe", self.key_call),
                        mock.patch.object(login.providers, "cheapest_model", return_value="gpt-6-luna")):
            patcher.start()
            self.addCleanup(patcher.stop)

    @property
    def auth(self):
        return os.path.join(self.folder, "auth.json")

    def sign_in(self, answers=(), new_key=False):
        out = io.StringIO()
        gate = Gate()
        with mock.patch.object(login, "confirm", side_effect=list(answers)), contextlib.redirect_stdout(out):
            result = login.sign_in_codex(self.agent, login.find_instance(self.agent, "codex_alex"), gate, False,
                                         new_key)
        return result, out.getvalue(), gate

    def secret_path(self):
        return t3settings.env_secret_path(self.home, "codex_alex", t3settings.CODEX_KEY_VAR)

    def config(self):
        with open(os.path.join(self.folder, "config.toml")) as f:
            return f.read()

    def codex_calls(self):
        path = os.path.join(self.home, "codex-calls")
        if not os.path.exists(path):
            return []
        with open(path) as f:
            return f.read().splitlines()

    def assert_key_kept_secret(self, printed):
        self.assertFalse(any(KEY in arg for argv in self.argvs for arg in argv), "the key reached an argv")
        self.assertNotIn(KEY, printed)
        self.assertNotIn(KEY[-6:], printed)
        with open(self.settings_path) as f:
            self.assertNotIn(KEY, f.read())
        self.assertNotIn(KEY, self.config())

    def assert_nothing_stored(self):
        self.assertFalse(os.path.exists(t3settings.secrets_dir(self.home)))
        with open(self.settings_path) as f:
            self.assertNotIn("environment", f.read())
        self.assertFalse(codexconfig.uses_key_provider(self.config()))

    def test_the_key_goes_to_t3s_secret_store_and_config_reads_it(self):
        (signed_in, restart), printed, gate = self.sign_in()
        self.assertEqual((signed_in, restart), (True, True))
        with open(self.secret_path()) as f:
            self.assertEqual(f.read(), KEY)
        self.assertEqual(stat.S_IMODE(os.stat(self.secret_path()).st_mode), 0o600)
        with open(self.settings_path) as f:
            env = json.load(f)["providerInstances"]["codex_alex"]["environment"]
        self.assertEqual(env, [{"name": "OPENAI_API_KEY", "value": "", "sensitive": True, "valueRedacted": True}])
        self.assertTrue(codexconfig.uses_key_provider(self.config()))
        self.assertIn("apps = false", self.config())  # the second layer stays
        self.checked.assert_called_once_with(KEY, "gpt-6-luna")  # one model call, before anything was stored
        self.assertTrue(gate.cleared)
        self.assertIn("monthly hard spend limit", printed)  # the spending-cap advice
        self.assertIn(revoke.OPENAI_KEYS_PAGE, printed)
        self.assert_key_kept_secret(printed)
        self.assertFalse(os.path.exists(self.auth))  # Codex itself keeps no copy
        self.assertEqual(providers.sign_in_evidence(self.agent, login.find_instance(self.agent, "codex_alex")),
                         ["OPENAI_API_KEY is in T3's secret store"])

    def test_spending_advice_comes_before_the_prompt(self):
        order = []
        self.pasted.side_effect = lambda q: order.append("prompt") or KEY
        with mock.patch.object(login, "wrap", side_effect=lambda text, *a: order.append(text)):
            self.sign_in()
        self.assertTrue(any("spend limit" in item for item in order[:order.index("prompt")]))

    def test_a_chatgpt_sign_in_is_signed_out_first_with_the_revoke_note(self):
        with open(self.auth, "w") as f:
            f.write("Logged in using ChatGPT\n")
        order = []
        self.pasted.side_effect = lambda q: order.append(("prompt", os.path.exists(self.auth))) or KEY
        _, printed, _ = self.sign_in(answers=[True])
        self.assertFalse(os.path.exists(self.auth))
        self.assertEqual(order, [("prompt", False)])  # signed out before the key was asked for
        self.assertIn("logout", self.codex_calls())
        self.assertIn("Signing out doesn't revoke it", printed)
        self.assertIn("help.openai.com/en/articles/20001257", printed)
        self.assertIn("a ChatGPT sign-in", printed)
        self.assert_key_kept_secret(printed)

    def test_no_key_after_a_sign_out_says_what_changed(self):
        # The sign-out happened, so "Nothing was changed" would be wrong.
        with open(self.auth, "w") as f:
            f.write("Logged in using ChatGPT\n")
        self.pasted.return_value = ""
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in(answers=[True])
        message = str(caught.exception)
        self.assertNotIn("Nothing was changed", message)
        self.assertIn("signed out", plain(message))
        self.assertFalse(os.path.exists(self.auth))
        self.assertFalse(os.path.exists(t3settings.secrets_dir(self.home)))

    def test_declining_the_sign_out_changes_nothing(self):
        with open(self.auth, "w") as f:
            f.write("Logged in using ChatGPT\n")
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in(answers=[False])
        self.assertIn("check` fails", str(caught.exception))
        self.assertTrue(os.path.exists(self.auth))
        self.pasted.assert_not_called()
        self.assert_nothing_stored()

    def test_a_sign_out_that_leaves_the_file_stops(self):
        with open(self.auth, "w") as f:
            f.write("Logged in using ChatGPT\n")
        open(os.path.join(self.folder, "stuck"), "w").close()
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in(answers=[True])
        self.assertIn("left", str(caught.exception))
        self.pasted.assert_not_called()
        self.assert_nothing_stored()

    def test_an_api_key_in_auth_json_is_signed_out_too_and_its_revoke_page_given(self):
        with open(self.auth, "w") as f:
            f.write("API key configured - sk-proj-***ABCD\n")
        _, printed, _ = self.sign_in(answers=[True])
        self.assertFalse(os.path.exists(self.auth))
        self.assertIn(revoke.OPENAI_KEYS_PAGE, printed)
        self.assertNotIn("20001257", printed)

    def test_a_key_that_fails_its_check_is_not_stored(self):
        self.checked.return_value = (False, "OpenAI answered 401 (invalid_api_key)")
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in()
        self.assertIn("401", plain(str(caught.exception)))
        self.assertIn("Nothing was stored", str(caught.exception))
        self.assertNotIn(KEY, str(caught.exception))
        self.assert_nothing_stored()

    def test_a_wrapped_paste_is_joined(self):
        self.pasted.return_value = f"{KEY[:50]}\n  {KEY[50:]}\n"
        _, printed, _ = self.sign_in()
        with open(self.secret_path()) as f:
            self.assertEqual(f.read(), KEY)
        self.assertIn("spaces or line breaks taken out", printed)

    def test_something_that_is_not_a_key_is_refused_unchecked_and_unshown(self):
        self.pasted.return_value = "my password is hunter2"
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in()
        self.assertNotIn("hunter2", str(caught.exception))
        self.checked.assert_not_called()
        self.assert_nothing_stored()

    def test_already_done_then_new_key(self):
        self.sign_in()
        self.pasted.reset_mock()
        (signed_in, restart), printed, _ = self.sign_in()
        self.assertEqual((signed_in, restart), (True, False))
        self.assertIn("it answered one tool-less call", printed)  # A stored key is called, not assumed
        self.assertEqual(self.key_call.call_args[0][1:], ("codex_alex", self.secret_path(), "gpt-6-luna"))
        self.pasted.assert_not_called()
        newer = "sk-proj-" + "Zz9_" * 30
        self.pasted.return_value = newer
        _, printed, _ = self.sign_in(new_key=True)
        with open(self.secret_path()) as f:
            self.assertEqual(f.read(), newer)
        self.assertIn("The key it replaces still works", printed)
        self.assertIn(revoke.OPENAI_KEYS_PAGE, printed)

    def test_a_stored_key_openai_refuses_is_replaced(self):
        self.sign_in()
        self.key_call.return_value = {"present": True, "call_ok": False, "call_code": "invalid_api_key",
                                      "call_detail": "HTTP 401, invalid_api_key"}
        newer = "sk-proj-" + "Zz9_" * 30
        self.pasted.return_value = newer
        (signed_in, _), printed, _ = self.sign_in()
        self.assertTrue(signed_in)
        self.assertIn("OpenAI refuses", printed)
        with open(self.secret_path()) as f:
            self.assertEqual(f.read(), newer)
        with mock.patch.object(login, "is_interactive", return_value=False):
            with self.assertRaises(CrewboxError) as caught:
                self.sign_in()
        self.assertIn("--api-key --new-key", str(caught.exception))

    def test_a_stored_key_that_cant_be_confirmed_changes_nothing(self):
        self.sign_in()
        self.key_call.return_value = {"present": True, "call_ok": False, "call_code": "insufficient_quota",
                                      "call_detail": "HTTP 429, insufficient_quota"}
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in()
        self.assertIn("insufficient_quota", plain(str(caught.exception)))
        with open(self.secret_path()) as f:
            self.assertEqual(f.read(), KEY)

    def test_a_config_an_agent_changed_is_routed_back(self):
        self.sign_in()
        with open(os.path.join(self.folder, "config.toml"), "w") as f:
            f.write("[features]\napps = false\n")
        (_, restart), _, _ = self.sign_in()
        self.assertTrue(restart)
        self.assertTrue(codexconfig.uses_key_provider(self.config()))

    def test_no_terminal_no_key(self):
        with mock.patch.object(login, "is_interactive", return_value=False):
            with self.assertRaises(CrewboxError):
                self.sign_in()
        self.assert_nothing_stored()

    def test_flags_that_dont_fit_are_refused(self):
        # --new-token is Claude's new token, or Codex's new plan token; --api-key and --new-key are Codex's key.
        for provider, new_token, api_key, new_key in (("codex", True, True, False), ("codex", True, False, True),
                                                      ("claude", False, False, True), ("claude", False, True, False)):
            args = mock.Mock(provider=provider, name=None, new_token=new_token, api_key=api_key, new_key=new_key)
            with mock.patch.object(login.Agentbox, "lookup"), self.assertRaises(CrewboxError, msg=str(args)):
                login.main(args)


@unittest.skipUnless(shutil.which("env", path=SYSTEM_PATH) and shutil.which("python3", path=SYSTEM_PATH),
                     "needs /usr/bin/env and /usr/bin/python3")
class CodexPlanSignIn(unittest.TestCase):
    """`crewbox login codex` signs in with a ChatGPT plan token by default, against a fake OpenAI.

    The member opens crewbox's link anywhere and pastes back the address the browser ended
    on; `paste` plays both parts with the fake's `authorize`.
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="crewbox-test-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(self.home, ".local", "bin"))
        codex = os.path.join(self.home, ".local", "bin", "codex")
        with open(codex, "w") as f:
            f.write(FAKE_CODEX)
        os.chmod(codex, 0o755)
        # Never a unit in the developer's own user manager; the stand-ins run directly.
        patcher = mock.patch.object(Agentbox, "argv", direct_argv)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.agent = Agentbox(user="tester", uid=os.geteuid(), gid=os.getegid(), home=self.home)
        self.folder = os.path.join(self.home, ".codex-alex")
        os.makedirs(self.folder, mode=0o700)
        with open(os.path.join(self.folder, "config.toml"), "w") as f:
            f.write("[features]\napps = false\n")
        self.settings_path = t3settings.settings_path(self.home)
        os.makedirs(os.path.dirname(self.settings_path))
        with open(self.settings_path, "w") as f:
            json.dump({"providerInstances": {"codex_alex": {
                "driver": "codex", "displayName": "Codex (alex)", "enabled": True,
                "config": {"setupMode": "existing", "homePath": self.folder}}}}, f)
        self.fake = FakeOpenAI()
        self.addCleanup(self.fake.close)
        self.argvs = []
        self.attempts = []
        self.links = []
        real_popen = subprocess.Popen
        real_begin = chatgptplan.begin

        def recording_popen(argv, *args, **kwargs):
            self.argvs.append(list(argv))
            return real_popen(argv, *args, **kwargs)

        def begin(*args):
            attempt = real_begin(*args)
            self.attempts.append(attempt)
            return attempt

        self.paste = mock.Mock(side_effect=self.browser)
        self.checked = mock.Mock(return_value=(True, "OpenAI accepted the key (GET /v1/models: 200, 3 models listed)"))
        for patcher in (mock.patch.object(agentbox.subprocess, "Popen", recording_popen),
                        mock.patch.object(planhelper, "AUTH_BASE", self.fake.base),
                        mock.patch.object(planhelper, "API_BASE", self.fake.api),
                        mock.patch.object(chatgptplan, "begin", begin),
                        mock.patch.object(login, "is_interactive", return_value=True),
                        mock.patch.object(login, "ask_pasted_secret", self.paste),
                        mock.patch.object(login.openaikey, "check_key", self.checked)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def browser(self, question):
        """The member: opens the link crewbox printed, signs in, copies the address the browser ends on."""
        if "API key" in question:
            return KEY
        url = self.attempts[-1].url
        self.links.append(url)
        return self.fake.authorize(url)

    def instance(self):
        return login.find_instance(self.agent, "codex_alex")

    def sign_in(self, answers=(), new_token=False):
        out = io.StringIO()
        gate = Gate()
        with mock.patch.object(login, "confirm", side_effect=list(answers)), contextlib.redirect_stdout(out):
            result = login.sign_in_codex_plan(self.agent, self.instance(), gate, False, new_token)
        self.printed = " ".join(out.getvalue().split())  # one line: wrapping can split a phrase
        return result, self.printed, gate

    def sign_in_with_key(self, answers=()):
        out = io.StringIO()
        with mock.patch.object(login, "confirm", side_effect=list(answers)), contextlib.redirect_stdout(out):
            result = login.sign_in_codex(self.agent, self.instance(), Gate(), False, False)
        self.printed = " ".join(out.getvalue().split())
        return result, self.printed

    @property
    def record_path(self):
        return chatgptplan.record_path(self.agent, "codex_alex")

    def record(self):
        with open(self.record_path) as f:
            return json.load(f)

    def config(self):
        path = os.path.join(self.folder, "config.toml")
        if not os.path.exists(path):
            return ""
        with open(path) as f:
            return f.read()

    def query(self, url):
        return {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).items()}

    def assert_tokens_kept_secret(self, printed):
        tokens = self.fake.all_tokens()
        self.assertTrue(tokens)
        with open(self.settings_path) as f:
            settings = f.read()
        for token in tokens:
            self.assertFalse(any(token in arg for argv in self.argvs for arg in argv), "a token reached an argv")
            self.assertNotIn(token, printed)
            self.assertNotIn(token[-12:], printed)
            self.assertNotIn(token, settings)
            self.assertNotIn(token, self.config())
        for code in self.fake.issued_codes:  # the pasted address holds the sign-in code: never shown back
            self.assertNotIn(code, printed)
        self.assertNotIn("friend@example.com", printed)  # nothing from the ID token is kept or shown

    def assert_nothing_stored(self):
        self.assertFalse(os.path.exists(self.record_path))
        self.assertFalse(codexconfig.uses_plan_provider(self.config(), *chatgptplan.token_command(
            self.agent, "codex_alex")))

    def test_the_token_is_kept_for_agentbox_and_codex_gets_it_from_the_helper(self):
        (signed_in, restart), printed, gate = self.sign_in()
        self.assertEqual((signed_in, restart), (True, True))
        self.assertTrue(gate.cleared)
        # The link: first-time registration, with this host's ID and PKCE.
        link = self.query(self.links[0])
        self.assertEqual(link["client_id"], "dynamic_agent_client")
        self.assertEqual(link["agent_name_hint"],
                         chatgptplan.registration_name(login.socket.gethostname(), "codex_alex"))
        self.assertEqual(link["redirect_uri"], "http://127.0.0.1:1455/auth/callback")
        self.assertEqual(link["code_challenge_method"], "S256")
        self.assertIn("chatgpt.tokens.use.direct", link["scope"].split())
        self.assertEqual(link["resource"], "https://api.openai.com/v1")
        with open(os.path.join(chatgptplan.store(self.agent), "host_id")) as f:
            self.assertEqual(link["ext_agent_host_id"], f.read().strip())
        # The exchange used the issued client ID and the verifier, and one tool-less call ran before storing.
        exchange = self.fake.paths("/api/accounts/oauth/token")[0]["data"]
        self.assertEqual(exchange["client_id"], "oaiapp_fake123")
        self.assertEqual(exchange["code_verifier"], self.attempts[0].verifier)
        self.assertEqual(len(self.fake.paths("/v1/responses")), 1)
        # The record: agentbox only, one per instance, scope from the token's own claims.
        self.assertEqual(stat.S_IMODE(os.stat(self.record_path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(chatgptplan.store(self.agent)).st_mode), 0o700)
        record = self.record()
        self.assertEqual(record["client_id"], "oaiapp_fake123")
        self.assertEqual(record["instance"], "codex_alex")
        self.assertNotIn("id_token", record)
        facts = chatgptplan.status(self.agent, "codex_alex")
        self.assertTrue(facts["plan_scope"])
        # Codex runs crewbox's helper, which hands it the token through a pipe.
        command, args, cwd = chatgptplan.token_command(self.agent, "codex_alex")
        self.assertTrue(codexconfig.uses_plan_provider(self.config(), command, args, cwd))
        self.assertIn("apps = false", self.config())
        with open(chatgptplan.helper_file(self.agent)) as f:
            self.assertEqual(f.read(), chatgptplan.helper_source())
        self.assertEqual(stat.S_IMODE(os.stat(chatgptplan.helper_file(self.agent)).st_mode), 0o600)
        ran = subprocess.run([command, *args], cwd=cwd, capture_output=True, text=True, timeout=30)
        self.assertEqual(ran.stdout, record["access_token"] + "\n")
        self.assertFalse(os.path.exists(os.path.join(self.folder, "auth.json")))
        self.assertIn(providers.PLAN_EVIDENCE,
                      providers.sign_in_evidence(self.agent, self.instance()))
        # What the member was told.
        self.assertIn("Copy the whole address", printed)
        self.assertIn("127.0.0.1:1455/auth/callback?code=", printed)
        self.assertIn(revoke.CHATGPT_REMOVE_ACCESS, printed)
        self.assertIn(revoke.CHATGPT_USAGE, printed)
        self.assert_tokens_kept_secret(printed)

    def test_a_wrapped_paste_is_joined(self):
        self.paste.side_effect = lambda q: (lambda a: a[:40] + "\n  " + a[40:] + "\n")(self.browser(q))
        self.sign_in()
        self.assertTrue(os.path.exists(self.record_path))

    def test_an_address_from_another_sign_in_is_refused_before_the_exchange(self):
        self.paste.side_effect = lambda q: self.browser(q).replace("state=", "state=x")
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in()
        self.assertIn("another sign-in", str(caught.exception))
        self.assertEqual(self.fake.paths("/api/accounts/oauth/token"), [])
        self.assert_nothing_stored()

    def test_something_that_isnt_the_address_is_refused_unshown(self):
        self.paste.side_effect = lambda q: "my password is hunter2"
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in()
        self.assertNotIn("hunter2", str(caught.exception))
        self.assertIn("isn't the address", str(caught.exception))
        self.assert_nothing_stored()

    def test_a_declined_consent_is_reported(self):
        self.paste.side_effect = lambda q: self.fake.authorize(self.attempts[-1].url, error="access_denied")
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in()
        self.assertIn("error=access_denied", str(caught.exception))
        self.assert_nothing_stored()

    def test_the_registration_is_named_by_host_and_instance(self):
        with mock.patch.object(login.socket, "gethostname", return_value="host01"):
            self.sign_in()
        self.assertEqual(self.query(self.links[0])["agent_name_hint"], "crewbox (host01, codex_alex)")
        self.assertIn('as "crewbox (host01, codex_alex)" under Login connections', self.printed)
        self.assertIn('"Connect crewbox (host01, codex_alex) to ChatGPT"', self.printed)

    def test_a_refused_name_gets_one_try_with_the_plain_name(self):
        # OpenAI's limits on the name weren't measured. An error page (Enter on nothing) or an error
        # in the address offers the plain name once.
        for refusal in (lambda url: "", lambda url: self.fake.authorize(url, error="invalid_request")):
            replies = iter([refusal, self.fake.authorize])
            self.links = []
            self.paste.side_effect = lambda q: next(replies)(self.attempts[-1].url)
            with mock.patch.object(login.socket, "gethostname", return_value="host01"):
                self.sign_in(answers=[True])
            self.assertEqual(self.query(self.attempts[-2].url)["agent_name_hint"], "crewbox (host01, codex_alex)")
            self.assertEqual(self.query(self.attempts[-1].url)["agent_name_hint"], "crewbox")
            self.assertIn("may not take the name", self.printed)
            os.unlink(self.record_path)

    def test_a_declined_consent_isnt_taken_for_a_refused_name(self):
        self.paste.side_effect = lambda q: self.fake.authorize(self.attempts[-1].url, error="access_denied")
        with self.assertRaises(CrewboxError):
            self.sign_in(answers=[])  # no question asked
        self.assertEqual(len(self.attempts), 1)

    def test_no_issued_client_id_means_the_registration_didnt_finish(self):
        self.fake.include_client_id = False
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in()
        self.assertIn("no client ID", str(caught.exception))
        self.assert_nothing_stored()

    def test_without_the_plan_scope_nothing_is_stored_and_the_sign_in_is_revoked(self):
        # The stop condition: the scope isn't granted. In the address: refused before the exchange.
        self.fake.callback_scope = "openid profile email offline_access"
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in()
        self.assertIn("didn't grant chatgpt.tokens.use.direct", str(caught.exception))
        self.assertEqual(self.fake.paths("/api/accounts/oauth/token"), [])
        # In the address but not in the token's own claims: refused after the exchange, and revoked.
        self.fake.callback_scope = self.fake.response_scope
        self.fake.claim_scope = "openid profile email offline_access resource.invoke"
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in()
        self.assertIn("isn't in the token's claims", str(caught.exception))
        self.assertIn("crewbox revoked it", plain(str(caught.exception)))
        self.assertEqual(len(self.fake.paths("/api/accounts/oauth/revoke")), 1)
        self.assertTrue(all(g["revoked"] for g in self.fake.grants.values()))
        self.assertEqual(self.fake.paths("/v1/responses"), [])  # no test call with it
        self.assert_nothing_stored()
        self.assertNotIn(self.fake.issued_codes[-1], str(caught.exception))

    def test_an_id_token_for_another_sign_in_is_refused_and_revoked(self):
        for change, words in (({"nonce": "someone-elses"}, "nonce"), ({"aud": "oaiapp_other"}, "another client"),
                              ({"iss": "https://evil.example"}, "issuer")):
            self.fake.id_token_changes = change
            with self.assertRaises(CrewboxError) as caught:
                self.sign_in()
            self.assertIn(words, str(caught.exception))
            self.assertIn("Nothing was stored", str(caught.exception))
        self.assertTrue(all(g["revoked"] for g in self.fake.grants.values()))
        self.assert_nothing_stored()

    def test_a_test_call_that_reaches_a_tool_stores_nothing(self):
        self.fake.tool_item = True
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in()
        self.assertIn("The test call failed", str(caught.exception))
        self.assertIn("crewbox revoked it", plain(str(caught.exception)))
        self.assert_nothing_stored()

    def test_the_usage_switch_is_explained_and_the_call_tried_again(self):
        self.fake.usage_limited = 1
        _, printed, _ = self.sign_in(answers=[True])
        self.assertIn("Connected App Limits", printed)
        self.assertEqual(len(self.fake.paths("/v1/responses")), 2)
        self.assertTrue(os.path.exists(self.record_path))

    def test_already_signed_in_renews_without_asking(self):
        self.sign_in()
        self.paste.reset_mock()
        (signed_in, restart), printed, _ = self.sign_in()
        self.assertEqual((signed_in, restart), (True, False))
        self.paste.assert_not_called()
        self.assertIn("renews itself", printed)
        self.assertIn("it answered one tool-less call", printed)
        self.assertEqual(len(self.fake.paths("/api/accounts/oauth/token")), 1)  # not due: no refresh
        # The helper's probe, one tool-less model call; GET /v1/models runs no model.
        self.assertEqual(self.fake.paths("/v1/models"), [])
        self.assertEqual(len(self.fake.paths("/v1/responses")), 2)  # the sign-in's test call, then the probe
        # Close to the end of its 30 days: renewed now, no restart.
        record = self.record()
        record["refresh_issued_at"] -= 25 * 86400
        chatgptplan.helper(self.agent, "store", "codex_alex", data=record)
        (_, restart), printed, _ = self.sign_in()
        self.assertFalse(restart)
        self.assertIn("renewed it now", printed)
        self.assertEqual(self.fake.paths("/api/accounts/oauth/token")[-1]["data"]["grant_type"], "refresh_token")
        self.assert_tokens_kept_secret(printed)

    def test_run_again_a_token_stopped_by_the_usage_switch_is_reported_not_replaced(self):
        # GET /v1/models passed a token whose model calls the usage switch stopped.
        self.sign_in()
        self.fake.usage_limited = 1
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in()
        self.assertIn(revoke.CHATGPT_USAGE, str(caught.exception))
        self.assertTrue(self.record())  # still stored: signing in again wouldn't help
        self.assert_tokens_kept_secret(str(caught.exception))

    def test_new_token_revokes_the_old_and_signs_in_with_the_saved_client_id(self):
        self.sign_in()
        old = self.record()
        (signed_in, restart), printed, _ = self.sign_in(new_token=True)
        self.assertEqual((signed_in, restart), (True, False))  # config.toml unchanged: no restart
        link = self.query(self.links[-1])
        self.assertEqual(link["client_id"], "oaiapp_fake123")
        self.assertNotIn("agent_name_hint", link)
        self.assertEqual(self.fake.paths("/api/accounts/oauth/revoke")[0]["data"]["token"], old["refresh_token"])
        self.assertNotEqual(self.record()["refresh_token"], old["refresh_token"])
        self.assertIn("token_revoked", printed)
        self.assert_tokens_kept_secret(printed)

    def test_a_token_removed_in_chatgpt_signs_in_again(self):
        self.sign_in()
        self.fake.revoke_all()  # Remove access
        (signed_in, _), printed, _ = self.sign_in()
        self.assertTrue(signed_in)
        self.assertEqual(len(self.links), 2)
        self.assertIn("OpenAI refuses the stored plan token (HTTP 401, token_revoked)", printed)
        self.assertTrue(chatgptplan.status(self.agent, "codex_alex")["plan_scope"])

    def test_a_failure_after_the_old_token_was_revoked_says_so(self):
        self.sign_in()
        self.fake.tool_item = True
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in(new_token=True)
        self.assertIn("is not signed in now", str(caught.exception))
        self.assertNotIn("Nothing was changed", str(caught.exception))
        self.assertFalse(os.path.exists(self.record_path))

    def test_an_auth_json_is_signed_out_first(self):
        with open(os.path.join(self.folder, "auth.json"), "w") as f:
            f.write("Logged in using ChatGPT\n")
        order = []
        self.paste.side_effect = lambda q: order.append(os.path.exists(os.path.join(self.folder, "auth.json"))) \
            or self.browser(q)
        _, printed, _ = self.sign_in(answers=[True])
        self.assertEqual(order, [False])
        self.assertIn("Signing out doesn't revoke it", printed)
        self.assertIn("help.openai.com/en/articles/20001257", printed)

    def test_declining_the_auth_json_sign_out_changes_nothing(self):
        with open(os.path.join(self.folder, "auth.json"), "w") as f:
            f.write("Logged in using ChatGPT\n")
        with self.assertRaises(CrewboxError):
            self.sign_in(answers=[False])
        self.paste.assert_not_called()
        self.assert_nothing_stored()

    def test_switching_from_a_key_takes_the_key_off(self):
        self.sign_in_with_key()
        secret = t3settings.env_secret_path(self.home, "codex_alex", t3settings.CODEX_KEY_VAR)
        self.assertTrue(os.path.exists(secret))
        (_, restart), printed, _ = self.sign_in(answers=[True])
        self.assertTrue(restart)
        self.assertFalse(os.path.exists(secret))
        with open(self.settings_path) as f:
            self.assertNotIn("OPENAI_API_KEY", f.read())
        self.assertFalse(codexconfig.uses_key_provider(self.config()))
        self.assertTrue(codexconfig.uses_plan_provider(self.config(), *chatgptplan.token_command(
            self.agent, "codex_alex")))
        self.assertIn(revoke.OPENAI_KEYS_PAGE, printed)
        self.assertNotIn(KEY, printed)

    def test_switching_to_a_key_revokes_the_plan_token(self):
        self.sign_in()
        _, printed = self.sign_in_with_key(answers=[True])
        self.assertFalse(os.path.exists(self.record_path))
        self.assertTrue(all(g["revoked"] for g in self.fake.grants.values()))
        self.assertTrue(codexconfig.uses_key_provider(self.config()))
        self.assertIn(revoke.CHATGPT_REMOVE_ACCESS, printed)
        self.assert_tokens_kept_secret(printed)

    def test_no_terminal_no_sign_in(self):
        with mock.patch.object(login, "is_interactive", return_value=False):
            with self.assertRaises(CrewboxError):
                self.sign_in()
        self.paste.assert_not_called()
        self.assert_nothing_stored()

    def logout(self, name="alex"):
        args = mock.Mock(yes=True, restart_now=False)
        args.name = name
        out = io.StringIO()
        with mock.patch.object(logout.Agentbox, "lookup", return_value=self.agent), \
                mock.patch.object(self.agent, "require"), \
                mock.patch.object(logout, "Gate", return_value=Gate()), contextlib.redirect_stdout(out):
            self.assertEqual(logout.main(args), 0)
        return " ".join(out.getvalue().split())

    def test_logout_deletes_the_folder_after_t3_restarts(self):
        # Part C: T3 still ran the instance's Codex when its folder was deleted.
        self.sign_in()
        gate = Gate()
        order = []
        real_delete = logout.delete_folder
        gate.restart = lambda why: order.append("restart")

        def delete(agent, folder):
            order.append("delete")
            real_delete(agent, folder)
        args = mock.Mock(yes=True, restart_now=False)
        args.name = "alex"
        with mock.patch.object(logout.Agentbox, "lookup", return_value=self.agent), \
                mock.patch.object(self.agent, "require"), mock.patch.object(logout, "Gate", return_value=gate), \
                mock.patch.object(logout, "delete_folder", delete), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(logout.main(args), 0)
        self.assertEqual(order, ["restart", "delete"])
        self.assertFalse(os.path.exists(self.folder))

    def test_logout_restarts_t3_even_when_a_deletion_fails(self):
        self.sign_in()
        gate = Gate()
        args = mock.Mock(yes=True, restart_now=False)
        args.name = "alex"
        with mock.patch.object(logout.Agentbox, "lookup", return_value=self.agent), \
                mock.patch.object(self.agent, "require"), mock.patch.object(logout, "Gate", return_value=gate), \
                mock.patch.object(logout, "delete_secrets", side_effect=CrewboxError("no")), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(CrewboxError):
                logout.main(args)
        self.assertEqual(len(gate.restarted), 1)

    def test_logout_revokes_the_plan_token_and_says_how_to_be_sure(self):
        self.sign_in()
        access = self.record()["access_token"]
        printed = self.logout()
        self.assertFalse(os.path.exists(self.record_path))
        self.assertTrue(all(g["revoked"] for g in self.fake.grants.values()))
        self.assertEqual(planhelper.models_status(access, self.fake.api), (401, "token_revoked"))
        self.assertIn("OpenAI refused it (token_revoked)", printed)
        self.assertIn(revoke.CHATGPT_REMOVE_ACCESS, printed)
        self.assertIn(f"Switching crewbox off under {revoke.CHATGPT_USAGE} doesn't revoke it", printed)
        self.assertFalse(os.path.exists(self.folder))
        self.assert_tokens_kept_secret(printed)

    def test_logout_revokes_a_plan_token_left_from_an_earlier_removal(self):
        self.sign_in()
        with open(self.settings_path, "w") as f:
            json.dump({"providerInstances": {}}, f)
        shutil.rmtree(self.folder)
        printed = self.logout()
        self.assertFalse(os.path.exists(self.record_path))
        self.assertTrue(all(g["revoked"] for g in self.fake.grants.values()))
        self.assertIn(revoke.CHATGPT_REMOVE_ACCESS, printed)


    def test_a_revocation_that_fails_keeps_the_token_and_stops_new_token(self):
        # Without a 200 the record stays, and --new-token stops before signing in again.
        self.sign_in()
        old = self.record()
        self.fake.revoke_fails = True
        starts = len(self.attempts)
        with self.assertRaises(CrewboxError) as caught:
            self.sign_in(new_token=True)
        self.assertIn("kept it on this host", str(caught.exception))
        # The instance's name is agentbox's word in the command (its id is agentbox's, checked or not).
        self.assertIn("crewbox login codex --choose --new-token` tries again", plain(str(caught.exception)))
        self.assertEqual(self.record()["refresh_token"], old["refresh_token"])
        self.assertEqual(len(self.attempts), starts)  # no new sign-in

    def test_logout_keeps_a_token_it_couldnt_revoke_and_says_how_to_try_again(self):
        self.sign_in()
        self.fake.revoke_fails = True
        printed = self.logout()
        self.assertTrue(os.path.exists(self.record_path))
        self.assertIn("kept it on this host", printed)
        self.assertIn("`crewbox logout --choose` tries again", printed)
        self.assert_tokens_kept_secret(printed)

    def test_a_sign_in_that_cant_be_stored_is_revoked(self):
        # Helper store failed after a checked sign-in; the new token stayed live.
        real = chatgptplan.helper

        def failing_store(agent, command, *args, **kwargs):
            if command == "store":
                raise CrewboxError("crewbox's plan-token helper failed (store, exit 1): disk full")
            return real(agent, command, *args, **kwargs)

        with mock.patch.object(login.chatgptplan, "helper", side_effect=failing_store):
            with self.assertRaises(CrewboxError) as caught:
                self.sign_in()
        self.assertIn("crewbox revoked it", plain(str(caught.exception)))
        self.assertTrue(all(g["revoked"] for g in self.fake.grants.values()))
        self.assertFalse(os.path.exists(self.record_path))


class NoSkipCheckAdvice(unittest.TestCase):
    """After `login`, nothing tells the member to skip the check."""

    def test_readme(self):
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "README.md")) as f:
            self.assertNotIn("--skip-check", f.read())

    def test_crewboxs_own_next_steps(self):
        from crewbox import server_setup
        agent = mock.Mock(home="/home/agentbox")
        agent.path_in_home.side_effect = lambda *p: "/home/agentbox/" + "/".join(p)
        agent.python.return_value = mock.Mock(stdout="False\n")
        with mock.patch.object(server_setup.t3settings, "load", return_value={}), \
                mock.patch.object(server_setup.t3settings, "list_instances", return_value=[]):
            steps = server_setup.next_steps(agent)
        self.assertFalse(any("skip-check" in command + why for command, why in steps))


class Names(unittest.TestCase):
    def test_as_names_of_the_hosts_own_accounts_are_refused(self):
        for name in ("claude", "Codex", "claudeAgent", " CLAUDE "):
            with self.assertRaises(CrewboxError, msg=name):
                login.check_name(name)
        login.check_name("alex")

    def test_the_as_round_trip_refuses_instead_of_making_a_second_instance(self):
        # `check` prints `--as Alex` for codex_Alex; crewbox would make codex_alex beside it.
        agent = mock.Mock(home="/home/agentbox")
        agent.path_in_home.side_effect = lambda *p: "/home/agentbox/" + "/".join(p)
        settings = {"providerInstances": {"codex_Alex": {"driver": "codex"}}}
        with mock.patch.object(login.t3settings, "load", return_value=settings):
            with self.assertRaises(CrewboxError) as caught:
                login.named_instance(agent, "codex", "Alex")
            self.assertIn("can't name it", str(caught.exception))
            self.assertIn("Nothing was changed", str(caught.exception))
            # A name that makes an id T3 doesn't have yet, or the id crewbox makes, goes on as before.
            self.assertEqual(login.named_instance(agent, "codex", "Sam")[0], "codex_sam")
            settings["providerInstances"]["codex_alex"] = {"driver": "codex"}
            self.assertEqual(login.named_instance(agent, "codex", "alex")[0], "codex_alex")


class Choose(unittest.TestCase):
    """`crewbox login
    claude|codex --choose` lists the provider's accounts crewbox signs in by number, so `check` points to it
    instead of to `--as <name>` with a name from T3's settings."""

    def choose(self, settings, driver, answers):
        agent = mock.Mock(home="/home/agentbox")
        agent.path_in_home.side_effect = lambda *p: "/home/agentbox/" + "/".join(p)
        out = io.StringIO()
        with mock.patch.object(login.t3settings, "load", return_value=ui.their_data(settings)), \
                mock.patch.object(login, "is_interactive", return_value=True), \
                mock.patch("crewbox.ui.is_interactive", return_value=True), \
                mock.patch("builtins.input", side_effect=answers), contextlib.redirect_stdout(out):
            chosen = login.choose(agent, driver)
        return chosen, out.getvalue()

    SETTINGS = {"providerInstances": {
        "codex": {"driver": "codex"},
        "codex_alex": {"driver": "codex", "displayName": "Codex (alex)", "config": {"homePath": "~/.codex-alex"}},
        "codex_bo_k": {"driver": "codex", "config": {"homePath": "/home/agentbox/.codex-bo_k"}},
        "codex_other": {"driver": "codex", "config": {"homePath": "/home/agentbox/elsewhere"}},  # not --as's
        "codex_mine": {"driver": "codex"},  # T3's own folder: not --as's
        "claudeAgent_alex": {"driver": "claudeAgent", "config": {"homePath": "/home/agentbox/.claude-alex"}},
    }}

    def test_lists_the_default_and_the_accounts_as_made(self):
        (instance, folder), text = self.choose(self.SETTINGS, "codex", ["0", "4", "2"])
        self.assertEqual(instance.id, "codex_alex")
        self.assertIs(type(instance.id), ui.Checked)  # agentbox's to write: never a word of crewbox's
        self.assertEqual(folder, "/home/agentbox/.codex-alex")
        self.assertIn("1  T3 instance codex (this host's own account)", " ".join(text.split("  ")))
        self.assertIn("T3 has 2 other Codex instance(s) crewbox didn't make", text)
        self.assertIn("Enter a number from 1 to 3", text)
        (instance, _), _ = self.choose(self.SETTINGS, "codex", ["3"])
        self.assertEqual(instance.id, "codex_bo_k")
        (instance, folder), _ = self.choose(self.SETTINGS, "claudeAgent", ["1"])
        self.assertEqual((instance.id, folder), ("claudeAgent_alex", "/home/agentbox/.claude-alex"))

    def test_a_display_name_never_looks_like_crewboxs_note(self):
        # T3's display name is agentbox's to write. Inline after the id it could
        # copy crewbox's own note, so the list shows the id only (T3's pattern: no blank, parenthesis or apostrophe
        # in it), and crewbox's note is the one thing on the list that says "this host's own account", at any width.
        settings = {"providerInstances": {
            "claudeAgent": {"driver": "claudeAgent", "displayName": "Claude"},
            "claudeAgent_bob": {"driver": "claudeAgent", "displayName": "x) (this host's own account",
                                "config": {"homePath": "/home/agentbox/.claude-bob"}},
        }}
        for width in range(20, 201):
            with mock.patch.dict(os.environ, {"COLUMNS": str(width)}):
                (instance, _), text = self.choose(settings, "claudeAgent", ["2"])
            self.assertEqual(instance.id, "claudeAgent_bob")
            flat = " ".join(text.split())
            self.assertEqual(flat.count("this host's own account"), 1, (width, text))
            if width >= 60:  # narrower, the ids go below, on agentbox's marked rows
                self.assertTrue(flat.endswith("1 T3 instance claudeAgent (this host's own account) 2 T3 instance "
                                              "claudeAgent_bob"), (width, flat))
            self.assertNotIn("x)", flat, width)

    def test_needs_a_terminal(self):
        with mock.patch.object(login, "is_interactive", return_value=False), self.assertRaises(CrewboxError):
            login.choose(mock.Mock(home="/home/agentbox"), "codex")

    def test_choose_and_as_are_one_or_the_other(self):
        from crewbox import cli
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli.main(["login", "codex", "--as", "alex", "--choose"])


@unittest.skipUnless(shutil.which("env", path=SYSTEM_PATH) and os.path.exists("/usr/bin/python3"),
                     "needs /usr/bin/env and /usr/bin/python3")
class ChooseRealPaths(unittest.TestCase):
    """`crewbox login codex --choose` for a friend's instance, as `main` runs it, with
    agentbox's real `path_in_home` (earlier tests mocked it to a plain str, so they missed that `path_join` gave the
    marked form as the folder's text, and the login stopped with "a bug in crewbox" before any sign-in). crewbox's
    own helpers run for real, as this user, in the test's own home folder (`direct_argv`), after the real
    argument check (`agentbox._args`, which refuses an argument in agentbox's display form)."""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="crewbox-test-")
        self.addCleanup(shutil.rmtree, self.home, True)
        patcher = mock.patch.object(Agentbox, "argv", direct_argv)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.agent = Agentbox(user="tester", uid=os.geteuid(), gid=os.getegid(), home=self.home)

    def test_a_friends_codex_instance_gets_its_config_at_its_real_path(self):
        settings = {"providerInstances": {
            "codex": {"driver": "codex"},
            "codex_alex": {"driver": "codex", "displayName": "Codex (alex)", "config": {"homePath": "~/.codex-alex"}},
        }}
        out = io.StringIO()
        with mock.patch.object(login.t3settings, "load", return_value=ui.their_data(settings)), \
                mock.patch.object(login, "is_interactive", return_value=True), \
                mock.patch("crewbox.ui.is_interactive", return_value=True), \
                mock.patch("builtins.input", side_effect=["2"]), contextlib.redirect_stdout(out):
            instance, folder = login.choose(self.agent, "codex")
            self.assertEqual(instance.id, "codex_alex")
            self.assertEqual(str.__str__(folder), os.path.join(self.home, ".codex-alex"))  # the path, for the system
            self.assertTrue(f"{folder}".startswith("\x0eagentbox\x1f"))  # on the screen, agentbox's
            login.apply.codex_config(self.agent, folder)  # as `main` calls it for a chosen instance
        with open(os.path.join(self.home, ".codex-alex", "config.toml")) as f:
            self.assertIn("apps = false", f.read())
        self.assertNotIn("a bug in crewbox", out.getvalue())


@unittest.skipUnless(shutil.which("env", path=SYSTEM_PATH), "needs /usr/bin/env")
class Logout(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="crewbox-test-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(self.home, ".local", "bin"))
        with open(os.path.join(self.home, ".local", "bin", "claude"), "w") as f:
            f.write(FAKE_CLAUDE)
        os.chmod(os.path.join(self.home, ".local", "bin", "claude"), 0o755)
        # Never a unit in the developer's own user manager; the stand-ins run directly.
        patcher = mock.patch.object(Agentbox, "argv", direct_argv)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.agent = Agentbox(user="tester", uid=os.geteuid(), gid=os.getegid(), home=self.home)

    def test_secrets_of_that_instance_only_are_deleted(self):
        folder = t3settings.secrets_dir(self.home)
        os.makedirs(folder, mode=0o700)
        mine = t3settings.env_secret_path(self.home, "claudeAgent_alex", t3settings.TOKEN_VAR)
        theirs = t3settings.env_secret_path(self.home, "claudeAgent_alexa", t3settings.TOKEN_VAR)
        hosts = os.path.join(folder, "source-control-Z2l0aHVi-dG9rZW5z.bin")
        for path in (mine, theirs, hosts):
            with open(path, "w") as f:
                f.write("x")
        instance = t3settings.Instance(id="claudeAgent_alex", driver="claudeAgent", display_name=None,
                                       enabled=True, home=os.path.join(self.home, ".claude-alex"))
        with contextlib.redirect_stdout(io.StringIO()):
            logout.delete_secrets(self.agent, instance)
        self.assertFalse(os.path.exists(mine))
        self.assertTrue(os.path.exists(theirs))  # b64url("claudeAgent_alexa") does not start with alex's prefix
        self.assertTrue(os.path.exists(hosts))

    def test_revoke_steps_name_what_was_there(self):
        # Logout says signing out doesn't revoke, with the page for what each instance held.
        with open(os.path.join(self.home, ".local", "bin", "codex"), "w") as f:
            f.write(FAKE_CODEX)
        os.chmod(os.path.join(self.home, ".local", "bin", "codex"), 0o755)
        claude = t3settings.Instance(id="claudeAgent_alex", driver="claudeAgent", display_name=None, enabled=True,
                                     home=os.path.join(self.home, ".claude-alex"), custom_home=True)
        self.assertIn(revoke.CLAUDE_PAGE, logout.revoke_steps(self.agent, claude)[0])
        folder = os.path.join(self.home, ".codex-alex")
        os.makedirs(folder)
        keyed = t3settings.Instance(id="codex_alex", driver="codex", display_name=None, enabled=True, home=folder,
                                    custom_home=True, environment=[{"name": "OPENAI_API_KEY", "value": "",
                                                                    "sensitive": True, "valueRedacted": True}])
        steps = logout.revoke_steps(self.agent, keyed)
        self.assertEqual(len(steps), 1)
        self.assertIn(revoke.OPENAI_KEYS_PAGE, steps[0])
        with open(os.path.join(folder, "auth.json"), "w") as f:
            f.write("Logged in using ChatGPT\n")
        bare = t3settings.Instance(id="codex_alex", driver="codex", display_name=None, enabled=True, home=folder,
                                   custom_home=True)
        steps = logout.revoke_steps(self.agent, bare)
        self.assertEqual(len(steps), 1)
        self.assertIn("help.openai.com/en/articles/20001257", steps[0])
        self.assertNotIn("Log out of all devices\" in ChatGPT", steps[0])

    def test_logout_prints_that_signing_out_doesnt_revoke(self):
        settings = {"providerInstances": {"claudeAgent_alex": {
            "driver": "claudeAgent", "config": {"homePath": os.path.join(self.home, ".claude-alex")}}}}
        os.makedirs(os.path.dirname(t3settings.settings_path(self.home)))
        with open(t3settings.settings_path(self.home), "w") as f:
            json.dump(settings, f)
        os.makedirs(os.path.join(self.home, ".claude-alex"))
        args = mock.Mock(name="alex", yes=True, restart_now=False)
        args.name = "alex"
        out = io.StringIO()
        with mock.patch.object(logout.Agentbox, "lookup", return_value=self.agent), \
                mock.patch.object(self.agent, "require"), \
                mock.patch.object(logout, "Gate", return_value=Gate()), contextlib.redirect_stdout(out):
            self.assertEqual(logout.main(args), 0)
        printed = out.getvalue()
        self.assertIn("Signing out doesn't revoke it", printed)
        self.assertIn(revoke.CLAUDE_PAGE, printed)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".claude-alex")))

    def test_sign_out_uses_the_instance_folder(self):
        folder = os.path.join(self.home, ".claude-alex")
        os.makedirs(folder)
        with open(os.path.join(folder, ".credentials.json"), "w") as f:
            f.write("{}")
        instance = t3settings.Instance(id="claudeAgent_alex", driver="claudeAgent", display_name=None,
                                       enabled=True, home=folder, custom_home=True)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(logout.sign_out(self.agent, instance))
        self.assertFalse(os.path.exists(os.path.join(folder, ".credentials.json")))


if __name__ == "__main__":
    unittest.main()


class Wrapping(unittest.TestCase):
    def test_an_address_is_never_split(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            login.wrap("Signing out doesn't revoke it: Revoke the token that was there at " + revoke.CLAUDE_PAGE
                       + " (claude.ai, Settings, Claude Code); until then it keeps working.", width=80)
        self.assertIn(revoke.CLAUDE_PAGE, out.getvalue())


class LeftoverProviderTables(unittest.TestCase):
    """Login on an instance already routed one way still takes the other way's table out."""

    def test_a_leftover_plan_table_counts_as_a_change(self):
        keyed, _ = codexconfig.set_key_provider("[features]\napps = false\n")
        leftover = keyed + f"\n[model_providers.{codexconfig.PLAN_PROVIDER_ID}]\nname = \"x\"\n"
        agent = mock.Mock()
        agent.read_file.return_value = leftover
        self.assertTrue(login._config_changes(codexconfig.set_key_provider, agent, "/x/config.toml"))
        agent.read_file.return_value = keyed
        self.assertFalse(login._config_changes(codexconfig.set_key_provider, agent, "/x/config.toml"))
        agent.read_file.return_value = 'model_providers = { a = 1 }\n'  # a form crewbox can't rewrite
        self.assertTrue(login._config_changes(codexconfig.set_key_provider, agent, "/x/config.toml"))


class CodexConfigLines(unittest.TestCase):
    """A Codex config's path comes from agentbox's settings, so each line about it has crewbox's own words
    first, and the path inline after them, not as the start of the line (moved below)."""

    def lines(self, text):
        from crewbox import apply, ui
        agent = mock.Mock()
        agent.read_file.return_value = text
        agent.write_file.return_value = None
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            apply.codex_config(agent, ui.Theirs("/home/agentbox/.codex-alex"))
            apply.codex_key_provider(agent, ui.Theirs("/home/agentbox/.codex-alex"))
        return out.getvalue()

    def test_crewboxs_words_come_first(self):
        where = "/home/agentbox/.codex-alex/config.toml"
        printed = self.lines("")
        self.assertIn(f"in {where}", printed)
        self.assertIn(f"updated Codex's config {where}", printed)
        self.assertIn(f"in Codex's config {where}: model_provider", printed)
        keyed, _ = codexconfig.set_key_provider("[features]\napps = false\n")
        printed = self.lines(keyed)
        self.assertIn(f"Codex's config {where} has [features] apps = false", printed)
        self.assertIn(f"Codex's config {where} routes Codex to the API-key provider", printed)
        self.assertNotIn("(below)", printed)
