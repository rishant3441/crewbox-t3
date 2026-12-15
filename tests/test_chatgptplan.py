"""The parts of the plan-token sign-in that need no account: the link, reading the pasted
address, the checks before an exchange, and how the renewal lifetime is judged. The whole
sign-in, against a fake OpenAI, is in test_login.CodexPlanSignIn."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import base64
import hashlib
import io
import os
import unittest
import urllib.parse
from unittest import mock

from crewbox import chatgptplan, planhelper, revoke, ui
from crewbox.ui import CrewboxError, plain

HOST = "urn:uuid:00000000-0000-4000-8000-000000000000"


def query(url):
    return {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).items()}


class Link(unittest.TestCase):
    def test_first_sign_in_registers_with_crewboxs_name(self):
        attempt = chatgptplan.begin(HOST, None)
        url = attempt.url
        self.assertTrue(url.startswith("https://auth.openai.com/api/accounts/authorize?"))
        q = query(url)
        self.assertEqual(q["client_id"], "dynamic_agent_client")
        self.assertEqual(q["agent_name_hint"], "crewbox")
        self.assertEqual(q["ext_agent_host_id"], HOST)
        self.assertEqual(q["scope"].split(), planhelper.SCOPES.split())
        self.assertEqual(q["resource"], "https://api.openai.com/v1")
        self.assertEqual(q["redirect_uri"], "http://127.0.0.1:1455/auth/callback")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(attempt.verifier.encode()).digest()).rstrip(b"=")
        self.assertEqual(q["code_challenge"], challenge.decode())
        self.assertNotIn(attempt.verifier, url)
        self.assertGreaterEqual(len(attempt.verifier), 43)

    def test_the_registration_is_named_by_host_and_instance(self):
        # "crewbox (<host>, <instance>)", sent only when registering.
        self.assertEqual(chatgptplan.registration_name("host01", "codex_alex"), "crewbox (host01, codex_alex)")
        self.assertEqual(chatgptplan.registration_name("host01.example.net", "codex"), "crewbox (host01, codex)")
        q = query(chatgptplan.begin(HOST, None, "crewbox (host01, codex_alex)").url)
        self.assertEqual(q["agent_name_hint"], "crewbox (host01, codex_alex)")
        self.assertNotIn("agent_name_hint", query(chatgptplan.begin(HOST, "oaiapp_x1", "crewbox (a, b)").url))

    def test_a_name_keeps_to_safe_characters_and_length_or_falls_back(self):
        name = chatgptplan.registration_name("box\u00e9;<script>", "codex_a\"b")
        self.assertEqual(name, "crewbox (boxscript, codex_ab)")
        long = chatgptplan.registration_name("h" * 200, "codex_alex")
        self.assertLessEqual(len(long), chatgptplan.NAME_LIMIT)
        self.assertTrue(long.endswith(", codex_alex)"))
        # And one over 40 characters, which the sign-in link couldn't show inside it.
        self.assertEqual(chatgptplan.registration_name("host01", "x" * 40), "crewbox (host01, " + "x" * 40 + ")")
        for host, instance in (("", "codex"), ("...", "codex"), ("host01", ""), ("host01", "x" * 80),
                               ("host01", "x" * 41)):
            self.assertEqual(chatgptplan.registration_name(host, instance), chatgptplan.APP_NAME, (host, instance))

    def test_the_name_comes_before_the_host_id_as_t3_sends_them(self):
        # T3 0.1.15's own order (CodexChatGptAuth.ts): client_id, agent_name_hint, then
        # ext_agent_host_id; signing in again, no name.
        def keys(url):
            return [key for key, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query)]
        self.assertEqual(keys(chatgptplan.begin(HOST, None, "crewbox (a, b)").url)[:3],
                         ["client_id", "agent_name_hint", "ext_agent_host_id"])
        self.assertEqual(keys(chatgptplan.begin(HOST, "oaiapp_x1").url)[:2], ["client_id", "ext_agent_host_id"])

    def test_a_first_sign_in_link_shows_whole_from_71_columns(self):
        # With the host id and the instance id agentbox's (Checked), as `login codex` builds the
        # link, `say_link` shows it whole at every width from 71 columns, whatever the name's length (up to its 64
        # characters), and says "too narrow" only below some width. In the old order (the name last) it said "too
        # narrow" at 71-77, 85-89 and 106-107 for the longest name, and at 61-63 and 71-72 for codex_alex's.
        from tests.hostile_output import row_problems
        host_id = ui.checked(ui.Theirs(HOST), r"urn:uuid:[0-9a-f-]{36}")
        for host, instance, widths in (("h" * 12, "codex_" + "a" * 34, range(71, 111)),
                                       ("host01-laptop1", "codex_alex", range(57, 91))):
            parts = chatgptplan.registration_parts(host, ui.checked(ui.Theirs(instance), r"[a-zA-Z][a-zA-Z0-9_-]*"))
            line = chatgptplan.begin(host_id, None, parts).link
            narrow = []
            for width in widths:
                out = io.StringIO()
                with mock.patch.dict(os.environ, {"COLUMNS": str(width)}), mock.patch("sys.stdout", out), \
                        mock.patch.object(ui, "_screen", lambda text: text):
                    ui.say_link(line)
                self.assertEqual(row_problems(out.getvalue(), width), [], width)
                if " ".join(ui.TOO_NARROW.split()) in " ".join(out.getvalue().split()):
                    narrow.append(width)
            self.assertEqual(narrow, [w for w in widths if w <= max(narrow, default=0)], (host, instance))
            self.assertLessEqual(max(narrow, default=0), 70, (host, instance))

    def test_signing_in_again_uses_the_saved_client_id(self):
        q = query(chatgptplan.begin(HOST, "oaiapp_x1").url)
        self.assertEqual(q["client_id"], "oaiapp_x1")
        self.assertNotIn("agent_name_hint", q)

    def test_every_attempt_is_new(self):
        a, b = chatgptplan.begin(HOST, None), chatgptplan.begin(HOST, None)
        self.assertNotEqual((a.state, a.nonce, a.verifier), (b.state, b.nonce, b.verifier))


class PastedAddress(unittest.TestCase):
    def setUp(self):
        self.attempt = chatgptplan.begin(HOST, None)
        self.good = {"code": "c0de", "iss": planhelper.ISSUER, "scope": "openid chatgpt.tokens.use.direct",
                     "state": self.attempt.state, "client_id": "oaiapp_abc"}

    def address(self, **changes):
        params = dict(self.good, **changes)
        return chatgptplan.REDIRECT_URI + "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v})

    def test_the_whole_address_a_wrapped_one_or_just_its_query(self):
        for pasted in (self.address(), " " + self.address()[:30] + "\n " + self.address()[30:] + "\n",
                       self.address().split("?", 1)[1]):
            params = chatgptplan.callback_params(pasted)
            self.assertEqual(chatgptplan.check_callback(self.attempt, params), "oaiapp_abc")
            self.assertEqual(params["code"], "c0de")

    def test_something_else_is_refused_without_quoting_it(self):
        for pasted in ("", "hunter2", "http://127.0.0.1:1455/auth/callback", "https://example.com/?code=c0de"):
            with self.assertRaises(CrewboxError) as caught:
                chatgptplan.callback_params(pasted)
            if pasted:
                self.assertNotIn(pasted, str(caught.exception).replace(chatgptplan.REDIRECT_URI, ""))

    def test_checks_before_the_exchange(self):
        cases = ((dict(state="other"), "another sign-in"),
                 (dict(iss="https://evil.example"), "another sign-in server"),
                 (dict(client_id=""), "no client ID"),
                 (dict(client_id="dynamic_agent_client"), "no client ID"),
                 (dict(scope="openid email"), "didn't grant chatgpt.tokens.use.direct"),
                 (dict(code=""), "isn't the address"))
        for changes, words in cases:
            with self.assertRaises(CrewboxError, msg=changes) as caught:
                chatgptplan.check_callback(self.attempt, chatgptplan.callback_params(self.address(**changes)))
            self.assertIn(words, str(caught.exception))
            self.assertNotIn("c0de", str(caught.exception))

    def test_a_declined_consent(self):
        params = chatgptplan.callback_params(f"{chatgptplan.REDIRECT_URI}?error=access_denied&state={self.attempt.state}")
        with self.assertRaises(CrewboxError) as caught:
            chatgptplan.check_callback(self.attempt, params)
        self.assertIn("error=access_denied", str(caught.exception))
        params = chatgptplan.callback_params(f"{chatgptplan.REDIRECT_URI}?error=<script>&state={self.attempt.state}")
        with self.assertRaises(CrewboxError) as caught:
            chatgptplan.check_callback(self.attempt, params)
        self.assertNotIn("<script>", str(caught.exception))

    def test_signing_in_again_keeps_the_saved_client_id(self):
        attempt = chatgptplan.begin(HOST, "oaiapp_saved")
        good = dict(self.good, state=attempt.state)
        del good["client_id"]
        params = chatgptplan.callback_params(chatgptplan.REDIRECT_URI + "?" + urllib.parse.urlencode(good))
        self.assertEqual(chatgptplan.check_callback(attempt, params), "oaiapp_saved")
        params["client_id"] = "oaiapp_other"
        with self.assertRaises(CrewboxError):
            chatgptplan.check_callback(attempt, params)


class Renewal(unittest.TestCase):
    NOW = 1_800_000_000

    def judge(self, days_left):
        facts = {} if days_left is None else {"renewal_ends_at": self.NOW + days_left * 86400}
        return chatgptplan.judge_renewal(facts, "crewbox login codex --as alex", now=self.NOW)

    def test_seven_days(self):
        self.assertFalse(self.judge(20)[0])
        self.assertIn("renews itself while in use", self.judge(20)[1])
        warn, detail = self.judge(6.5)
        self.assertTrue(warn)
        self.assertIn("`crewbox login codex --as alex`", detail)
        warn, detail = self.judge(-1)
        self.assertTrue(warn)
        self.assertIn("--new-token", detail)
        self.assertTrue(self.judge(None)[0])

    def test_login_commands(self):
        self.assertEqual(chatgptplan.login_command("codex"), "crewbox login codex")
        # A friend's instance id is agentbox's to write, so the command asks which by number.
        self.assertEqual(chatgptplan.login_command("codex_alex"), "crewbox login codex --choose")


class RevokeWording(unittest.TestCase):
    def test_what_crewbox_did(self):
        def said(*args):  # what the screen shows (OpenAI's answer, from the helper, is a Theirs value)
            return plain(revoke.chatgpt_plan_revoked(*args))
        self.assertIn("OpenAI refused it (token_revoked)",
                      said({"present": True, "revoke_status": 200, "confirmed": True, "checked_for_s": 0}))
        self.assertIn("OpenAI refused it 2 s later",
                      said({"present": True, "revoke_status": 200, "confirmed": True, "checked_for_s": 2}))
        self.assertIn("still worked 30 s later",
                      said({"present": True, "revoke_status": 200, "confirmed": False, "checked_for_s": 30}))
        self.assertIn("didn't confirm", said({"present": True, "revoke_status": 200, "confirmed": None}))
        kept = said({"present": True, "revoke_status": 500, "revoke_error": "HTTP 500", "confirmed": None,
                     "deleted": False}, "crewbox logout alex")
        self.assertIn("couldn't revoke it (HTTP 500)", kept)
        self.assertIn("kept it on this host", kept)
        self.assertIn("`crewbox logout alex` tries again", kept)
        self.assertNotIn("deleted it", kept)
        self.assertIn("no plan token", said({"present": False}))

    def test_how_to_be_sure(self):
        text = revoke.chatgpt_plan()
        self.assertIn("Settings → Security and login → Login connections → crewbox (<host>, <instance>)", text)
        self.assertIn("→ Remove access", text)
        self.assertIn("Connected App Limits doesn't revoke it", text)


class Helper(unittest.TestCase):
    def test_a_failure_shows_the_helpers_words_and_exit(self):
        agent = mock.Mock(home="/home/agentbox")
        agent.python.return_value = mock.Mock(returncode=1, stdout="", stderr="crewbox: boom\n")
        with self.assertRaises(CrewboxError) as caught:
            chatgptplan.status(agent, "codex")
        self.assertIn("exit 1", str(caught.exception))
        self.assertIn("boom", plain(str(caught.exception)))
        source, args = agent.python.call_args[0]
        self.assertEqual(source, chatgptplan.helper_source())
        self.assertEqual(args[:3], ["status", "--store", "/home/agentbox/.config/crewbox/chatgpt-plan"])


class CallFailure(unittest.TestCase):
    """What `check` says when a plan token's test call didn't answer."""

    LOGIN = "crewbox login codex --as alex"

    def test_a_token_openai_refuses_says_sign_in_again(self):
        # Disconnected under Login connections; 401 token_revoked, refresh 400.
        for call in ({"call_ok": False, "call_code": "token_revoked", "call_detail": "HTTP 401, token_revoked"},
                     {"call_ok": False, "renew_error": "HTTP 400, invalid_grant",
                      "call_detail": "not made: the access token has expired and renewing it failed"}):
            text = chatgptplan.call_failure(call, self.LOGIN)
            self.assertIn("OpenAI refuses the token", text)
            self.assertIn("Login connections", text)
            self.assertIn(f"Sign in again with `{self.LOGIN}`", text)

    def test_the_usage_switch_names_the_page_not_a_new_sign_in(self):
        text = chatgptplan.call_failure({"call_ok": False, "call_code": chatgptplan.USAGE_LIMIT_CODE,
                                         "call_detail": "the answer failed"}, self.LOGIN)
        self.assertIn("Settings → Usage → Connected App Limits", text)
        self.assertNotIn("Sign in again", text)

    def test_anything_else_says_it_cant_show_the_token_works(self):
        text = chatgptplan.call_failure({"call_ok": False, "call_detail": "OpenAI unreachable"}, self.LOGIN)
        self.assertIn("OpenAI unreachable", plain(text))
        self.assertIn("can't show the token works", text)


if __name__ == "__main__":
    unittest.main()
