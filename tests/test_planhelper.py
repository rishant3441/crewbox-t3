"""crewbox's ChatGPT plan-token helper, run as Codex and crewbox run it: a separate
`python3 -I` process, against a fake OpenAI on 127.0.0.1 (tests/fake_openai.py).

What it must do: hand Codex the access token through a pipe only, renewed when due; let only
one of several concurrent calls renew (refresh tokens rotate); fail with a clear message and
no token text; report facts, never tokens; revoke with the refresh token and see OpenAI refuse
the access token afterwards; keep everything mode 600 in a folder only its owner can open.
"""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import json
import os
import pty
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from crewbox import planhelper
from tests.fake_openai import PLAN_SCOPES, FakeOpenAI, jwt

CLIENT = "oaiapp_fake123"


class Helper(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="crewbox-test-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.store = os.path.join(self.tmp, "home", ".config", "crewbox", "chatgpt-plan")
        self.fake = FakeOpenAI()
        self.addCleanup(self.fake.close)
        self.outputs = []

    def run_helper(self, command, *args, input=None, stdout=subprocess.PIPE):
        result = subprocess.run(
            [sys.executable, "-I", planhelper.__file__, command, "--store", self.store,
             "--auth-base", self.fake.base, "--api-base", self.fake.api, *args],
            input=input, stdout=stdout, stderr=subprocess.PIPE, text=True, timeout=60)
        self.outputs += [result.stdout or "", result.stderr or ""]
        return result

    def record(self, **changes):
        at = time.time()
        base = {"version": 1, "instance": "codex", "issuer": planhelper.ISSUER, "client_id": CLIENT,
                "ext_agent_host_id": "urn:uuid:00000000-0000-4000-8000-000000000000", "subject": "user-fake",
                "signed_in_at": at, "refreshed_at": None, "refresh_count": 0, "last_error": None}
        record = planhelper.apply_tokens(base, self.fake.signed_in(), at)
        record.update(changes)
        return record

    def store_record(self, record, instance="codex"):
        result = self.run_helper("store", "--instance", instance, input=json.dumps(record))
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def saved(self, instance="codex"):
        with open(planhelper.record_path(self.store, instance)) as f:
            return json.load(f)

    def assert_no_token_shown(self):
        log = os.path.join(self.store, "helper.log")
        shown = "".join(self.outputs[1::2])  # stderr; stdout of `token` is the token, by design
        shown += "".join(o for i, o in enumerate(self.outputs[0::2]) if not o.startswith("eyJ"))
        if os.path.exists(log):
            with open(log) as f:
                shown += f.read()
        for token in self.fake.all_tokens():
            self.assertNotIn(token, shown)
            self.assertNotIn(token[-12:], shown)

    # --- store and status ---------------------------------------------------------------------

    def test_a_record_is_private_and_reported_without_tokens(self):
        facts = self.store_record(self.record())
        self.assertTrue(facts["present"])
        self.assertTrue(facts["plan_scope"])
        self.assertEqual(facts["mode"], "600")
        self.assertEqual(facts["client_id"], CLIENT)
        self.assertIn(planhelper.PLAN_SCOPE, facts["claim_scopes"])
        self.assertAlmostEqual(facts["renewal_ends_at"] - time.time(), 30 * 86400, delta=60)
        self.assertEqual(stat.S_IMODE(os.stat(self.store).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(planhelper.record_path(self.store, "codex")).st_mode), 0o600)
        everything = json.loads(self.run_helper("status").stdout)["records"]
        self.assertEqual(sorted(everything), ["codex"])
        self.assertFalse(json.loads(self.run_helper("status", "--instance", "codex_bo").stdout)["present"])
        self.assert_no_token_shown()

    def test_a_token_without_the_plan_scope_in_its_claims_is_reported(self):
        record = self.record()
        claims = planhelper.jwt_payload(record["access_token"])
        claims["scope"] = "openid email"
        record["access_token"] = jwt(claims)
        facts = self.store_record(record)
        self.assertFalse(facts["plan_scope"])  # the record's scopes say yes; the token's own claims say no
        self.assertEqual(facts["claim_scopes"], ["email", "openid"])

    def test_a_record_without_tokens_is_refused(self):
        record = self.record()
        del record["refresh_token"]
        result = self.run_helper("store", "--instance", "codex", input=json.dumps(record))
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(os.path.exists(planhelper.record_path(self.store, "codex")))

    def test_instance_ids_cannot_leave_the_store(self):
        for bad in ("../codex", "codex/x", ".codex", ""):
            result = self.run_helper("status", "--instance", bad)
            self.assertNotEqual(result.returncode, 0, bad)

    # --- token: what Codex runs ---------------------------------------------------------------

    def test_a_token_that_isnt_due_is_handed_out_as_it_is(self):
        record = self.record()
        self.store_record(record)
        result = self.run_helper("token", "--instance", "codex")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, record["access_token"] + "\n")
        self.assertEqual(self.fake.paths("/api/accounts/oauth/token"), [])
        self.assert_no_token_shown()

    def test_a_due_token_is_renewed_first(self):
        record = self.record(expires_at=time.time() + 60)  # what was done to force it: the record says expiring
        self.store_record(record)
        result = self.run_helper("token", "--instance", "codex")
        self.assertEqual(result.returncode, 0, result.stderr)
        new = self.saved()
        self.assertEqual(result.stdout, new["access_token"] + "\n")
        self.assertNotEqual(new["access_token"], record["access_token"])
        self.assertNotEqual(new["refresh_token"], record["refresh_token"])  # rotated
        self.assertGreater(new["refresh_issued_at"], record["refresh_issued_at"] - 1)
        self.assertEqual(new["refresh_count"], 1)
        self.assertIsNone(new["last_error"])
        sent = self.fake.paths("/api/accounts/oauth/token")
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["data"], {"grant_type": "refresh_token", "client_id": CLIENT,
                                           "refresh_token": record["refresh_token"],
                                           "resource": "https://api.openai.com/v1"})
        with open(os.path.join(self.store, "helper.log")) as f:
            log = f.read()
        self.assertIn("refresh token replaced yes", log)
        self.assertIn("fields access_token,earliest_refresh_at,expires_in,refresh_token,scope,token_type", log)
        self.assert_no_token_shown()

    def test_openais_earliest_refresh_time_makes_a_token_due(self):
        record = self.record()
        self.assertFalse(planhelper.due(record, time.time()))
        self.assertTrue(planhelper.due(record, record["earliest_refresh_at"] + 1))
        self.assertTrue(planhelper.due(dict(record, earliest_refresh_at=None, expires_at=time.time() + 500),
                                       time.time()))
        self.assertTrue(planhelper.due({}, time.time()))

    def test_concurrent_turns_renew_once(self):
        self.store_record(self.record(expires_at=time.time() + 60))
        self.fake.refresh_delay = 0.5
        results = []

        def turn():
            results.append(self.run_helper("token", "--instance", "codex"))

        threads = [threading.Thread(target=turn) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual([r.returncode for r in results], [0, 0, 0], [r.stderr for r in results])
        self.assertEqual(len(self.fake.paths("/api/accounts/oauth/token")), 1)
        self.assertEqual({r.stdout for r in results}, {self.saved()["access_token"] + "\n"})

    def test_a_failed_renewal_of_an_expired_token_says_why_without_token_text(self):
        record = self.record(expires_at=time.time() + 60)
        self.store_record(record)
        self.fake.refresh_fails = True
        result = self.run_helper("token", "--instance", "codex")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("could not be renewed (HTTP 400, invalid_grant)", result.stderr)
        self.assertIn("Login connections", result.stderr)
        self.assertIn("crewbox login codex --new-token", result.stderr)
        self.assertEqual(self.saved()["last_error"], "HTTP 400, invalid_grant")
        self.assert_no_token_shown()

    def test_a_failed_renewal_hands_out_a_token_that_still_works(self):
        record = self.record()
        record["earliest_refresh_at"] = time.time() - 1  # due, with most of the hour left
        self.store_record(record)
        self.fake.refresh_fails = True
        result = self.run_helper("token", "--instance", "codex")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, record["access_token"] + "\n")

    def test_no_record_says_how_to_sign_in(self):
        result = self.run_helper("token", "--instance", "codex_bo")
        self.assertEqual(result.returncode, 1)
        self.assertIn("crewbox login codex --choose", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_the_token_is_never_written_to_a_terminal(self):
        self.store_record(self.record())
        leader, follower = pty.openpty()
        try:
            result = self.run_helper("token", "--instance", "codex", stdout=follower)
            os.set_blocking(leader, False)
            try:
                written = os.read(leader, 4096)
            except BlockingIOError:
                written = b""
        finally:
            os.close(leader)
            os.close(follower)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(written, b"")
        self.assertIn("only to a pipe", result.stderr)

    # --- renew --------------------------------------------------------------------------------

    def test_renew_only_when_due_close_to_the_end_or_forced(self):
        self.store_record(self.record())
        facts = json.loads(self.run_helper("renew", "--instance", "codex").stdout)
        self.assertFalse(facts["renewed"])
        self.assertEqual(self.fake.paths("/api/accounts/oauth/token"), [])
        self.store_record(self.record(refresh_issued_at=time.time() - 25 * 86400))
        facts = json.loads(self.run_helper("renew", "--instance", "codex", "--within-days", "7").stdout)
        self.assertTrue(facts["renewed"])
        self.assertAlmostEqual(facts["renewal_ends_at"] - time.time(), 30 * 86400, delta=60)
        facts = json.loads(self.run_helper("renew", "--instance", "codex", "--force").stdout)
        self.assertTrue(facts["renewed"])
        self.assertEqual(facts["refresh_count"], 2)
        self.assert_no_token_shown()

    def test_check_tries_the_token_once_without_renewing(self):
        self.store_record(self.record())
        facts = json.loads(self.run_helper("renew", "--instance", "codex", "--check").stdout)
        self.assertEqual((facts["renewed"], facts["check_status"], facts["check_code"]), (False, 200, None))
        self.fake.revoke_all()  # Remove access ends the access token at once
        facts = json.loads(self.run_helper("renew", "--instance", "codex", "--check").stdout)
        self.assertEqual((facts["check_status"], facts["check_code"]), (401, "token_revoked"))
        self.assertEqual(self.fake.paths("/api/accounts/oauth/token"), [])
        self.assert_no_token_shown()

    def test_a_refused_renewal_is_reported(self):
        self.store_record(self.record())
        self.fake.revoke_all()  # Remove access in ChatGPT's settings
        facts = json.loads(self.run_helper("renew", "--instance", "codex", "--force").stdout)
        self.assertFalse(facts["renewed"])
        self.assertEqual(facts["renew_error"], "HTTP 400, invalid_grant")

    def test_a_refresh_token_that_isnt_replaced_keeps_its_lifetime(self):
        record = self.record(refresh_issued_at=1000.0)
        same = {"access_token": record["access_token"], "refresh_token": record["refresh_token"], "expires_in": 3600}
        self.assertEqual(planhelper.apply_tokens(record, same, 5000.0)["refresh_issued_at"], 1000.0)
        new = dict(same, refresh_token="rt_other", earliest_refresh_at="2026-12-10T12:00:00Z")
        applied = planhelper.apply_tokens(record, new, 5000.0)
        self.assertEqual(applied["refresh_issued_at"], 5000.0)

    # --- revoke -------------------------------------------------------------------------------

    def test_revoke_uses_the_refresh_token_confirms_and_deletes(self):
        record = self.record()
        self.store_record(record)
        out = json.loads(self.run_helper("revoke", "--instance", "codex").stdout)
        self.assertEqual(out["revoke_status"], 200)
        self.assertIs(out["confirmed"], True)
        self.assertEqual(out["check_code"], "token_revoked")
        self.assertTrue(out["deleted"])
        self.assertEqual(self.fake.paths("/api/accounts/oauth/revoke")[0]["data"],
                         {"token": record["refresh_token"], "token_type_hint": "refresh_token", "client_id": CLIENT})
        self.assertFalse(os.path.exists(planhelper.record_path(self.store, "codex")))
        self.assertFalse(os.path.exists(planhelper.lock_path(self.store, "codex")))
        self.assertFalse(json.loads(self.run_helper("revoke", "--instance", "codex").stdout)["present"])
        self.assert_no_token_shown()

    def test_revoke_waits_for_openai_to_refuse_the_token(self):
        # host01: the access token still answered 200 in the same second as the revocation.
        self.store_record(self.record())
        self.fake.revoke_lag = 1
        out = json.loads(self.run_helper("revoke", "--instance", "codex").stdout)
        self.assertIs(out["confirmed"], True)
        self.assertEqual(out["checks"], 2)
        self.assertGreaterEqual(out["checked_for_s"], 2)
        self.assertEqual(len(self.fake.paths("/v1/models")), 2)

    def test_a_revocation_without_a_200_keeps_the_record(self):
        # The token may still work, so crewbox keeps it to revoke it later.
        self.store_record(self.record())
        self.fake.revoke_fails = True
        out = json.loads(self.run_helper("revoke", "--instance", "codex").stdout)
        self.assertEqual((out["revoke_status"], out["deleted"]), (503, False))
        self.assertTrue(os.path.exists(planhelper.record_path(self.store, "codex")))
        self.fake.revoke_fails = False
        out = json.loads(self.run_helper("revoke", "--instance", "codex").stdout)
        self.assertEqual((out["revoke_status"], out["deleted"]), (200, True))
        self.assertFalse(os.path.exists(planhelper.record_path(self.store, "codex")))
        # Nothing to revoke with (a record edited by hand: store refuses one): deleted, since no retry could
        # revoke it.
        record = self.record()
        del record["refresh_token"]
        with open(planhelper.record_path(self.store, "codex"), "w") as f:
            json.dump(record, f)
        out = json.loads(self.run_helper("revoke", "--instance", "codex").stdout)
        self.assertEqual((out["revoke_status"], out["deleted"]), (None, True))

    def test_revoke_says_when_openai_didnt_confirm(self):
        record = self.record()
        record["access_token"] = jwt({"scope": PLAN_SCOPES, "exp": 1})  # one OpenAI doesn't know any more
        self.store_record(record)
        out = json.loads(self.run_helper("revoke", "--instance", "codex").stdout)
        self.assertIsNone(out["confirmed"])
        self.assertTrue(out["deleted"])

    # --- the rest -----------------------------------------------------------------------------

    def test_the_host_id_is_made_once(self):
        first = json.loads(self.run_helper("host-id").stdout)
        second = json.loads(self.run_helper("host-id").stdout)
        self.assertRegex(first["host_id"], r"^urn:uuid:[0-9a-f-]{36}$")
        self.assertEqual(first["host_id"], second["host_id"])
        self.assertEqual((first["created"], second["created"]), (True, False))
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.store, "host_id")).st_mode), 0o600)

    # --- probe: the test call `crewbox check` makes ---------------------------------------

    def probe(self, instance="codex"):
        result = self.run_helper("probe", "--instance", instance, "--model", "gpt-6-luna")
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_probe_makes_one_tool_less_call_with_the_stored_token(self):
        record = self.record()
        self.store_record(record)
        facts = self.probe()
        self.assertEqual((facts["call_ok"], facts["call_code"], facts["renewed"]), (True, None, False))
        self.assertEqual(facts["call_detail"], "gpt-6-luna answered with text")
        sent = self.fake.paths("/v1/responses")
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["auth"], "Bearer " + record["access_token"])
        self.assertNotIn("tools", sent[0]["data"])
        self.assertEqual(self.fake.paths("/api/accounts/oauth/token"), [])  # not due: not renewed
        with open(os.path.join(self.store, "helper.log")) as f:
            self.assertIn("codex probe: answered (gpt-6-luna answered with text)", f.read())
        self.assert_no_token_shown()

    def test_probe_fails_on_a_token_removed_in_chatgpt(self):
        # The owner disconnected crewbox under Login connections; the record's facts were
        # unchanged, and OpenAI refused the access token and the refresh.
        self.store_record(self.record())
        before = self.saved()
        self.fake.revoke_all()
        facts = self.probe()
        self.assertTrue(facts["plan_scope"])  # what check judged on before: still fine
        self.assertEqual((facts["call_ok"], facts["call_code"]), (False, "token_revoked"))
        self.assertEqual(facts["call_detail"], "HTTP 401, token_revoked")
        self.assertEqual(self.saved(), before)
        self.assert_no_token_shown()

    def test_probe_renews_a_due_token_before_the_call(self):
        record = self.record(expires_at=time.time() + 60)
        self.store_record(record)
        facts = self.probe()
        self.assertEqual((facts["renewed"], facts["call_ok"]), (True, True))
        new = self.saved()
        self.assertNotEqual(new["access_token"], record["access_token"])
        self.assertEqual(self.fake.paths("/v1/responses")[0]["auth"], "Bearer " + new["access_token"])
        self.assert_no_token_shown()

    def test_probe_makes_no_call_when_an_expired_token_cant_be_renewed(self):
        self.store_record(self.record(expires_at=time.time() + 60))
        self.fake.revoke_all()
        facts = self.probe()
        self.assertEqual((facts["renewed"], facts["renew_error"]), (False, "HTTP 400, invalid_grant"))
        self.assertFalse(facts["call_ok"])
        self.assertIn("not made", facts["call_detail"])
        self.assertEqual(self.fake.paths("/v1/responses"), [])
        self.assert_no_token_shown()

    def test_probe_reports_the_usage_switch(self):
        self.store_record(self.record())
        self.fake.usage_limited = 1
        facts = self.probe()
        self.assertEqual((facts["call_ok"], facts["call_code"]),
                         (False, "subscription_sharing_usage_limit_exceeded"))

    def test_probe_without_a_record(self):
        facts = self.probe()
        self.assertFalse(facts["present"])
        self.assertNotIn("call_ok", facts)
        self.assertEqual(self.fake.paths("/v1/responses"), [])

    def test_probe_refuses_a_model_name_that_isnt_one(self):
        self.store_record(self.record())
        result = self.run_helper("probe", "--instance", "codex", "--model", "gpt 6; rm")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.fake.paths("/v1/responses"), [])

    def test_openais_error_messages_are_never_shown(self):
        raw = json.dumps({"error": {"code": "token_revoked", "message": "token eyJhbGci... was revoked"}}).encode()
        self.assertEqual(planhelper.describe_failure(401, raw), "HTTP 401, token_revoked")
        self.assertEqual(planhelper.error_code(b'{"error": "invalid grant with secret rt_abc"}'), "")


class KeyProbe(unittest.TestCase):
    """`key-probe`: one tool-less call with a key from T3's secret store, as agentbox."""

    setUp = Helper.setUp
    run_helper = Helper.run_helper

    def test_a_key_the_api_takes_answers_and_never_appears(self):
        # The fake takes its own access tokens as bearers; one stands in for an API key here.
        key = self.fake.signed_in()["access_token"]
        os.makedirs(self.store, mode=0o700)
        secret = os.path.join(self.tmp, "provider-env-key.bin")
        with open(secret, "w") as f:
            f.write(key + "\n")
        result = self.run_helper("key-probe", "--instance", "codex_alex", "--secret-file", secret)
        out = json.loads(result.stdout)
        self.assertEqual((out["present"], out["call_ok"]), (True, True), out)
        self.assertEqual(len(self.fake.paths("/v1/responses")), 1)
        self.assertEqual(self.fake.paths("/v1/responses")[0]["auth"], "Bearer " + key)
        self.assertNotIn(key, "".join(self.outputs))
        with open(os.path.join(self.store, "helper.log")) as f:
            self.assertNotIn(key, f.read())

    def test_a_refused_key_and_a_missing_one(self):
        secret = os.path.join(self.tmp, "provider-env-key.bin")
        with open(secret, "w") as f:
            f.write("sk-proj-" + "x" * 40)
        out = json.loads(self.run_helper("key-probe", "--instance", "codex", "--secret-file", secret).stdout)
        self.assertFalse(out["call_ok"])
        self.assertTrue(out["call_detail"].startswith("HTTP 401"))
        out = json.loads(self.run_helper("key-probe", "--instance", "codex", "--secret-file",
                                         os.path.join(self.tmp, "none.bin")).stdout)
        self.assertEqual((out["present"], out["call_ok"]), (False, False))
        self.assertEqual(len(self.fake.paths("/v1/responses")), 1)  # no call without a key
        self.assertNotEqual(self.run_helper("key-probe", "--instance", "codex").returncode, 0)


class TestCall(unittest.TestCase):
    """The one Responses call with no tools that proves a token works."""

    def setUp(self):
        self.fake = FakeOpenAI()
        self.addCleanup(self.fake.close)
        self.access = self.fake.signed_in()["access_token"]

    def test_text_and_completed_passes(self):
        result = planhelper.test_call(self.access, self.fake.api, "gpt-6-luna")
        self.assertTrue(result["ok"], result)
        body = self.fake.paths("/v1/responses")[0]["data"]
        self.assertEqual(body["model"], "gpt-6-luna")
        self.assertIs(body["store"], False)
        self.assertNotIn("tools", body)
        self.assertIn("Do not call tools", body["input"][0]["content"])

    def test_a_tool_item_fails(self):
        self.fake.tool_item = True
        result = planhelper.test_call(self.access, self.fake.api, "gpt-6-luna")
        self.assertFalse(result["ok"])
        self.assertIn("function_call", result["detail"])

    def test_the_usage_switch_code_is_returned(self):
        self.fake.usage_limited = 1
        result = planhelper.test_call(self.access, self.fake.api, "gpt-6-luna")
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "subscription_sharing_usage_limit_exceeded")

    def test_a_revoked_token_fails_with_its_code(self):
        self.fake.revoke_all()
        result = planhelper.test_call(self.access, self.fake.api, "gpt-6-luna")
        self.assertEqual((result["ok"], result["code"]), (False, "token_revoked"))
        self.assertNotIn("xyz", result["detail"])  # the fake's message


if __name__ == "__main__":
    unittest.main()


class Words(unittest.TestCase):
    def test_a_trailing_newline_is_not_a_word(self):
        # With `$` and .match, "x\n" passed as a word.
        self.assertIsNone(planhelper._WORD.fullmatch("usage_limit\n"))
        self.assertIsNotNone(planhelper._WORD.fullmatch("usage_limit"))
