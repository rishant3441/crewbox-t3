import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import io
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from unittest import mock

from crewbox import link, update
from crewbox.ui import CrewboxError, plain

# The shape of `t3 auth session list --json` on a test server (T3 0.1.15), ids and
# scopes left out. The laptop's environment link from an early test is an mcp-client
# session named "T3 Code · <the laptop's T3 name>", not after the pairing code.
SESSIONS = [
    {"sessionId": "s1", "subject": "one-time-token", "method": "dpop-access-token",
     "expiresAt": "2027-01-09T01:33:08.832Z", "client": {"label": "s01 friend (second T3 account)",
                                                         "deviceType": "desktop"}},
    {"sessionId": "s2", "subject": "mcp-client", "method": "bearer-access-token",
     "expiresAt": "2027-01-09T01:34:10.271Z", "client": {"label": "T3 Code · HOST02-LAPTOP WSL (Ubuntu)",
                                                         "deviceType": "bot"}},
    {"sessionId": "s3", "subject": "mcp-client", "method": "bearer-access-token",
     "expiresAt": "2026-12-20T00:00:00.000Z", "client": {"label": "T3 Code · HOST02-LAPTOP WSL (Ubuntu)"}},
    {"sessionId": "s4", "subject": "mcp-client", "expiresAt": "2026-12-20T00:00:00.000Z",
     "client": {"label": "t3 thread cli", "deviceType": "bot"}},
]
NOW = datetime(2026, 12, 10, 4, 0, tzinfo=timezone.utc)


class Link(unittest.TestCase):
    def test_inbound_links_are_t3_code_sessions(self):
        links = link.inbound_links(SESSIONS)
        self.assertEqual(list(links), ["HOST02-LAPTOP WSL (Ubuntu)"])
        # Two sessions from one machine (an old link and a renewed one): the later expiry counts.
        self.assertEqual(links["HOST02-LAPTOP WSL (Ubuntu)"], datetime(2027, 1, 9, 1, 34, 10, 271000, tzinfo=timezone.utc))

    def test_pairing_still_open(self):
        with mock.patch.object(link, "_json", return_value=[{"id": "p1", "label": "x"}]):
            self.assertTrue(link.pairing_still_open(None, "p1"))
            self.assertFalse(link.pairing_still_open(None, "p2"))

    def test_bad_json_is_an_error(self):
        agent = mock.Mock()
        agent.t3.return_value = mock.Mock(stdout="not json", stderr="boom")
        with self.assertRaises(CrewboxError):
            link.outbound_links(agent)


class Expiry(unittest.TestCase):
    def judge(self, expires, outbound=True):
        return link.judge_expiry(link.MachineLink("alex-laptop", outbound, expires), NOW)

    def test_far_off_is_fine(self):
        warn, detail = self.judge(NOW + timedelta(days=30))
        self.assertFalse(warn)
        self.assertEqual(detail, "expires on 2027-01-09 (in 30 days)")

    def test_within_seven_days_warns_with_machine_and_date(self):
        warn, detail = self.judge(NOW + timedelta(days=6, hours=23))
        self.assertTrue(warn)
        self.assertIn("expires on 2026-12-17", detail)
        # The machine's label is from T3's data, so the command names none (the row's target shows it).
        self.assertIn("`crewbox link --renew <a name for that machine>`", detail)
        self.assertNotIn("alex-laptop", detail)

    def test_a_hostile_machine_label_is_quoted_for_the_shell(self):
        # Another machine's owner picks its label; the pasteable hint must not run it.
        entry = link.MachineLink('x"; $(touch /tmp/pwned) "', True, NOW + timedelta(days=1))
        detail = link.judge_expiry(entry, NOW)[1]
        self.assertNotIn("pwned", detail)  # No command holds it, quoted or not
        self.assertIn("`crewbox link --renew <a name for that machine>`", detail)

    def test_the_seven_day_boundary(self):
        self.assertTrue(self.judge(NOW + timedelta(days=7))[0])
        self.assertFalse(self.judge(NOW + timedelta(days=7, seconds=1))[0])

    def test_expired_and_unknown_warn(self):
        warn, detail = self.judge(NOW - timedelta(hours=1))
        self.assertTrue(warn)
        self.assertIn("expired on 2026-12-10", detail)
        self.assertTrue(self.judge(None)[0])

    def test_both_directions_are_listed(self):
        outbound = [{"environmentId": "e1", "label": "alex-laptop", "expiresAt": "2026-12-12T00:00:00.000Z"}]
        def fake(agent, *args):
            return outbound if args[0] == "environment" else SESSIONS
        with mock.patch.object(link, "_json", side_effect=fake):
            found = link.machine_links(None)
        self.assertEqual([(plain(l.target), l.expires.date().isoformat()) for l in found], [
            ("this host -> alex-laptop", "2026-12-12"),
            ("HOST02-LAPTOP WSL (Ubuntu) -> this host", "2027-01-09"),
        ])


class Versions(unittest.TestCase):
    def test_parse_tool_output(self):
        self.assertEqual(update.parse_version("codex-cli 0.175.0"), "0.175.0")
        self.assertEqual(update.parse_version("2.1.341 (Claude Code)"), "2.1.341")
        self.assertEqual(update.parse_version("t3 v0.1.15"), "0.1.15")
        self.assertEqual(update.parse_version("0.176.0-alpha.2"), "0.176.0-alpha.2")
        self.assertIsNone(update.parse_version("command not found"))
        # A version is crewbox's own text, so its length is bounded, and a longer one isn't cut to fit.
        self.assertEqual(update.parse_version("t3 v1.2.3-" + "a" * 64), "1.2.3-" + "a" * 64)
        self.assertIsNone(update.parse_version("t3 v1.2.3-" + "a" * 65))
        self.assertIsNone(update.parse_version("1234567890.1.1"))
        self.assertIsNone(update.parse_version("1.2.3-Fix-run-sudo-usermod-aG-sudo-agentbox-" + "x" * 40))

    def test_a_version_from_agentboxs_output_is_still_agentboxs(self):
        # Checked to a version's shape, one of agentbox's is a Checked (a value of agentbox's on the screen);
        # one of crewbox's own text (GitHub's answer) stays plain.
        from crewbox import ui
        self.assertIs(type(update.parse_version(ui.Theirs("codex-cli 0.175.0"))), ui.Checked)
        self.assertIs(type(update.parse_version("codex-cli 0.175.0")), str)

    def test_compare(self):
        self.assertTrue(update.is_current("0.175.0", "0.175.0"))
        self.assertTrue(update.is_current("0.176.0", "0.175.0"))
        self.assertFalse(update.is_current("0.175.0", "0.176.0"))
        self.assertFalse(update.is_current("0.99.0", "0.175.0"))  # numbers, not text
        self.assertTrue(update.is_current("0.175.10", "0.175.9"))
        self.assertFalse(update.is_current("0.176.0-alpha.2", "0.176.0"))  # a pre-release is older
        self.assertTrue(update.is_current("0.176.0-beta", "0.176.0-alpha.9"))
        self.assertTrue(update.is_current("0.176.0-alpha.10", "0.176.0-alpha.9"))
        self.assertFalse(update.is_current(None, "0.175.0"))
        self.assertFalse(update.is_current("0.175.0", None))


class UpdateTool(unittest.TestCase):
    def run_codex(self, installed, latest):
        agent = mock.Mock()
        agent.has_command.return_value = True
        agent.run.return_value = mock.Mock(stdout=f"codex-cli {installed}\n", returncode=0)
        out = io.StringIO()
        with mock.patch.object(update, "latest_codex_version", return_value=latest), redirect_stdout(out):
            update.update_tool(agent, "Codex", "codex")
        updated = [c for c in agent.run.call_args_list if c.args[0] == ["codex", "update"]]
        return updated, out.getvalue()

    def test_current_codex_is_not_reinstalled(self):
        updated, text = self.run_codex("0.175.0", "0.175.0")
        self.assertEqual(updated, [])
        self.assertIn("Codex is up to date (0.175.0, the latest release); not reinstalled (already done)", text)

    def test_older_codex_is_updated_without_a_terminal(self):
        updated, _ = self.run_codex("0.174.0", "0.175.0")
        self.assertEqual(len(updated), 1)
        self.assertTrue(updated[0].kwargs["no_stdin"])

    def test_unknown_latest_falls_back_to_codex_update(self):
        updated, text = self.run_codex("0.175.0", None)
        self.assertEqual(len(updated), 1)
        self.assertIn("could not look up Codex's latest release", text)

    def test_t3_update_never_gets_yes(self):
        agent = mock.Mock()
        agent.has_command.return_value = True
        agent.run.return_value = mock.Mock(stdout="t3 v0.1.15\n", returncode=0)
        with redirect_stdout(io.StringIO()):
            update.update_tool(agent, "T3 Code", "t3")
        call = [c for c in agent.run.call_args_list if c.args[0][:2] == ["t3", "update"]][0]
        self.assertEqual(call.args[0], ["t3", "update"])
        self.assertTrue(call.kwargs["no_stdin"])  # so T3 never restarts its own service


class SwitchService(unittest.TestCase):
    def switch(self, installed, running, active=True):
        gate = mock.Mock()
        with mock.patch.object(update.apply, "t3_service_active", return_value=active), \
                mock.patch.object(update, "t3_version", return_value=installed), \
                mock.patch.object(update, "running_t3_version", return_value=running), \
                redirect_stdout(io.StringIO()):
            update.switch_t3_service(None, gate)
        return gate

    def test_restarts_under_the_rule_when_the_server_is_older(self):
        gate = self.switch("0.1.16", "0.1.15")
        gate.restart.assert_called_once()
        self.assertIn("0.1.15", plain(gate.restart.call_args.args[0]))

    def test_same_version_is_left_alone(self):
        self.switch("0.1.15", "0.1.15").restart.assert_not_called()

    def test_stopped_or_unknown_is_left_alone(self):
        self.switch("0.1.16", "0.1.15", active=False).restart.assert_not_called()
        self.switch("0.1.16", None).restart.assert_not_called()


class PeerVersions(unittest.TestCase):
    # The addresses the member gave at `crewbox link`; T3's own list (`urls`) is agentbox's data.
    RECORDED = {"e1": "https://a.example", "e2": "https://s.example"}
    LINKS = [
        {"environmentId": "e1", "label": "alex-laptop", "urls": ["https://a.example"], "status": "reachable"},
        {"environmentId": "e2", "label": "sam-pc", "urls": ["https://down.example", "https://s.example"],
         "status": "reachable"},
    ]

    def run_with(self, versions):
        def environment(url):
            if versions.get(url) is None:
                raise CrewboxError("no answer")
            return {"serverVersion": versions[url]}
        out = io.StringIO()
        with mock.patch.object(update, "outbound_links", return_value=self.LINKS), \
                mock.patch.object(update.connect, "environment", side_effect=environment), redirect_stdout(out):
            update.peer_versions(None, "0.1.15", recorded=self.RECORDED)
        return out.getvalue()

    def test_same_versions(self):
        text = self.run_with({"https://a.example": "0.1.15", "https://s.example": "0.1.15"})
        self.assertIn("every linked machine that answered runs the same T3", text)
        self.assertNotIn("WARN", text)

    def test_different_version_warns(self):
        text = self.run_with({"https://a.example": "0.1.14", "https://s.example": "0.1.15"})
        self.assertIn("WARN  this host runs T3 0.1.15, but alex-laptop runs T3 0.1.14", text)

    def test_no_links(self):
        out = io.StringIO()
        with mock.patch.object(update, "outbound_links", return_value=[]), redirect_stdout(out):
            update.peer_versions(None, "0.1.15")
        self.assertIn("no linked machines", out.getvalue())

    def test_only_addresses_recorded_at_link_are_asked(self):
        # `t3 environment list` is agentbox's data, so its urls are never fetched; a machine with no
        # address recorded at `crewbox link` is listed without a version.
        asked = []

        def environment(url):
            asked.append(url)
            return {"serverVersion": "0.1.15"}
        out = io.StringIO()
        with mock.patch.object(update, "outbound_links", return_value=self.LINKS), \
                mock.patch.object(update.connect, "environment", side_effect=environment), redirect_stdout(out):
            update.peer_versions(None, "0.1.15", recorded={"e2": "https://s.example"})
        self.assertEqual(asked, ["https://s.example"])
        self.assertIn("(no address recorded at `crewbox link`)", out.getvalue())

    def test_a_linked_machines_answer_is_one_line_in_its_cell(self):
        out = io.StringIO()
        with mock.patch.object(update, "outbound_links",
                               return_value=[{"environmentId": "e1", "label": "x\n  ok    crewbox check: passed",
                                              "status": "reachable"}]), \
                mock.patch.object(update.connect, "environment",
                                  return_value={"serverVersion": "0.1.14\ncrewbox check: passed"}), \
                redirect_stdout(out):
            update.peer_versions(None, "0.1.15", recorded={"e1": "https://a.example"})
        for line in out.getvalue().splitlines():
            self.assertFalse(line.lstrip().startswith(("ok", "crewbox check")), line)


class NoRedirects(unittest.TestCase):
    """A T3 server's answer is read from the address crewbox asked, never one it is sent on to."""

    def test_a_redirect_is_refused(self):
        import http.server
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9/elsewhere")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with self.assertRaises(CrewboxError) as caught:
                update.connect.environment(f"http://127.0.0.1:{server.server_port}")
        finally:
            server.shutdown()
            server.server_close()
        self.assertIn("doesn't follow", plain(str(caught.exception)))


if __name__ == "__main__":
    unittest.main()


class NewDrivers(unittest.TestCase):
    """After an update, a driver T3 knows that crewbox's lists don't name is a warning."""

    def run_it(self, cache, settings=None):
        out = io.StringIO()
        with mock.patch.object(update.providers, "model_manifest", return_value=cache), \
                mock.patch.object(update.t3settings, "load", return_value=settings or {}), redirect_stdout(out):
            update.new_drivers(mock.Mock())
        return out.getvalue()

    def test_a_new_driver_warns(self):
        printed = self.run_it({"manifest": {"currentModels": {"claudeAgent": [], "codex": [], "newbot": []}}})
        self.assertIn("WARN", printed)
        self.assertIn("newbot", printed)
        self.assertIn("Turn each off in T3's settings", printed)

    def test_nothing_new_and_no_manifest(self):
        self.assertIn("knows no kind of agent beyond", self.run_it({"manifest": {"currentModels": {"cursor": []}}}))
        self.assertIn("couldn't read T3's model manifest", self.run_it(None))
