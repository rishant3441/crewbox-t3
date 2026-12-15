"""`crewbox devices`: list what's signed in to T3, sign one out by number after asking."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import argparse
import contextlib
import io
import subprocess
import unittest
from unittest import mock

from crewbox import cli, devices
from crewbox.ui import CrewboxError, plain

PHONE = {"sessionId": "sess-phone-1", "method": "dpop-access-token", "subject": "one-time-token",
         "client": {"label": "crewbox pair", "deviceType": "mobile", "os": "iOS", "browser": "Safari",
                    "ipAddress": "203.0.113.7"},
         "connected": False, "issuedAt": "2026-12-10T06:44:00.000Z", "expiresAt": "2027-01-10T04:03:00.000Z",
         "lastConnectedAt": "2026-12-11T04:03:00.000Z"}
CONNECT = {"sessionId": "sess-connect-2", "method": "dpop-access-token", "subject": "cloud-connect",
           "client": {"label": "T3 Connect"}, "connected": True, "issuedAt": "2026-12-11T05:00:00.000Z",
           "expiresAt": "2026-12-11T06:00:00.000Z", "lastConnectedAt": None}
OLD = {"sessionId": "sess-old-3", "method": "dpop-access-token", "subject": "one-time-token",
       "client": {"label": "alex's laptop"}, "connected": False, "issuedAt": "2026-12-01T10:00:00.000Z",
       "expiresAt": "2026-12-31T10:00:00.000Z", "lastConnectedAt": "2026-12-01T11:00:00.000Z"}
LINK = {"sessionId": "sess-link-4", "subject": "mcp-client", "client": {"label": "T3 Code · alex-laptop"},
        "connected": False, "issuedAt": "2026-12-05T10:00:00.000Z", "expiresAt": "2027-03-05T10:00:00.000Z"}


class FakeAgent:
    user = "agentbox"

    def __init__(self, answer="Revoked session {id}.\n", code=0):
        self.calls = []
        self.answer, self.code = answer, code

    def require(self):
        pass

    def t3(self, *args, timeout=None, **_):
        self.calls.append(list(args))
        return subprocess.CompletedProcess(args, self.code, self.answer.format(id=args[-1]), "")


class Devices(unittest.TestCase):
    def run_main(self, listed, inputs=(), interactive=True, confirm=True, agent=None):
        agent = agent or FakeAgent()
        batches = [list(b) for b in listed]
        out = io.StringIO()
        with mock.patch.object(devices.Agentbox, "lookup", return_value=agent), \
                mock.patch.object(devices, "sessions", side_effect=lambda a: batches.pop(0) if len(batches) > 1
                                  else batches[0]), \
                mock.patch.object(devices, "is_interactive", return_value=interactive), \
                mock.patch("builtins.input", side_effect=list(inputs)), \
                mock.patch.object(devices, "confirm", return_value=confirm) as asked, \
                contextlib.redirect_stdout(out):
            devices.main(argparse.Namespace(command="devices"))
        return out.getvalue(), agent, asked

    def test_the_command_exists(self):
        self.assertEqual(cli.COMMANDS[("devices",)], "devices")
        self.assertEqual(cli.build_parser().parse_args(["devices"]).command, "devices")

    def test_listed_newest_use_first_with_no_ids_or_addresses(self):
        text, agent, _ = self.run_main([[OLD, PHONE, LINK, CONNECT]], interactive=False)
        lines = [l for l in text.splitlines() if l[:1].isdigit()]
        self.assertEqual([l.split()[1:3] for l in lines], [["T3", "Connect"], ["paired", "device"],
                                                           ["machine", "link"], ["paired", "device"]])
        self.assertIn("connected now", lines[0])
        # agentbox's values in quotes they can't end, so none
        # reads as crewbox's own note ("no label", "not recorded", a kind).
        self.assertIn("'mobile', 'iOS', 'Safari'", lines[1])
        self.assertIn('"alex\'s laptop"', lines[3])
        for hidden in ("sess-", "203.0.113.7"):
            self.assertNotIn(hidden, text)
        self.assertIn("in a terminal to sign one out", text)
        self.assertEqual(agent.calls, [])

    def test_no_value_of_agentboxs_reads_as_a_note_of_crewboxs(self):
        # A label, a device or a kind T3's
        # data holds that copies crewbox's own words ("no label", "not recorded", "T3 Connect device") is shown in
        # quotes, so it can't pass for crewbox's note; and an unknown kind that copies a real one gets no warning of it.
        forged = {"sessionId": "sess-x", "subject": "T3 Connect device", "connected": False,
                  "client": {"label": "no label", "deviceType": "not recorded"}, "issuedAt": "2026-12-01T10:00:00.000Z"}
        row = devices.rows([forged])[0]
        self.assertEqual([plain(cell) for cell in row[1:4]], ["'T3 Connect device'", "'no label'", "'not recorded'"])
        self.assertNotEqual(devices.kind(forged), "T3 Connect device")
        for cell in row[1:4]:
            self.assertTrue(plain(cell).startswith(("'", '"')), cell)

    def test_a_machine_links_use_is_not_recorded_not_never(self):
        # T3 sets lastConnectedAt only on a live connection (ws.ts's markConnected); a machine link sends requests.
        text, _, _ = self.run_main([[LINK, PHONE]], interactive=False)
        line = next(l for l in text.splitlines() if "machine link" in l)
        self.assertIn("not recorded", line)
        self.assertNotIn("never", line)
        self.assertIn('shows "not recorded"', text)
        text, _, _ = self.run_main([[PHONE]], interactive=False)
        self.assertNotIn("not recorded", text)
        never = dict(PHONE, lastConnectedAt=None)
        self.assertIn("never", devices.rows([never])[0][5])  # a paired device that never connected says so

    def test_cancel_signs_nothing_out(self):
        text, agent, asked = self.run_main([[PHONE, OLD]], inputs=[""])
        self.assertIn("Nothing was signed out", text)
        self.assertEqual(agent.calls, [])
        asked.assert_not_called()
        text, agent, _ = self.run_main([[PHONE, OLD]], inputs=["2"], confirm=False)  # picked, then said no
        self.assertIn("Nothing was signed out", text)
        self.assertEqual(agent.calls, [])

    def test_a_number_then_yes_revokes_that_session(self):
        text, agent, asked = self.run_main([[PHONE, OLD], [PHONE]], inputs=["9", "x", "2"])
        self.assertIn("Enter a number from 1 to 2", text)
        self.assertEqual(agent.calls, [["auth", "session", "revoke", "sess-old-3"]])
        self.assertIn('signed out 2 (paired device "alex\'s laptop"', text)
        self.assertIn("until it's paired again", text)
        self.assertNotIn("sess-old-3", text)
        self.assertEqual(sum(1 for l in text.splitlines() if l[:1].isdigit()), 3)  # listed again after: 2 + 1

    def test_a_t3_connect_device_says_what_goes_with_it(self):
        text, agent, _ = self.run_main([[CONNECT]], inputs=["1"])
        self.assertIn("takes the device's trust and its other sessions with it", text)
        self.assertEqual(agent.calls, [["auth", "session", "revoke", "sess-connect-2"]])

    def test_already_gone_and_failures(self):
        text, _, _ = self.run_main([[PHONE]], inputs=["1"], agent=FakeAgent("No active session found for {id}.\n"))
        self.assertIn("no active session", text)
        with self.assertRaises(CrewboxError) as caught:
            self.run_main([[PHONE]], inputs=["1"], agent=FakeAgent("boom {id}", code=1))
        self.assertNotIn("sess-phone-1", str(caught.exception))
        odd = dict(PHONE, sessionId="--json")
        with self.assertRaises(CrewboxError):
            self.run_main([[odd]], inputs=["1"])

    def test_pair_suggests_a_label_only_when_none_was_given(self):
        from crewbox import pair
        for label, shown in (("crewbox pair", True), ("alex's phone", False)):
            out = io.StringIO()
            with mock.patch.object(pair.Agentbox, "lookup", return_value=FakeAgent()), \
                    mock.patch.object(pair.connect, "find", return_value="https://x.example"), \
                    mock.patch.object(pair, "create_pairing", return_value={"credential": "c", "expiresAt": "soon"}), \
                    mock.patch.object(pair.qr, "render", return_value="[qr]"), contextlib.redirect_stdout(out):
                pair.main(argparse.Namespace(url=None, ttl="15m", label=label))
            self.assertEqual("crewbox devices` can tell them apart" in " ".join(out.getvalue().split()), shown, label)
            self.assertIn("privately, one link per device", out.getvalue())

    def test_nothing_signed_in(self):
        text, agent, _ = self.run_main([[]])
        self.assertIn("No device or session", text)


if __name__ == "__main__":
    unittest.main()


class OddSessions(unittest.TestCase):
    """T3's session list is agentbox's data; a time at the calendar's edge or a field of another kind
    stopped `crewbox devices` (OverflowError, TypeError)."""

    def test_times_at_the_calendars_edge(self):
        self.assertEqual(devices.when("9999-12-31T23:59:59-08:00"), "never")  # no instant in UTC
        with mock.patch.dict("os.environ", {"TZ": "America/Los_Angeles"}):
            import time
            time.tzset()
            try:
                self.assertEqual(devices.when("0001-01-01T00:00:00Z"), "1-01-01 00:00 UTC")
            finally:
                time.tzset()

    def test_fields_of_another_kind(self):
        from crewbox.ui import plain, their_json
        import json
        found = their_json(json.dumps([
            {"issuedAt": "0001-01-01T00:00:00Z", "expiresAt": "9999-12-31T23:59:59-08:00", "lastConnectedAt": ["x"],
             "subject": ["a"], "method": 5, "client": ["l"]},
            {"issuedAt": 5, "subject": {"x": 1}, "client": {"label": ["q"], "os": 3, "deviceType": "phone"}},
            {"client": "str", "subject": None}]))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            devices.show(devices.ordered(found))
        self.assertIn("1  session  no label", out.getvalue())
        self.assertIn("phone", out.getvalue())
        self.assertEqual(plain(devices.describe(1, found[0])), "1 (session with no label, not recorded, signed in "
                         + devices.when("0001-01-01T00:00:00Z") + ")")
