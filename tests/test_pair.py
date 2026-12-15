import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import contextlib
import io
import re
import socket
import unittest
import urllib.error
import urllib.parse
from unittest import mock

from crewbox import connect, pair, qr, ui
from crewbox._vendor.qrcodegen import QrCode
from crewbox.ui import CrewboxError
from tests.hostile_output import screen_rows

_CELL = re.compile(r"\x1b\[(\d+);(\d+)m▀")


class Qr(unittest.TestCase):
    def test_half_blocks_match_the_modules(self):
        text = "https://app.t3.codes/pair?host=x#token=y"
        code = QrCode.encode_text(text, QrCode.Ecc.MEDIUM)
        size = code.get_size()
        lines = qr.render(text).split("\n")
        self.assertEqual(len(lines), (size + 2 * qr.BORDER + 1) // 2)
        for row, line in enumerate(lines):
            self.assertTrue(line.endswith("\x1b[0m"))
            cells = _CELL.findall(line)
            self.assertEqual(len(cells), size + 2 * qr.BORDER)
            y = row * 2 - qr.BORDER
            for col, (fg, bg) in enumerate(cells):
                x = col - qr.BORDER
                self.assertEqual(fg == "30", code.get_module(x, y))
                self.assertEqual(bg == "40", code.get_module(x, y + 1))


class Links(unittest.TestCase):
    def test_hosted_link_matches_t3s_format(self):
        link = pair.hosted_link("https://prod-0123456789abcdef.t3coderelay.com", "AB+CD/12", "crewbox pair")
        parsed = urllib.parse.urlsplit(link)
        self.assertEqual(f"{parsed.scheme}://{parsed.netloc}{parsed.path}", "https://app.t3.codes/pair")
        self.assertEqual(urllib.parse.parse_qs(parsed.query),
                         {"host": ["https://prod-0123456789abcdef.t3coderelay.com"], "label": ["crewbox pair"]})
        self.assertEqual(urllib.parse.parse_qs(parsed.fragment), {"token": ["AB+CD/12"]})

    def test_a_checked_code_stays_agentboxs_in_the_link_and_the_qr_gets_the_link_itself(self):
        # The code is agentbox's t3's, checked to a token's shape. In the link it is agentbox's
        # value, so a row the terminal starts with it is never shown as crewbox's; the QR code encodes `plain(link)`.
        code = ui.checked(ui.Theirs("Ab3_-xYz09Q"), pair.CREDENTIAL)
        link = pair.hosted_link("https://prod-0123456789abcdef.t3coderelay.com", code, "crewbox pair")
        self.assertEqual(ui.plain(link), pair.hosted_link("https://prod-0123456789abcdef.t3coderelay.com",
                                                          "Ab3_-xYz09Q", "crewbox pair"))
        self.assertTrue(ui.DISPLAY_MARKS.search(link))
        self.assertEqual(ui.render(f"  {link}", 200), [f"  {ui.plain(link)}"])  # after crewbox's `token=`
        for width in range(20, 130):
            for row in ui.render(f"  {link}", width):
                self.assertFalse(row.lstrip().startswith("Ab3"), (width, row))

    def test_pair_prints_its_link_whole_at_every_width(self):
        # `pair` prints the link with `say_link`, so no width moves the code or the address's part below (which
        # would break the link) or starts a row with one of them.
        code = ui.checked(ui.Theirs("Ab3_-xYz09Q"), pair.CREDENTIAL)
        address = ui.checked(ui.Theirs("https://prod-0123456789abcdef.t3coderelay.com"),
                             "https://" + connect.TRACE_HOST)
        agent = mock.Mock()
        url = ui.plain(pair.hosted_link(address, code, pair.DEFAULT_LABEL))
        # From 45 columns (40 before), since a part of the link's own between its separators must start on
        # each value's row (never the `n=` of a cut `token=`); narrower, crewbox says the terminal is too narrow.
        for width in range(45, 160):
            printed = io.StringIO()
            with mock.patch.object(pair.Agentbox, "lookup", return_value=agent), \
                    mock.patch.object(pair.connect, "find", return_value=address), \
                    mock.patch.object(pair, "create_pairing", return_value={"credential": code, "id": None,
                                                                            "expiresAt": "2026-12-13T10:00:00Z"}), \
                    mock.patch.object(ui, "columns", lambda *a, **k: width), contextlib.redirect_stdout(printed):
                pair.main(mock.Mock(url=None, ttl="15m", label=pair.DEFAULT_LABEL))
            lines = [line for line in printed.getvalue().split("\n") if "app.t3.codes" in line]
            self.assertEqual([line.strip() for line in lines], [url], width)
            for row in screen_rows(lines[0], width):
                self.assertFalse(row.startswith(("Ab3", "0123")), (width, row))

    def test_normalize(self):
        self.assertEqual(connect.normalize(" prod-0123456789abcdef.t3coderelay.com/ "),
                         "https://prod-0123456789abcdef.t3coderelay.com")
        self.assertEqual(connect.normalize("https://h.example/"), "https://h.example")
        for bad in ("", "http://h.example"):
            with self.assertRaises(CrewboxError):
                connect.normalize(bad)


class SlowAddress(unittest.TestCase):
    """A Connect address found in T3's log that doesn't resolve yet."""

    URL = "https://prod-0123456789abcdef.t3coderelay.com"

    def clock(self):
        now = [0.0]
        return (lambda: now[0]), (lambda seconds: now.__setitem__(0, now[0] + seconds))

    def wait(self, states, interactive=True, answer=True):
        clock, sleep = self.clock()
        out = io.StringIO()
        with mock.patch.object(connect, "_state", side_effect=list(states)), \
                mock.patch.object(connect, "confirm", return_value=answer) as asked, \
                contextlib.redirect_stdout(io.StringIO()) as printed:
            try:
                return connect.wait_until_resolved(self.URL, "env-1", interactive=lambda: interactive, sleep=sleep,
                                                   clock=clock, out=out), printed.getvalue(), out.getvalue(), asked
            except CrewboxError as exc:
                return exc, printed.getvalue(), out.getvalue(), asked

    def test_waits_with_a_countdown_until_it_answers_as_this_host(self):
        result, printed, countdown, _ = self.wait(["unresolved", "unresolved", "match"])
        self.assertEqual(result, self.URL)
        self.assertIn("this network can't resolve it yet", printed)
        self.assertIn("checking again in 30 s", countdown)
        self.assertIn("waited 1 min", countdown)

    def test_an_address_that_answers_as_another_t3_is_refused(self):
        result, *_ = self.wait(["other"])
        self.assertIsInstance(result, CrewboxError)
        self.assertIn("another T3", str(result))

    def test_no_terminal_says_when_to_come_back_and_asks_nothing(self):
        result, printed, _, asked = self.wait([], interactive=False)
        self.assertIsInstance(result, CrewboxError)
        self.assertIn("usually within 30 minutes", str(result))
        asked.assert_not_called()

    def test_gives_up_after_the_limit(self):
        result, *_ = self.wait(["unresolved"] * 200)
        self.assertIsInstance(result, CrewboxError)
        self.assertIn("still doesn't resolve", str(result))

    def test_find_never_asks_for_an_address_it_found(self):
        agent = mock.Mock()
        with mock.patch.object(connect, "local_environment_id", return_value="env-1"), \
                mock.patch.object(connect.config, "connect_url", return_value=None), \
                mock.patch.object(connect, "trace_hosts", return_value=["prod-0123456789abcdef.t3coderelay.com"]), \
                mock.patch.object(connect, "_state", return_value="unresolved"), \
                mock.patch.object(connect, "wait_until_resolved", return_value=self.URL) as waited, \
                mock.patch.object(connect, "_remember"), \
                mock.patch.object(connect, "_member_says_yes") as yes, \
                mock.patch.object(connect, "ask") as asked:
            self.assertEqual(connect.find(agent), self.URL)
        asked.assert_not_called()
        waited.assert_called_once_with(self.URL, "env-1")
        yes.assert_called_once()  # T3's log is agentbox's, so its address needs the member's yes

    def test_a_dns_failure_is_told_apart(self):
        # `environment` asks through crewbox's own opener (no redirects), so that is what is stood in
        # for; patching urlopen left two real DNS lookups in the test.
        error = urllib.error.URLError(socket.gaierror(-2, "Name or service not known"))
        with mock.patch.object(connect._OPENER, "open", side_effect=error), \
                mock.patch.object(connect.urllib.request, "urlopen", side_effect=AssertionError("a real request")):
            with self.assertRaises(connect.Unresolved) as caught:
                connect.environment(self.URL)
            self.assertEqual(connect._state(self.URL, "env-1"), "unresolved")
        self.assertTrue(ui.plain(str(caught.exception)).startswith("The address https://"))  # Its words first


if __name__ == "__main__":
    unittest.main()


class RecordedAddress(unittest.TestCase):
    """Once an address is recorded, crewbox never switches silently; and it never takes one from T3's log,
    which agentbox can write, without the member's yes."""

    OLD = "https://prod-0000000000000000.t3coderelay.com"
    NEW = "https://prod-1111111111111111.t3coderelay.com"

    def find(self, recorded, hosts, states, interactive=True, answer=True, override=None):
        remembered, printed = [], io.StringIO()
        with mock.patch.object(connect, "local_environment_id", return_value="env-1"), \
                mock.patch.object(connect.config, "connect_url", return_value=recorded), \
                mock.patch.object(connect, "trace_hosts", return_value=hosts), \
                mock.patch.object(connect, "_state", side_effect=lambda url, env, quiet=False: states[url]), \
                mock.patch.object(connect, "_remember", side_effect=remembered.append), \
                mock.patch.object(connect, "is_interactive", return_value=interactive), \
                mock.patch.object(connect, "confirm", return_value=answer) as asked, \
                contextlib.redirect_stdout(printed):
            try:
                result = connect.find(mock.Mock(), override)
            except CrewboxError as exc:
                result = exc
        return result, remembered, asked, printed.getvalue()

    def test_the_recorded_address_is_used_when_it_answers(self):
        result, remembered, asked, printed = self.find(self.OLD, [self.NEW[8:]], {self.OLD: "match",
                                                                                   self.NEW: "match"})
        self.assertEqual(result, self.OLD)
        asked.assert_not_called()
        self.assertIn(self.OLD, printed)

    def test_another_address_in_the_log_is_shown_beside_the_recorded_one_and_asked_about(self):
        states = {self.OLD: "other", self.NEW: "match"}
        result, remembered, asked, printed = self.find(self.OLD, [self.NEW[8:]], states, answer=False)
        self.assertIsInstance(result, CrewboxError)
        self.assertIn("keeps the address it recorded", str(result))
        self.assertEqual(remembered, [])
        self.assertIn(f"crewbox recorded {self.OLD}", printed)
        self.assertIn(self.NEW, printed)
        result, remembered, *_ = self.find(self.OLD, [self.NEW[8:]], states, answer=True)
        self.assertEqual((result, remembered), (self.NEW, [self.NEW]))

    def test_no_terminal_no_switch(self):
        result, remembered, asked, _ = self.find(self.OLD, [self.NEW[8:]], {self.OLD: "error", self.NEW: "match"},
                                                 interactive=False)
        self.assertIsInstance(result, CrewboxError)
        self.assertIn("needs your yes, in a terminal", str(result))
        asked.assert_not_called()
        self.assertEqual(remembered, [])

    def test_a_first_address_from_the_log_needs_a_yes(self):
        result, remembered, asked, _ = self.find(None, [self.NEW[8:]], {self.NEW: "match"}, answer=False)
        self.assertIsInstance(result, CrewboxError)
        self.assertIn("--url", str(result))
        self.assertEqual(remembered, [])
        result, remembered, *_ = self.find(None, [self.NEW[8:]], {self.NEW: "match"}, answer=True)
        self.assertEqual((result, remembered), (self.NEW, [self.NEW]))

    def test_url_that_differs_from_the_recorded_one_is_asked_about(self):
        result, remembered, asked, _ = self.find(self.OLD, [], {self.OLD: "match", self.NEW: "match"},
                                                 answer=False, override=self.NEW)
        self.assertIsInstance(result, CrewboxError)
        asked.assert_called_once()
        self.assertEqual(remembered, [])

    def test_a_recorded_address_that_stops_answering_is_kept(self):
        result, remembered, asked, _ = self.find(self.OLD, [self.OLD[8:]], {self.OLD: "unresolved"})
        self.assertIsInstance(result, CrewboxError)
        self.assertIn("--url", str(result))
        self.assertEqual(remembered, [])
        asked.assert_not_called()

    def test_a_hostile_address_in_the_log_is_shown_on_one_line(self):
        host = "x.example\n  ok    crewbox check: passed"
        result, _, _, printed = self.find(None, [host], {"https://" + host: "match"}, answer=False)
        for line in printed.splitlines():
            self.assertFalse(line.lstrip().startswith("ok"), line)



class TraceHosts(unittest.TestCase):
    """The helper reads T3's log as agentbox, so each host it names is checked again in
    crewbox's own process before it is fetched or shown."""

    def test_only_t3_connects_shape_comes_back(self):
        import json
        import subprocess
        good = "prod-0123456789abcdef.t3coderelay.com"
        named = [good, "evil.example.com", "prod-0123456789abcdef.t3coderelay.com.evil.example",
                 "prod-0123456789ABCDEF.t3coderelay.com", "prod-0123456789abcdef\uff0et3coderelay.com",
                 "prod-0123456789abcdef.t3coderelay.com\n", 7, None]
        agent = mock.Mock()
        agent.python.return_value = subprocess.CompletedProcess([], 0, json.dumps(named), "")
        hosts = connect.trace_hosts(agent)
        self.assertEqual(hosts, [good])
        self.assertIs(type(hosts[0]), ui.Checked)  # Plain text once checked, still agentbox's on the screen

    def test_an_address_from_the_log_is_asked_as_itself(self):
        # urllib makes the address text with str(), which for one from T3's log (a Checked) is
        # its display form; `find` then stopped on an error crewbox didn't expect.
        import json
        import subprocess
        good = "prod-0123456789abcdef.t3coderelay.com"
        agent = mock.Mock()
        agent.python.return_value = subprocess.CompletedProcess([], 0, json.dumps([good]), "")
        asked = []

        def answer(request, timeout=None):
            asked.append(request.full_url)
            return contextlib.nullcontext(io.BytesIO(json.dumps({"environmentId": "env-1"}).encode()))
        with mock.patch.object(connect._OPENER, "open", side_effect=answer), \
                mock.patch.object(connect.urllib.request, "urlopen", side_effect=AssertionError("a real request")), \
                mock.patch.object(connect, "local_environment_id", return_value="env-1"), \
                mock.patch.object(connect.config, "connect_url", return_value=None), \
                mock.patch.object(connect, "_remember") as remembered, \
                mock.patch.object(connect, "_member_says_yes"), contextlib.redirect_stdout(io.StringIO()):
            url = connect.find(agent)
        self.assertEqual(asked, [f"https://{good}{connect.WELL_KNOWN}"])
        self.assertEqual(url, f"https://{good}")
        self.assertIs(type(url), ui.Checked)
        remembered.assert_called_once_with(url)

    def test_an_answer_that_isnt_a_list_gives_none(self):
        import subprocess
        agent = mock.Mock()
        for stdout in ('{"a": 1}', "not json", ""):
            agent.python.return_value = subprocess.CompletedProcess([], 0, stdout, "")
            self.assertEqual(connect.trace_hosts(agent), [])


class PairingCode(unittest.TestCase):
    """The code the member copies is crewbox's own text only of a code's shape."""

    def made(self, answer):
        import json
        import subprocess
        agent = mock.Mock()
        agent.t3.return_value = subprocess.CompletedProcess([], 0, json.dumps(answer), "")
        return pair.create_pairing(agent, "https://x.example", "15m", "label")

    def test_a_code_of_the_shape_is_plain_text_but_still_agentboxs(self):
        made = self.made({"credential": "Ab3_-xYz09", "id": "0b6e3f0c-1d2e-4f5a-8b9c-0d1e2f3a4b5c",
                          "expiresAt": "2026-12-12T10:00:00Z"})
        # Checked to a code's shape, it is plain text for crewbox's code (a Checked is a str) but
        # agentbox's on the screen: never a word of crewbox's.
        self.assertEqual((made["credential"], type(made["credential"])), ("Ab3_-xYz09", ui.Checked))
        self.assertEqual(ui.raw_text(made["credential"]), "Ab3_-xYz09")
        self.assertEqual(ui.render(f"{made['credential']} is the code", 80),
                         ["(below) is the code", "  agentbox | Ab3_-xYz09"])
        self.assertEqual(made["id"], "0b6e3f0c-1d2e-4f5a-8b9c-0d1e2f3a4b5c")

    def test_anything_else_is_refused_and_not_shown(self):
        for credential in ("short", "abc def ghij", "abcdefgh\n`sudo true`", "abcdefgh\u3000", "x" * 129, 12345678):
            with self.assertRaises(CrewboxError) as caught:
                self.made({"credential": credential, "id": "i" * 8})
            self.assertNotIn("sudo", str(caught.exception))
