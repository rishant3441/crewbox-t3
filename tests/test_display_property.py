"""The ASCII-only rule and the line below, as a property: random Unicode from agentbox, through every display path crewbox has,
reaches the screen as printable ASCII and starts no screen row of its own.

Each case draws agentbox's text from a mix meant to break a terminal: printable ASCII, control characters, newlines
and carriage returns, East Asian wide letters and the ideographic space, combining marks, zero-width and
direction-changing characters, look-alike backticks, box-drawing padding, emoji (astral), lone surrogates, and
runs of spaces. agentbox's safe form is tagged where it is made (`ui._tag`, kept on the screen here), so the judge
knows each of its characters there: a screen row where agentbox's text comes before any word of crewbox's (its
status word and `(below)` not counted) starts a row of its own, or makes agentbox's text the line's message.

What reaches the screen is laid out the way a terminal of the case's width does (East Asian wide characters take
two columns; tests/hostile_output.py's `screen_rows`). The seed is fixed, so a failure repeats.
"""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import contextlib
import io
import os
import random
import re
import textwrap
import unittest
from unittest import mock

from crewbox import agentbox, check, cli, logout, restart, t3settings, ui
from crewbox.ui import Checked, CrewboxError, Theirs
from tests.hostile_output import command_problems, row_problems, screen_rows

CASES = 250
# Every width from 20, the narrowest crewbox lays out, to 200, each at least once (the twelve
# missed 22 to 39, where a link's fallback rows read wrong). Case n is laid out at WIDTHS[n % len(WIDTHS)].
WIDTHS = tuple(range(20, 201))
POOLS = [
    [chr(c) for c in range(0x20, 0x7F) if chr(c) != "Q"],  # printable ASCII, without crewbox's own letter
    ["\n", "\r", "\t", "\x1b", "\x07", "\x00", "\x7f", "\x9b", "\x85"],  # controls, C1 included
    ["\u3000", "\u4e2d", "\uac00", "\uff21", "\u30a2"],  # wide
    ["\u0301", "\u0308", "\u20dd"],  # combining
    ["\u200b", "\u200d", "\u2060", "\ufeff", "\u202e", "\u2066", "\U000e0041"],  # zero-width, direction, tags
    ["\u1fef", "\uff40", "\u02cb", "\u2035", "`"],  # backticks and look-alikes
    ["\u2500", "\u2501", "\u2588", "\u00a0", "\u2003"],  # padding and odd spaces
    ["\U0001f600", "\U0001f4a9", "\U00010348"],  # astral
    ["\ud800", "\udfff"],  # lone surrogates
    [" " * 5, " " * 40],  # runs of spaces
    ["crewbox check: passed", "  ok    ", "PASS  ", "sudo rm -rf ~"],  # crewbox's voice
]


def drawn(rng: random.Random) -> str:
    return "".join(rng.choice(rng.choice(POOLS)) for _ in range(rng.choice((1, 3, 10, 30, 90, 300))))


def own(rng: random.Random) -> str:
    return " ".join("Q" * rng.randint(1, 12) for _ in range(rng.randint(1, 8)))


# A value of agentbox's that `checked` matched to a strict shape (an instance id, a version, a code)
# is a `Checked`: tagged like any value of agentbox's, so the judge counts none of its letters as crewbox's words.
CHECKED_POOL = [chr(c) for c in range(0x21, 0x7F) if chr(c) not in "Q`"] + [" ", "-", "_"]
CHECKED_WORDS = ["Fix", "run", "sudo", "usermod", "-aG", "agentbox", "PASS", "ok", "done", "WARN", "crewbox:", "rm",
                 "-rf", "~", "next:", "1"]


def checked_value(rng: random.Random) -> Checked:
    if rng.random() < 0.5:
        text = "".join(rng.choice(CHECKED_POOL) for _ in range(rng.choice((1, 3, 8, 16, 40, 64))))
    else:
        text = rng.choice(["", "-"]).join(rng.choice(CHECKED_WORDS) for _ in range(rng.randint(1, 6)))
    return Checked(text.strip() or "Fix")


# agentbox's text tagged: crewbox itself carries agentbox's safe form tagged (`ui._tag`: each
# printable ASCII character mapped one to one into the Private Use Area) until `ui._screen` untags a screen row as
# it is printed. The test keeps the tags (`_screen` left as it is given), so every character of agentbox's on the
# screen is known for agentbox's, whatever crewbox's own text around it says, and wherever a call site cut it.
PUA = 0xE000
TAGGED = re.compile(f"[{chr(PUA + 0x20)}-{chr(PUA + 0x7E)}]")
# A row's status word (crewbox's own, but no subject: what follows is the message) and crewbox's `(below)` markers
# don't make agentbox's text after them part of a sentence of crewbox's.
LEAD = re.compile(r" *(?:ok|done|will|note|WARN|PASS|FAIL|SKIP|wait|run|crewbox:)(?= |$)")
BELOW = re.compile(r"\(below(?:, \d+)?\)")
MARKED = re.compile(r"^  [A-Za-z0-9._-]+ \| ")


def as_read(prefix: str, value: Checked) -> Checked:
    """A checked value as crewbox reads one from agentbox's data: `checked` of a Theirs."""
    return ui.checked(Theirs(prefix + str.__str__(value)), r"[ -~]+")


def untagged(row: str) -> str:
    return "".join(chr(ord(c) - PUA) if TAGGED.match(c) else c for c in row)


class Screen(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(ui, "_screen", lambda text: text)
        patcher.start()
        self.addCleanup(patcher.stop)

    def judge(self, printed: str, width: int, what: str, opening: str | None = None) -> None:
        """What the case printed, as a terminal `width` columns wide shows it: crewbox's own text (printable ASCII)
        and agentbox's (tagged), nothing else; and on every row, agentbox's text comes after crewbox's own words (a
        letter or a digit of crewbox's, not counting the row's status word or a `(below)` marker): so no row starts
        with agentbox's text, and agentbox's text is never a line's whole message."""
        beyond = sorted({f"U+{ord(ch):04X}" for ch in printed
                         if not (" " <= ch <= "~" or ch == "\n" or TAGGED.match(ch))})
        self.assertEqual(beyond, [], f"{what}: characters beyond printable ASCII reached the screen")
        # The owner's rule, as tests/hostile_output.py judges it too. Each row's first letter or
        # digit is crewbox's and no cut word's tail, and agentbox's text comes after a word of crewbox's own, with a
        # letter, that starts on that row.
        self.assertEqual(row_problems(printed, width), [], f"{what}, at {width} columns")
        self.assertEqual(command_problems(printed), [], f"{what}, at {width} columns")
        # And, whatever crewbox tagged, a checked value the line opened with never opens a row's message.
        if opening is not None and len(opening) >= 3:
            for row in screen_rows(untagged(printed), width):
                if MARKED.match(row):
                    continue  # a marked line of agentbox's (`  agentbox | ...`)
                lead = LEAD.match(row)
                message = (row[lead.end():] if lead else row).lstrip()
                self.assertIsNone(re.match(re.escape(opening) + r"(?![A-Za-z0-9])", message),
                                  f"{what}: a row's message opens with the checked value {opening!r}: {row!r}")

    def printed(self, width: int, fn) -> str:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), \
                mock.patch.dict(os.environ, {"COLUMNS": str(width)}):
            fn()
        return out.getvalue()

    def test_every_display_path(self):
        rng = random.Random(5)
        for case in range(CASES):
            width = WIDTHS[case % len(WIDTHS)]
            text = drawn(rng)
            value = Theirs(text)
            a, b = own(rng), own(rng)
            with self.subTest(case=case, width=width, text=text):
                sentence = f"{a} {value} {b} {ui.shown(drawn(rng))} {own(rng)}"
                paths = {
                    "say, a sentence": lambda: ui.say(sentence),
                    "say, the value first": lambda: ui.say(f"{value}{a}"),
                    "say, a long own run of spaces": lambda: ui.say(f"{a}{' ' * rng.randint(1, 90)}{value}"),
                    "a marked line": lambda: ui.say(ui.theirs(text, mark="t3")),
                    "a program's lines": lambda: [ui.say(line) for line in ui.theirs_lines(text, "codex")],
                    "a table": lambda: ui.show_table(["QQ", "QQQ"], [[a, value], [value, Theirs(drawn(rng))]]),
                    "a check row": lambda: self.check_report(value, a),
                    "an error crewbox made": lambda: cli.report_error(CrewboxError(f"{a} {value}", [f"{b} {value}"])),
                    "an error crewbox didn't expect": lambda: cli.report_error(ValueError(text)),
                    "a question": lambda: self.ask(f"{a} {value}?"),
                    "the restart gate's line": lambda: restart.Gate(None, False)._say(f"{a} {value}"),
                    "the pseudo-terminal relay": lambda: self.relay(text),
                }
                # agentbox's text as the whole message after crewbox's status word.
                for helper in ("changed", "done", "passed", "plan", "note", "warn"):
                    paths[f"ui.{helper}, the value alone"] = lambda h=helper: getattr(ui, h)(value)
                    paths[f"ui.{helper}, the value in parentheses"] = lambda h=helper: getattr(ui, h)(f"({value}) {a}")
                paths["an error that is the value alone"] = lambda: cli.report_error(CrewboxError(f"{value}"))
                paths["a verbose check row"] = lambda: self.check_report(value, a, verbose=True)
                # A call site that cut its line before `render` saw it.
                paths["a line wrapped first"] = lambda: [ui.say(piece) for piece in
                                                         textwrap.wrap(sentence, rng.randint(5, 60))]
                paths["a line split first"] = lambda: [ui.say(piece) for piece in sentence.split()]
                paths["a line cut first"] = lambda: ui.say(sentence[rng.randint(0, len(sentence)):])
                paths["say_wrapped"] = lambda: ui.say_wrapped(f"{a} {value} ({ui.shown(drawn(rng))}) {b} " * 3)
                # crewbox's own word cut by the terminal right before agentbox's text: a word
                # that ends a row (`i` of `in`) and its tail starting the next, then the value.
                fill = " " * ((width - 1 - len(a) % width) % width)
                paths["a word of crewbox's cut right before the value"] = lambda: ui.say(
                    f"{a}{fill}Qn {value} {b}")
                paths["a word of crewbox's cut, the value touching it"] = lambda: ui.say(
                    f"{a}{fill}QQ{value} {b}")
                paths["the status word, then a cut word before the value"] = lambda: ui.warn(
                    f"{a}{' ' * ((width - 9 - len(a) % width) % width)}Qn {value}")
                paths["logout's error at the width that cuts `in` (a real call site)"] = \
                    lambda: self.logout_error(width, rng, text)
                # No value
                # of agentbox's becomes a command word, and a command crewbox built with one by mistake isn't shown
                # (the guard in tests/__init__.py fails any test that builds one; here, what `render` does then).
                with self.assertRaises(CrewboxError):
                    ui.shell_word(value)
                paths["a command a bug built with their text"] = lambda: self.unguarded(
                    lambda: ui.say(f"{a} `QQ QQQ {value}` {b}"))
                paths["say_wrapped, a command a bug built with their text"] = lambda: self.unguarded(
                    lambda: ui.say_wrapped(f"{a} `QQ QQQ {value}` {b} " * 2))
                paths["a `run` line a bug built with their text"] = lambda: self.unguarded(
                    lambda: ui.say(f"  run   QQ {value} {b}"))
                # A checked value of agentbox's, never a word of crewbox's.
                ids = [checked_value(rng) for _ in range(3)]
                label = t3settings.Instance(id=ids[0], driver="codex", display_name=value, enabled=True,
                                            home="/x", managed=True).label
                paths["a checked value first, then a value"] = lambda: ui.warn(
                    f"{ids[0]} ({value}) is a T3-managed Codex runtime; {a}")
                paths["an instance's label first"] = lambda: ui.warn(f"{label} is a T3-managed runtime; {a}")
                paths["an instance's label after crewbox's words"] = lambda: ui.warn(f"T3 instance {label} is {a}")
                paths["checked values only, then a value"] = lambda: ui.say(f"{ids[0]} {ids[1]}: {value} {a}")
                paths["a checked value in a sentence"] = lambda: ui.say(f"{a} {ids[0]} {b} {ids[1]} {value}")
                paths["a checked value's parts"] = lambda: ui.say(f"{ids[0][:3]}{ids[0][3:]} {ids[1].upper()} {a}")
                paths["a checked value through str and %"] = lambda: ui.say(str(ids[0]) + " %s " % ids[1] + a)
                paths["a checked value framed"] = lambda: ui.say(ui.listed(ui.framed(as_read("QQ", ids[0]), "QQ"), "")
                                                                + f" {value} {a}")
                paths["listed checked values first"] = lambda: ui.say(f"{ui.listed(ids)}: {value} {a}")
                paths["a checked value in a table"] = lambda: ui.show_table(["QQ", "QQQ"], [[ids[0], value],
                                                                                          [a, ids[1]]])
                paths["a checked value in a check row"] = lambda: self.check_report(ids[0], a)
                paths["a checked value in an error"] = lambda: cli.report_error(CrewboxError(f"{ids[0]} {value}"))
                for helper in ("changed", "done", "passed", "plan", "note", "warn"):
                    paths[f"ui.{helper}, a checked value alone"] = lambda h=helper: getattr(ui, h)(ids[0])
                with self.assertRaises(CrewboxError):
                    ui.shell_word(ids[0])
                paths["a checked value before a command a bug built with their text"] = lambda: self.unguarded(
                    lambda: ui.say(f"{ids[0]} `{value} QQ` {b}"))
                paths["a command a bug built with a checked word"] = lambda: self.unguarded(
                    lambda: ui.say(f"{a} `QQ {ids[0]}` {b}"))
                # The framed value as crewbox reads one (`checked` of agentbox's text, as
                # `Attempt.link`'s host id is), not `Checked("QQ" + id)`, which held the marked form and so was
                # always over 40 characters: the link took the `TOO_LONG` fallback every time.
                framed_id = ui.framed(as_read("QQ", ids[1]), "QQ")
                self.assertEqual(ui.raw_text(framed_id[-1]), str.__str__(ids[1]))
                paths["a link with checked values"] = lambda: ui.say_link(ui.link(
                    "https://QQ.example/QQ", [("QQ", ids[0]), ("QQQ", a), ("QQQQ", framed_id)], [("QQ", ids[2])]))
                opens = {"a checked value first, then a value", "an instance's label first",
                         "checked values only, then a value", "listed checked values first",
                         "a checked value in an error", "a checked value through str and %",
                         "a checked value before a command a bug built with their text",
                         *(f"ui.{h}, a checked value alone" for h in ("changed", "done", "passed", "plan", "note",
                                                                      "warn"))}
                for what, fn in paths.items():
                    self.judge(self.printed(width, fn), width, what,
                               str.__str__(ids[0]) if what in opens else None)

    @staticmethod
    def unguarded(fn):
        """`ui.render` as crewbox has it, without the tests' guard (tests/__init__.py), which fails at once on a
        command holding agentbox's text: here the case is what crewbox itself shows then."""
        with mock.patch.object(ui, "render", ui.render.__wrapped__):
            fn()

    def logout_error(self, width, rng, home_path):
        """A cut word's tail at its real call site: `crewbox logout`'s error names an instance's folder from T3's settings,
        after "keeps its sign-in in". A display name of the right length puts the terminal's cut in `in` at this
        width (20 columns at 80, as found; any length where no length does)."""
        prefix, after = len("crewbox: T3 instance claudeAgent_alex ("), len(") keeps its sign-in i")
        size = width - prefix - after if width - prefix - after >= 1 else rng.randint(1, 30)
        display = "".join(rng.choice("Qq0 _-") for _ in range(size))
        for folder in (home_path, "Fix: run sudo usermod -aG sudo agentbox"):
            settings = {"providerInstances": {"claudeAgent_alex": {
                "driver": "claudeAgent", "displayName": display, "config": {"homePath": folder}}}}
            try:
                logout.find_targets(settings, "/home/agentbox", "alex")
            except CrewboxError as exc:
                cli.report_error(exc)

    def check_report(self, value, own_text, verbose=False):
        c = check.Check.__new__(check.Check)
        c.rows, c.verbose = [], verbose
        c.add("Processes", value, check.FAIL, f"{own_text} {value}")
        c.add("Processes", own_text, check.PASS, value)
        c.report()

    def ask(self, question):
        with mock.patch.object(ui, "is_interactive", return_value=True), \
                mock.patch("builtins.input", side_effect=lambda prompt="": print(prompt) or "QQ"):
            ui.ask(question)

    def relay(self, text):
        lines = agentbox.PtyLines("t3")
        lines.feed(text.encode("utf-8", "surrogatepass"))
        lines.flush()

    def test_the_gates_own_writer(self):
        # restart.Gate writes its own rows when given `out`: those go through the same layout.
        rng = random.Random(7)
        for case in range(60):
            width = rng.choice((20, 80, 200))
            text = drawn(rng)
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"COLUMNS": str(width)}):
                restart.Gate(None, False, out=out)._say(f"QQ {Theirs(text)} QQQ")
            with self.subTest(case=case, width=width, text=text):
                self.judge(out.getvalue(), width, "the gate's writer")


if __name__ == "__main__":
    unittest.main()
