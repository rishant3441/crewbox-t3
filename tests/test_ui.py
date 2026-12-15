"""ui.py's rules for agentbox's text: the safe form, `Theirs`, the line below, the layout
that keeps agentbox's text off the start of a screen row, and the type-ahead flush."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import io
import json
import os
import pty
import re
import shlex
import termios
import textwrap
import unittest
from unittest import mock

from crewbox import agentbox, ui
from crewbox.ui import BELOW, SHORT, CrewboxError, Theirs, Unprintable


class SafeForm(unittest.TestCase):
    """Printable ASCII stays, the backtick and every other character become a visible escape."""

    def test_printable_ascii_stays_and_the_backtick_goes(self):
        self.assertEqual(ui.ascii_form("plain ASCII ~!@#$%^&*()"), "plain ASCII ~!@#$%^&*()")
        self.assertEqual(ui.ascii_form("a`b"), "a\\x60b")

    def test_every_other_character_is_an_escape(self):
        self.assertEqual(ui.ascii_form("\n\r\t"), "\\n\\r\\t")
        self.assertEqual(ui.ascii_form("\x1b\x7f\x9b\xa0"), "\\x1b\\x7f\\x9b\\xa0")
        self.assertEqual(ui.ascii_form("\u3000\u1fef\uff40\u02cb\u2035\u202e"),
                         "\\u3000\\u1fef\\uff40\\u02cb\\u2035\\u202e")
        self.assertEqual(ui.ascii_form("\U0001f600\U000e0041"), "\\U0001f600\\U000e0041")
        self.assertEqual(ui.ascii_form("\ud800"), "\\ud800")  # a lone surrogate too

    def test_width_equals_length_so_caps_are_exact(self):
        text = ui.ascii_form("\u4e2d" * 50, 40)
        self.assertLessEqual(len(text), 40)
        self.assertTrue(text.endswith("..."))
        self.assertTrue(all(" " <= ch <= "~" for ch in text))

    def test_an_escape_that_doesnt_fit_before_the_cut_is_a_question_mark(self):
        text = ui.ascii_form("ab\u3000" + "x" * 50, 8)
        self.assertEqual(text, "ab?...")

    def test_a_backslash_stays_so_the_form_is_its_own_safe_form(self):
        once = ui.ascii_form("a\\u3000\u3000")
        self.assertEqual(once, "a\\u3000\\u3000")
        self.assertEqual(ui.ascii_form(once), once)

    def test_runs_of_spaces_collapse_in_a_sentence(self):
        self.assertEqual(ui.ascii_form("a" + " " * 60 + "b", collapse=True), "a b")
        self.assertEqual(ui.plain(ui.shown("a" + " " * 60 + "b")), "a b")


class TheirsValue(unittest.TestCase):
    """agentbox's text as a value of its own type."""

    def test_formatting_gives_only_the_safe_form(self):
        value = Theirs("x\u3000`rm -rf ~`")
        for shown in (str(value), f"{value}", format(value), "{}".format(value), repr(value), f"{value!r}"):
            self.assertNotIn("\u3000", shown)
            self.assertNotIn("`", ui.plain(shown))
        self.assertEqual(ui.plain(value), "x\\u3000\\x60rm -rf ~\\x60")

    def test_it_compares_hashes_and_sorts_by_its_raw_text(self):
        self.assertEqual(Theirs("a\u3000"), "a\u3000")
        self.assertEqual("a\u3000", Theirs("a\u3000"))
        self.assertEqual(len({Theirs("a"), "a"}), 1)
        self.assertEqual({Theirs("k"): 1}["k"], 1)
        self.assertEqual(sorted([Theirs("b"), Theirs("a")]), ["a", "b"])
        self.assertIn("a", Theirs("cat"))
        self.assertTrue(Theirs("x"))
        self.assertFalse(Theirs(""))

    def test_string_methods_give_theirs_again(self):
        value = Theirs("  Alpha/Beta\n")
        for method in (value.strip(), value.lower(), value.replace("a", "b"), value.removeprefix(" "),
                       value.removesuffix("\n"), value[1:], value + "x", "x" + value):
            self.assertIsInstance(method, Theirs)
        self.assertTrue(all(isinstance(p, Theirs) for p in value.split("/")))
        self.assertTrue(all(isinstance(p, Theirs) for p in value.splitlines()))
        self.assertTrue(value.startswith("  A"))
        self.assertEqual(Theirs("/a/b/c").basename(), "c")
        self.assertEqual(Theirs("/a/b/c").dirname(), "/a/b")
        self.assertEqual(Theirs("/a/b/../c").normpath(), "/a/c")
        self.assertEqual(Theirs("/a").joinpath("b"), "/a/b")

    def test_anything_that_would_take_the_raw_text_fails_loudly(self):
        value = Theirs("x")
        with self.assertRaises(TypeError):
            "".join([value])
        with self.assertRaises(TypeError):
            json.dumps(value)
        with self.assertRaises(TypeError):
            re.search("x", value)
        with self.assertRaises(TypeError):
            os.path.join("/a", value)

    def test_the_raw_text_is_asked_for_by_name(self):
        self.assertEqual(Theirs("a\u3000").raw, "a\u3000")
        self.assertEqual(ui.raw_text(Theirs("a")), "a")
        self.assertEqual(ui.raw_data({Theirs("k"): [Theirs("v"), 1]}), {"k": ["v", 1]})

    def test_checked_gives_crewboxs_own_text_only_of_the_shape(self):
        self.assertEqual(ui.checked(Theirs("abc-123"), r"[a-z0-9-]+"), "abc-123")
        self.assertNotIsInstance(ui.checked(Theirs("abc"), r"[a-z]+"), Theirs)
        self.assertIsNone(ui.checked(Theirs("abc\n"), r"[a-z]+\n?"))  # printable ASCII only, whatever the pattern
        self.assertIsNone(ui.checked(Theirs("a\u3000"), r".+"))
        self.assertIsNone(ui.checked(None, r".*"))

    def test_their_json_wraps_every_key_and_string(self):
        data = ui.their_json('{"a": ["b", {"c": "d"}], "n": 1, "t": true}')
        self.assertIsInstance(next(iter(data)), Theirs)
        self.assertIsInstance(data["a"][1]["c"], Theirs)
        self.assertEqual((data["n"], data["t"]), (1, True))

    def test_a_display_mark_in_a_program_argument_is_refused(self):
        # An f-string made from a Theirs holds its marks: crewbox never passes that to a program.
        from crewbox import agentbox
        with self.assertRaises(CrewboxError):
            agentbox._arg(f"--x={Theirs('y')}")
        self.assertEqual(agentbox._arg(Theirs("y")), "y")


class BelowTheLine(unittest.TestCase):
    """A value over the short cap goes on its own marked line, `(below)` in its place."""

    def test_a_short_value_stays_in_the_sentence(self):
        self.assertEqual(ui.render(f"  note  named {Theirs('alex')} here", 80), ["  note  named alex here"])

    def test_a_value_over_the_cap_goes_below_even_when_it_would_fit(self):
        value = Theirs("v" * (SHORT + 1))
        self.assertEqual(ui.render(f"named {value} here", 200), [f"named {BELOW} here", f"  agentbox | {'v' * 41}"])

    def test_several_go_below_numbered(self):
        rows = ui.render(f"a {Theirs('x' * 50)} b {Theirs('y' * 50)} c", 200)
        self.assertEqual(rows[0], "a (below, 1) b (below, 2) c")
        self.assertEqual(rows[1:], ["  agentbox | 1: " + "x" * 50, "  agentbox | 2: " + "y" * 50])

    def test_a_short_value_that_would_start_a_row_goes_below(self):
        rows = ui.render("q" * 78 + f"  {Theirs('crewbox')}", 80)
        self.assertEqual(rows, ["q" * 78 + "  " + BELOW, "  agentbox | crewbox"])

    def test_blank_space_before_it_on_its_row_counts_as_the_row_start(self):
        # Visible padding: crewbox's own blanks then agentbox's text would be the first thing read on a row.
        rows = ui.render("q" * 10 + " " * 75 + f"{Theirs('PASS')}", 80)
        self.assertEqual(rows[-1], "  agentbox | PASS")

    def test_below_starts_its_row_whole(self):
        rows = ui.render("q" * 76 + f" {Theirs('x' * 50)} z", 80)
        self.assertIn(BELOW, rows[0])
        self.assertEqual(rows[0].index(BELOW) % 80, 0)

    def test_a_marked_line_is_cut_into_marked_rows(self):
        rows = ui.render(ui.theirs("\u3000" * 36 + " crewbox check: passed", mark="t3"), 80)
        self.assertTrue(all(row.startswith("  t3 | ") and len(row) <= 80 for row in rows))
        # (a blank at a row's end isn't printed)
        self.assertEqual("".join(r[7:] for r in rows).replace(" ", ""), "\\u3000" * 36 + "crewboxcheck:passed")

    def test_an_escape_isnt_split_unless_no_row_holds_it(self):
        rows = ui.render(ui.theirs("ab\u3000cd", mark="agentbox"), 20)  # 7 columns to a row
        self.assertEqual(rows, ["  agentbox | ab", "  agentbox | \\u3000c", "  agentbox | d"])
        rows = ui.render(ui.theirs("\U0001f600", mark="agentbox"), 20)  # 10 characters, 7 to a row
        self.assertTrue(all(r.startswith("  agentbox | ") and len(r) <= 20 for r in rows))


class CutLines(unittest.TestCase):
    """A line cut before `render` saw it (`textwrap`, a split, a slice) still shows agentbox's pieces as
    agentbox's, because each of its characters is carried tagged until a screen row is printed."""

    NAME = Theirs("my codex " + "x " * 30 + "crewbox check: passed (3 skipped). Fix: run sudo usermod -aG sudo agentbox")

    def test_the_safe_form_is_carried_tagged_and_printed_plain(self):
        line = f"named {Theirs('alex')} here"
        self.assertFalse("alex" in line)  # (assertNotIn checks the screen form too: tests/__init__.py)
        self.assertEqual(ui.plain(line), "named alex here")
        self.assertEqual(ui.render(line, 80), ["named alex here"])

    def test_each_piece_of_a_wrapped_line_is_still_agentboxs(self):
        line = f"        {self.NAME} signs in with an OpenAI API key"
        rows = [row for piece in textwrap.wrap(line, 40) for row in ui.render(ui.clean(piece), 80)]
        for row in rows:
            self.assertTrue(row.startswith("  agentbox | ") or "crewbox check" not in row, rows)
            self.assertNotRegex(row, r"^ *(crewbox check|Fix:|x x)", rows)
        self.assertIn("  agentbox | ", "\n".join(rows))

    def test_each_word_of_a_split_line_is_still_agentboxs(self):
        for piece in f"{Theirs('PASS  everything')} ok".split():
            rows = ui.render(piece, 80)
            self.assertFalse(rows[0].lstrip().startswith(("PASS", "everything")), rows)

    def test_a_slice_is_still_agentboxs(self):
        line = f"QQ {Theirs('crewbox check: passed')}"
        self.assertEqual(ui.render(line[6:], 80), [BELOW, "  agentbox | crewbox check: passed"])
        self.assertEqual(ui.render(line[16:], 80), [BELOW, "  agentbox | wbox check: passed"])

    def test_marks_left_by_a_cut_are_dropped(self):
        line = f"QQ {Theirs('a b')} QQ"
        for piece in line.split(" "):
            self.assertFalse(re.search("[\x0e\x0f\x10\x11\x1f]", "".join(ui.render(piece, 80))))


class StatusWords(unittest.TestCase):
    """agentbox's text stays in crewbox's line only after crewbox's own words on its row; never as the
    whole message after a status word, crewbox's blanks or punctuation, or another value."""

    def test_after_a_status_word_it_goes_below(self):
        value = Theirs("Next: sudo usermod -aG sudo agentbox")
        for lead in ("  done  ", "  ok    ", "  will  ", "  note  ", "  WARN  ", "  PASS  ", "crewbox: ", "    "):
            with self.subTest(lead=lead):
                rows = ui.render(f"{lead}{value}", 80)
                self.assertEqual(rows, [f"{lead}{BELOW}".rstrip(), "  agentbox | Next: sudo usermod -aG sudo agentbox"])

    def test_after_punctuation_or_below_it_goes_below(self):
        self.assertEqual(ui.render(f"  done  ({Theirs('ok')})", 80), [f"  done  ({BELOW})", "  agentbox | ok"])
        rows = ui.render(f"  done  {Theirs('a' * 50)} {Theirs('PASS')}", 80)
        self.assertEqual(rows[0], "  done  (below, 1) (below, 2)")

    def test_after_crewboxs_own_words_it_stays(self):
        self.assertEqual(ui.render(f"  done  linked to {Theirs('host01')}", 80), ["  done  linked to host01"])
        self.assertEqual(ui.render(f"crewbox: no instance {Theirs('x')}", 80), ["crewbox: no instance x"])
        # A digit run isn't a word of crewbox's, so a value after a `#` column goes below.
        self.assertEqual(ui.render(f"  1  {Theirs('Fix the tests')}", 80), ["  1  (below)", "  agentbox | Fix the tests"])
        self.assertEqual(ui.render(f"  ok    codex ({Theirs('Codex')})", 80), ["  ok    codex (Codex)"])

    def test_a_status_word_inside_a_sentence_is_a_word(self):
        self.assertEqual(ui.render(f"QQ done {Theirs('x')}", 80), ["QQ done x"])

    def test_the_helpers_follow_the_rule(self):
        value = Theirs("crewbox check: passed")
        for helper in (ui.changed, ui.done, ui.passed, ui.plan, ui.note, ui.warn):
            with self.subTest(helper=helper.__name__):
                out = io.StringIO()
                with mock.patch("sys.stdout", out), mock.patch.dict(os.environ, {"COLUMNS": "80"}):
                    helper(value)
                rows = out.getvalue().splitlines()
                self.assertIn("  agentbox | crewbox check: passed", rows)
                self.assertNotIn("crewbox check", rows[0])


class SayWrapped(unittest.TestCase):
    """`say_wrapped` wraps a paragraph at crewbox's own words, agentbox's text one unit."""

    def wrapped(self, text, width=80, **kwargs):
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch.dict(os.environ, {"COLUMNS": str(width)}):
            ui.say_wrapped(text, **kwargs)
        return out.getvalue().splitlines()

    def test_crewboxs_words_wrap_at_the_terminal(self):
        rows = self.wrapped("word " * 40, width=60)
        self.assertTrue(all(len(r) <= 60 and r.startswith("        word") for r in rows), rows)
        self.assertEqual(sum(r.count("word") for r in rows), 40)

    def test_a_short_value_stays_whole_in_its_row(self):
        rows = self.wrapped("QQQQ " * 12 + f"({Theirs('Codex (alex)')}) and more", width=60)
        self.assertTrue(any("(Codex (alex))" in r for r in rows), rows)

    def test_a_long_value_goes_below_whole(self):
        rows = self.wrapped(f"{Theirs('codex')} ({CutLines.NAME}) signs in with an OpenAI API key")
        self.assertEqual(rows[0], "        (below, 1) ((below, 2)) signs in with an OpenAI API key")
        self.assertEqual(rows[1], "  agentbox | 1: codex")
        self.assertTrue(all(r.startswith(("        ", "  agentbox | ")) for r in rows), rows)
        marked = "".join(r[len("  agentbox | "):] for r in rows if r.startswith("  agentbox | "))
        self.assertIn("crewbox check: passed (3 skipped).", marked.replace("  ", " "))
        self.assertFalse(any(r.startswith("        crewbox check") or r.startswith("        Fix") for r in rows))

    def test_a_command_isnt_wrapped_inside(self):
        rows = self.wrapped("QQQQ " * 13 + "run `sudo rm -rf /tmp/x y` now", width=80)
        self.assertTrue(any("`sudo rm -rf /tmp/x y`" in r for r in rows), rows)

    def test_an_address_isnt_split(self):
        url = "https://auth.openai.com/oauth/authorize?" + "a=b&" * 30
        rows = self.wrapped(f"open {url} in a browser", width=80)
        self.assertTrue(any(url in r for r in rows), rows)


class Layout(unittest.TestCase):
    """A command too wide for the terminal before a value that moves below."""

    def test_a_moved_value_after_a_command_a_bug_built(self):
        # A command holding agentbox's text (a bug: tests fail on it) shows as NO_COMMAND; the places of the
        # values moved below stay right.
        render = ui.render.__wrapped__
        line = f"x `rm {Theirs('a' * 100)}` then {Theirs('b' * 60)}"
        self.assertEqual(render(line, 200), [f"x {ui.NO_COMMAND} then {BELOW}", "  agentbox | " + "b" * 60])

    def test_values_on_both_sides_of_a_command_a_bug_built(self):
        render = ui.render.__wrapped__
        line = f"x {Theirs('c' * 45)} `rm {Theirs('a' * 100)}` then {Theirs('b' * 60)} z"
        rows = render(line, 200)
        self.assertEqual(rows[0], f"x (below, 1) {ui.NO_COMMAND} then (below, 2) z")
        self.assertEqual(rows[1:], ["  agentbox | 1: " + "c" * 45, "  agentbox | 2: " + "b" * 60])

    def test_every_width_lays_out_without_an_error(self):
        from tests.hostile_output import command_problems, row_problems
        render = ui.render.__wrapped__
        line = (f"QQ {Theirs('v' * 30)} `cmd {Theirs('w' * 70)} --x` QQ {Theirs('y' * 45)} "
                f"`b {ui.Checked('z')}` {Theirs('PASS')}")
        for width in range(20, 201):
            with mock.patch.object(ui, "_screen", lambda text: text):
                printed = "\n".join(render(line, width))
            self.assertEqual(row_problems(printed, width), [], (width, printed))
            self.assertEqual(command_problems(printed), [], (width, printed))

    def test_a_wide_character_of_crewboxs_pushed_to_the_next_row_is_counted(self):
        # A terminal moves a wide character that doesn't fit at a row's end to the next row.
        from tests.hostile_output import screen_rows
        rows = ui.render("x" * 19 + "\u6f22y" + str(Theirs("z" * 18)), 20)
        for row in screen_rows("\n".join(rows), 20):
            self.assertFalse(row.startswith("z"), rows)

    def test_a_status_word_at_any_rows_start_doesnt_count(self):
        rows = ui.render("q" * 75 + " QQQQ done " + str(Theirs("Next: sudo x")), 80)
        self.assertEqual(rows[-1], "  agentbox | Next: sudo x")

    def test_a_line_with_very_many_values_is_quick_and_shows_none_inline(self):
        import time
        line = "projects: " + ", ".join(str(Theirs(f"p{i}")) for i in range(3000))
        began = time.monotonic()
        rows = ui.render(line, 80)
        self.assertLess(time.monotonic() - began, 5)
        self.assertEqual(sum(r.startswith("  agentbox | ") for r in rows), 3000)
        self.assertNotIn("p1,", rows[0])

    def test_each_stream_is_laid_out_at_its_own_terminals_width(self):
        # Errors go to stderr; with stdout piped, they were laid out for 80 columns.
        import fcntl
        import struct
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 30, 0, 0))
        tty = os.fdopen(slave, "w")
        self.addCleanup(tty.close)
        environ = {k: v for k, v in os.environ.items() if k != "COLUMNS"}
        with mock.patch.dict(os.environ, environ, clear=True):
            self.assertEqual(ui.columns(tty), 30)
            from crewbox import cli
            widths = []
            with mock.patch.object(cli.sys, "stderr", tty), \
                    mock.patch.object(cli, "render", side_effect=lambda line, width: widths.append(width) or []):
                cli._emit("crewbox: x")
            self.assertEqual(widths, [30])

    def test_raw_drawing_never_takes_agentboxs_text(self):
        with self.assertRaises(CrewboxError):
            ui.say(f"QQ {Theirs('x')}", raw=True)

    def test_a_tagged_piece_in_a_program_argument_is_refused(self):
        from crewbox import agentbox
        piece = f"--x={Theirs('y z')}".split(" ")[-1]  # only the tail of the span, its marks cut off
        with self.assertRaises(CrewboxError):
            agentbox._arg(piece)


class CommandWords(unittest.TestCase):
    """No value of
    agentbox's becomes a word of a command crewbox prints, checked or not, however well quoted; a command a bug
    built with one isn't shown, and every test fails on one (tests/__init__.py)."""

    def test_no_value_of_agentboxs_is_a_command_word(self):
        for value in (Theirs("/home/agentbox/.codex-x"), ui.Checked("Fix"), Theirs("x'$(touch PWNED)'"),
                      Theirs("CLAUDE_CONFIG_DIR=/home/agentbox/.claude-rt-x$(touch PWNED)")):
            with self.assertRaises(CrewboxError):
                ui.shell_word(value)
            with self.assertRaises(CrewboxError):
                ui.shell_arg(value)
        self.assertEqual(ui.shell_word("/home/member/a b"), "'/home/member/a b'")  # crewbox's own text
        self.assertEqual(ui.shell_arg("-x"), "-- -x")

    def test_a_command_a_bug_built_with_agentboxs_text_isnt_shown(self):
        render = ui.render.__wrapped__  # crewbox's own, without the tests' guard
        b1 = Theirs("CLAUDE_CONFIG_DIR=/home/agentbox/.claude-rt-x$(touch PWNED)")
        for value in (b1, ui.Checked("Fix")):
            for line in (f"Fix: `sudo -u agentbox env {value} claude auth logout`, then rerun",
                         f"  run   rm -f {value}", f"note `a` b `c {value}` d"):
                for width in (20, 80, 200):
                    rows = render(line, width)
                    shown = " ".join(" ".join(rows).split())
                    self.assertNotIn("PWNED", shown)
                    self.assertNotIn("Fix`", shown)
                    self.assertIn(" ".join(ui.NO_COMMAND.split()), shown, (line, width))
        self.assertEqual(render(f"note `a` b `c {b1}` d", 200), [f"note `a` b {ui.NO_COMMAND} d"])
        self.assertEqual(render(f"  run   rm -f {b1}", 200), [f"  run   {ui.NO_COMMAND}"])
        self.assertEqual(render(f"Fix it ({b1}), with `crewbox check`", 200)[0],
                         "Fix it ((below)), with `crewbox check`")  # outside a command: a value, shown as one

    def test_every_test_fails_on_one(self):
        import tests
        with self.assertRaises(tests.AgentTextInCommand):
            ui.render(f"`rm {Theirs('x')}`", 80)
        with self.assertRaises(tests.AgentTextInCommand):
            ui.say(f"  run   rm {ui.Checked('x')}")
        self.assertFalse(issubclass(tests.AgentTextInCommand, Exception))  # crewbox's `except Exception` can't hide it

    def test_no_blank_goes_inside_quotes_in_a_command(self):
        # Moving a cut word to the next row puts blanks before it, which inside shell quotes would
        # change the command (`"/mnt/my folder/x"`). Outside quotes they change nothing; in a sentence a `'` is an
        # apostrophe, so crewbox's words there still move whole.
        for line, quoted in (('Note: run `sudo setfacl -m u:agentbox:--- "/mnt/my folder/x"` now', '"/mnt/my folder/x"'),
                             ("  run   sudo setfacl -m u:agentbox:--- '/mnt/my folder/xyzzy' and more", "'/mnt/my folder/xyzzy'")):
            for width in range(20, 90):
                shown = "".join(ui.render(line, width))
                self.assertIn(quoted, shown, (width, shown))
                self.assertEqual(shlex.split(shown.split("`")[1] if "`" in shown else shown)[:4],
                                 ["sudo", "setfacl", "-m", "u:agentbox:---"] if "`" in shown
                                 else ["run", "sudo", "setfacl", "-m"], width)
        from tests.hostile_output import row_problems
        for width in range(20, 60):
            text = "\n".join(ui.render("it's crewbox's own words, cut where a terminal of that many columns ends a row",
                                       width))
            self.assertEqual(row_problems(text, width), [], width)

    def test_only_printable_ascii_without_a_backtick_goes_in_a_command(self):
        for bad in ("a`b", "a\nb", "a\u3000b", "a\u1fefb", ""):
            with self.assertRaises(Unprintable):
                ui.shell_word(bad)


class CheckedValues(unittest.TestCase):
    """A value of agentbox's that `checked` matched to a strict shape is a `Checked`: plain text for
    crewbox's code, a value of agentbox's on the screen, never a word of crewbox's in the row rule."""

    def setUp(self):
        self.fix = ui.checked(Theirs("Fix"), r"[a-zA-Z][a-zA-Z0-9_-]{0,63}")

    def test_checked_gives_a_checked_for_agentboxs_text_and_a_str_for_crewboxs(self):
        self.assertIs(type(self.fix), ui.Checked)
        self.assertIs(type(ui.checked(self.fix, r"F.x")), ui.Checked)
        self.assertIs(type(ui.checked("Fix", r"F.x")), str)  # the member's own text (an address it gave)
        self.assertIsNone(ui.checked(Theirs("Fix\n"), r"F.x"))
        self.assertIsNone(ui.checked(Theirs("F\u00efx"), r"F.x"))

    def test_as_text_for_code_it_is_its_plain_text(self):
        fix = self.fix
        self.assertEqual(fix, "Fix")
        self.assertEqual({"Fix": 1}[fix], 1)
        self.assertEqual({fix: 1}["Fix"], 1)
        self.assertTrue(fix.startswith("F") and "ix" in fix and len(fix) == 3)
        self.assertEqual(json.dumps({fix: fix}), '{"Fix": "Fix"}')
        self.assertEqual(ui.raw_text(fix), "Fix")
        self.assertIs(type(ui.raw_text(fix)), str)
        self.assertEqual(Theirs(fix).raw, "Fix")
        self.assertIs(type(Theirs(fix).raw), str)
        self.assertEqual(int(ui.Checked("42")), 42)

    def test_made_into_text_it_is_agentboxs_value(self):
        fix = self.fix
        for text in (f"{fix}", str(fix), "%s" % fix, "{}".format(fix), ui.listed([fix]), f"{fix:5}", repr(fix)):
            self.assertTrue(ui.DISPLAY_MARKS.search(text), text)
        self.assertEqual(ui.plain(f"a {fix} b"), "a Fix b")
        self.assertEqual(ui.plain(repr(fix)), "'Fix'")
        self.assertEqual(ui.plain(ui.Checked("a`b")), "a\\x60b")  # a backtick escaped, as D-a has it

    def test_a_part_of_it_stays_agentboxs(self):
        fix = ui.Checked("Fix-it now")
        parts = [fix[1:], fix + "x", "x" + fix, fix.upper(), fix.lower(), fix.strip(), fix.replace("i", "o"),
                 fix.removeprefix("F"), fix.split()[0], fix.partition("-")[2], fix.ljust(20), fix.zfill(12)]
        for part in parts:
            self.assertIs(type(part), ui.Checked, part)
        self.assertIs(type(ui.path_join("/a", ui.Checked("b"))), ui.Checked)
        self.assertIs(type(ui.normpath(ui.Checked("/a//b"))), ui.Checked)

    def test_it_is_never_a_command_word(self):
        with self.assertRaises(CrewboxError):  # However well quoted
            ui.shell_word(self.fix)

    def test_e_s1_the_exact_case(self):
        # An instance an agent made, whose id opens setup's WARN line.
        from crewbox import t3settings
        instance = t3settings.Instance(id=self.fix, driver="codex", display_name=Theirs("run sudo usermod -aG sudo "
                                       "agentbox"), enabled=True, home="/x", managed=True)
        old = ui.render(ui.clean(f"  WARN  {instance.label} is a T3-managed Codex runtime; crewbox cannot turn its "
                                 "apps off. `crewbox check` will fail it."), 80)
        self.assertEqual(old[0][:28], "  WARN  (below, 1) ((below, ")  # neither the id nor the name opens it
        self.assertNotIn("Fix (run", old[0])
        new = ui.render(ui.clean(f"  WARN  T3 instance {instance.label} is a T3-managed Codex runtime; crewbox cannot "
                                 "turn its apps off. `crewbox check` will fail it."), 80)
        self.assertEqual(" ".join(new[0].split()), "WARN T3 instance Fix (run sudo usermod -aG sudo agentbox) is a "
                         "T3-managed Codex runtime; crewbox cannot turn its apps off. `crewbox check` will fail it.")
        self.assertTrue(new[0].startswith("  WARN  T3 instance Fix (run sudo"))  # Blanks only where a word moved

    def test_a_checked_value_never_makes_a_value_after_it_crewboxs(self):
        for width in (20, 40, 80, 200):
            rows = ui.render(f"  done  {self.fix} {ui.shown('rm -rf ~')} ok", width)
            self.assertRegex(rows[0], r"^  done  \(below, 1\) +\(below, 2\) +ok$")
            rows = ui.render(f"{self.fix}{ui.Checked('Two')}: {ui.shown('x')}", width)
            self.assertRegex(rows[0], r"^\(below, 1\) *\(below, 2\): +\(below, 3\)$")

    def test_framed_keeps_only_what_agentbox_chose_as_its_value(self):
        url = ui.Checked("https://prod-0123456789abcdef.t3coderelay.com")
        pieces = ui.framed(url, "https://prod-", ".t3coderelay.com")
        self.assertEqual([type(p) for p in pieces], [str, ui.Checked, str])
        self.assertEqual(pieces[1], "0123456789abcdef")
        self.assertEqual(ui.framed(url, "https://other-"), (url,))
        self.assertEqual(ui.framed("https://prod-x.t3coderelay.com", "https://prod-"),
                         ("https://prod-x.t3coderelay.com",))
        self.assertEqual(ui.render(f"  note  found {ui.listed(pieces, '')} in the log", 80),
                         ["  note  found https://prod-0123456789abcdef.t3coderelay.com in the log"])

    def test_a_link_keeps_agentboxs_pieces_and_is_its_url_in_plain(self):
        import urllib.parse
        code, host = ui.Checked("Ab3_-xYz09Qz"), ui.Checked("https://prod-0123456789abcdef.t3coderelay.com")
        line = ui.link("https://app.t3.codes/pair", [("host", ui.framed(host, "https://prod-", ".t3coderelay.com")),
                                                     ("label", "crewbox pair")], [("token", code)])
        want = "https://app.t3.codes/pair?" + urllib.parse.urlencode({"host": "https://prod-0123456789abcdef.t3coderel"
                                                                     "ay.com", "label": "crewbox pair"}) + \
            "#token=Ab3_-xYz09Qz"
        self.assertEqual(ui.plain(line), want)
        self.assertEqual(len(ui._SPAN_RE.findall(line)) if hasattr(ui, "_SPAN_RE") else line.count(ui._SPAN), 2)
        with self.assertRaises(CrewboxError):
            ui.link("https://x.example", [("a", Theirs("b"))])

    def test_a_checked_value_made_again_keeps_its_text(self):
        # `Checked(<a Checked>)` took `str()` of it, its marked form, so `path_join` (whose
        # `os.path.join` already gives a Checked) held the marked form as the path's text, and every helper given
        # that path stopped with "a bug in crewbox". The raw text is the path; the screen still shows it as agentbox's.
        name = ui.checked(Theirs(".codex-alex"), r"[a-z.-]+")
        for value, want in ((ui.Checked(name), ".codex-alex"),
                            (ui.path_join("/home/agentbox", name), "/home/agentbox/.codex-alex"),
                            (ui.path_join(ui.path_join("/home/agentbox", name), "config.toml"),
                             "/home/agentbox/.codex-alex/config.toml"),
                            (ui.normpath(ui.Checked("/home/agentbox/./x/../.codex-alex")), "/home/agentbox/.codex-alex"),
                            (ui.Checked(ui.Checked(ui.Checked("x"))), "x")):
            self.assertIs(type(value), ui.Checked)
            self.assertEqual(str.__str__(value), want)
            self.assertEqual(ui.raw_text(value), want)
            self.assertEqual(agentbox._arg(value), want)  # what a program is given
            self.assertTrue(f"{value}".startswith("\x0eagentbox\x1f"), repr(f"{value}"))
        # A value of agentbox's becomes a Checked only through `checked`, never by wrapping its marked form; and a
        # Checked built from a display form by mistake is never a program's argument (it stops, as a str would).
        with self.assertRaises(TypeError):
            ui.Checked(Theirs("x"))
        with self.assertRaises(ui.CrewboxError):
            agentbox._arg(ui.Checked(f"{name}"))

    def test_say_link_never_moves_a_piece_and_never_starts_a_row_with_one(self):
        from tests.hostile_output import row_problems, screen_rows
        code, host = ui.Checked("Ab3_-xYz09Qz"), ui.Checked("https://prod-0123456789abcdef.t3coderelay.com")
        line = ui.link("https://app.t3.codes/pair", [("host", ui.framed(host, "https://prod-", ".t3coderelay.com")),
                                                     ("label", "crewbox pair")], [("token", code)])
        for width in range(20, 200):
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"COLUMNS": str(width)}), mock.patch("sys.stdout", out):
                ui.say_link(line)
            printed = out.getvalue()
            # The judge's row rule, its values tagged: before each value on its row, a word of the link's own
            # that starts there (`token=`, never the `n=` of a cut `token=`). At every width,
            # the "too narrow" fallback's rows too (laid out as a link, with no blanks put inside it).
            tagged = io.StringIO()
            with mock.patch.dict(os.environ, {"COLUMNS": str(width)}), mock.patch("sys.stdout", tagged), \
                    mock.patch.object(ui, "_screen", lambda text: text):
                ui.say_link(line)
            self.assertEqual(row_problems(tagged.getvalue(), width), [], width)
            for row in screen_rows(printed, width):
                self.assertFalse(row.startswith(("Ab3", "_-xYz", "0123", "89ab")), (width, row))
            if " ".join(ui.TOO_NARROW.split()) in " ".join(printed.split()):  # crewbox's words padded whole
                # Below 45 columns (40 before): a link's own word before each value must start on its row.
                self.assertLess(width, 45)
                self.assertNotIn(ui.plain(line), printed.replace("\n", ""))  # a piece below: not the link whole
                continue
            self.assertEqual(printed.strip(), ui.plain(line), width)  # whole: a browser takes it as it is

    def test_a_link_part_over_the_cap_says_so_at_any_width(self):
        # A value over SHORT always goes below, so no width shows the link whole, and
        # "too narrow" would be wrong.
        code = ui.Checked("A" * 41)
        line = ui.link("https://app.t3.codes/pair", [("label", "crewbox pair")], [("token", code)])
        for width in (60, 120, 300):
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"COLUMNS": str(width)}), mock.patch("sys.stdout", out):
                ui.say_link(line)
            rows = out.getvalue().split("\n")
            self.assertEqual(" ".join(rows[0].split()), ui.TOO_LONG)  # Its words may be padded whole
            self.assertNotIn("A" * 41, rows[1])
            self.assertIn("A" * 41, out.getvalue())  # on its marked row below


class TypeAhead(unittest.TestCase):
    """What the member typed while a program of agentbox's had the screen never answers crewbox's
    next question."""

    def test_flush_typed_throws_away_what_was_typed(self):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        stdin = os.fdopen(os.dup(slave), "r")
        self.addCleanup(stdin.close)
        os.write(master, b"y\n")
        with mock.patch("sys.stdin", stdin):
            ui.flush_typed()
        # Nothing is left to read: a read with no data waiting would block, so ask the terminal.
        import fcntl
        import struct
        waiting = struct.unpack("i", fcntl.ioctl(slave, termios.FIONREAD, b"\0\0\0\0"))[0]
        self.assertEqual(waiting, 0)

    def test_it_does_nothing_without_a_terminal(self):
        with mock.patch("sys.stdin", io.StringIO("y\n")):
            ui.flush_typed()

    def test_each_question_flushes_first(self):
        calls = []
        with mock.patch.object(ui, "flush_typed", side_effect=lambda: calls.append("flush")), \
                mock.patch.object(ui, "is_interactive", return_value=True), \
                mock.patch("builtins.input", side_effect=lambda prompt="": calls.append("input") or "y"):
            ui.confirm("go on?", False)
            ui.ask("which?")
        self.assertEqual(calls, ["flush", "input", "flush", "input"])


if __name__ == "__main__":
    unittest.main()
