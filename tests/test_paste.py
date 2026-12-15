"""The star prompt a token or key is pasted at: a paste kept whole, nothing echoed.

Moved from tests/test_claudetoken.py when crewbox took `claude setup-token` off the
host: the prompt stays, for tokens made on the member's own computer.
"""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import json
import os
import subprocess
import unittest

from crewbox import ui
from crewbox.ui import PasteReader

TOKEN = "sk-ant-oat01-" + "Zx9_" * 20 + "-AbC"


class Paste(unittest.TestCase):
    """The hidden prompt keeps reading through a paste's line breaks."""

    def read(self, *chunks):
        reader = PasteReader()
        for chunk in chunks:
            if chunk is None:
                reader.quiet()
            else:
                reader.feed(chunk)
            if reader.done:
                break
        return reader

    def test_typed_then_enter_then_quiet(self):
        reader = self.read(b"abc", b"\r", None)
        self.assertTrue(reader.done)
        self.assertEqual("".join(reader.value().split()), "abc")

    def test_a_line_break_inside_a_bracketed_paste_does_not_end_it(self):
        reader = self.read(b"\x1b[200~sk-ant-oat01-abc\r\ndef\x1b[201~", None, b"\r", None)
        self.assertTrue(reader.done)
        self.assertEqual("".join(reader.value().split()), "sk-ant-oat01-abcdef")

    def test_an_unbracketed_paste_is_one_burst(self):
        # No bracketed paste: the rest of the paste arrives before BURST runs out.
        reader = self.read(b"sk-ant-oat01-abc\r\n", b"def\r", None)
        self.assertEqual("".join(reader.value().split()), "sk-ant-oat01-abcdef")

    def test_the_quiet_wait_starts_only_after_enter(self):
        reader = PasteReader()
        self.assertIsNone(reader.wait())
        reader.feed(b"abc")
        self.assertIsNone(reader.wait())
        reader.feed(b"\r")
        self.assertEqual(reader.wait(), ui.BURST)

    def test_markers_split_across_reads(self):
        reader = self.read(b"\x1b[20", b"0~abc\r\nd\x1b[2", b"01~", b"\r", None)
        self.assertEqual("".join(reader.value().split()), "abcd")

    def test_editing_keys(self):
        self.assertEqual(self.read(b"abx\x7fc\r", None).value().strip(), "abc")
        self.assertEqual(self.read(b"junk\x15abc\r", None).value().strip(), "abc")
        self.assertEqual(self.read(b"ab\x1b[Dc\r", None).value().strip(), "abc")  # an arrow key is ignored

    def test_enter_on_nothing_is_no_value(self):
        reader = self.read(b"\r")
        self.assertTrue(reader.done)
        self.assertEqual(reader.value(), "")

    def test_ctrl_d_ends(self):
        reader = self.read(b"abc\x04")
        self.assertTrue(reader.done)
        self.assertEqual(reader.value(), "abc")

    def test_the_count_behind_the_stars_leaves_out_line_breaks(self):
        self.assertEqual(self.read(b"\x1b[200~ab\r\ncd \x1b[201~").count(), 4)
        self.assertEqual(self.read(b"abx\x7f").count(), 2)

    def test_stars_never_wrap(self):
        self.assertEqual(ui.stars(5, 40), "*****")
        self.assertEqual(ui.stars(108, 20), "*" * 19 + "\u2026")
        self.assertEqual(len(ui.stars(108, 20)), 20)
        self.assertEqual(len(ui.stars(108, 0)), 8)


class PromptInATerminal(unittest.TestCase):
    """ask_pasted_secret in a real pseudo-terminal: nothing echoed, a paste kept whole, the rest thrown away."""

    def run_prompt(self, *writes):
        import pty
        import select
        import sys
        import time
        program = ("import json, sys\nfrom crewbox import ui\nui.is_interactive = lambda: True\n"
                   "value = ui.ask_pasted_secret('Q:')\nsys.stderr.write(json.dumps(value) + '\\n')\n")
        master, slave = pty.openpty()
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        proc = subprocess.Popen([sys.executable, "-c", program], stdin=slave, stdout=slave, stderr=subprocess.PIPE,
                                cwd=root, close_fds=True)
        os.close(slave)
        screen = b""
        try:
            deadline = time.monotonic() + 5
            while b"Q:" not in screen and time.monotonic() < deadline:  # wait for the prompt
                if select.select([master], [], [], 0.2)[0]:
                    screen += os.read(master, 4096)
            for data, pause in writes:
                os.write(master, data)
                time.sleep(pause)
            _, err = proc.communicate(timeout=10)
            while select.select([master], [], [], 0.2)[0]:
                try:
                    screen += os.read(master, 4096)
                except OSError:
                    break
        finally:
            os.close(master)
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        return json.loads(err.decode().strip().splitlines()[-1]), screen

    def test_a_bracketed_paste_over_two_lines(self):
        value, screen = self.run_prompt((b"\x1b[200~" + TOKEN[:40].encode() + b"\r\n" + TOKEN[40:].encode()
                                         + b"\x1b[201~", 0.5), (b"\r", 0.0))
        self.assertEqual("".join(value.split()), TOKEN)
        self.assertNotIn(TOKEN[:20].encode(), screen)  # never echoed
        for piece in (TOKEN[i:i + 4].encode() for i in range(13, len(TOKEN) - 4, 4)):
            self.assertNotIn(piece, screen)
        self.assertIn(b"\x1b[?2004h", screen)  # bracketed paste on while reading, then off
        self.assertIn(b"\x1b[?2004l", screen)
        # Stars instead, cut to the 80-column fallback width so the line never wraps.
        self.assertIn(b"Q: " + b"*" * 20, screen)
        last = screen.rsplit(b"\r\x1b[K", 1)[-1]
        self.assertTrue(last.startswith(b"Q: ****"))
        self.assertLessEqual(len(last.split(b"\x1b")[0].decode()), 80)

    def test_a_plain_paste_with_a_line_break(self):
        value, screen = self.run_prompt((TOKEN[:40].encode() + b"\r" + TOKEN[40:].encode() + b"\r", 0.0))
        self.assertEqual("".join(value.split()), TOKEN)
        self.assertNotIn(TOKEN[:20].encode(), screen)


if __name__ == "__main__":
    unittest.main()
