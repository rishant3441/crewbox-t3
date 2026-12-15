"""`t3 up --connect` on a pseudo-terminal crewbox owns.

A stand-in prints T3 Connect's device sign-in prompt as T3 0.1.15 formats it (apps/server/src/cli/connect.ts,
`formatDeviceAuthorizationPrompt`): crewbox must show each line as T3's own, promptly and whole (the link uncut),
while the program sees a terminal and nothing the member types reaches it. The test account plays agentbox, with
`Agentbox.argv` running the stand-in directly (tests/test_hostile_output.py)."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import contextlib
import io
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

import signal

from crewbox import agentbox, ui
from crewbox.agentbox import SYSTEM_PATH, Agentbox
from crewbox.ui import CrewboxError
from tests.test_hostile_output import direct_argv

LINK = "https://accounts.example.test/device?user_code=BCDF-GHJK&client=" + "q" * 70
# T3's prompt, then what the stand-in saw: a terminal on its input and output, TERM, and what reached its input.
PROMPT = f"""#!/usr/bin/python3 -I
import os, select, sys, time
print("Sign in to T3 Connect. Open on any device:\\n  {LINK}\\nCode: BCDF-GHJK\\n"
      "Waiting for approval. Expires in 10 min. Ctrl+C cancels.", flush=True)
ready, _, _ = select.select([0], [], [], 1.5)
got = os.read(0, 100) if ready else b""
print(f"tty={{os.isatty(0)}},{{os.isatty(1)}} term={{os.environ.get('TERM')}} color={{os.environ.get('NO_COLOR')}} "
      f"read={{len(got)}}", flush=True)
sys.stdout.write("Connected as friend")  # a last line without a newline
sys.stdout.flush()
time.sleep(1.0)
"""
SLOW = "#!/usr/bin/python3 -I\nimport time\nprint('starting', flush=True)\ntime.sleep(30)\n"
# Leaves a process of its own holding the terminal open after it ends. Each one's pid is written at its
# spawn into the test's own folder, and the test stops exactly those (they were once left running).
LINGERS = ("#!/bin/sh\n(sleep 30 >/dev/null 2>&1 <&- & echo $! >> {pids}) ; sleep 30 &\necho $! >> {pids}\n"
           "echo done\n")


@unittest.skipUnless(shutil.which("env", path=SYSTEM_PATH) and os.path.exists("/usr/bin/python3"),
                     "needs /usr/bin/env and /usr/bin/python3")
class SignInOnAPseudoTerminal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="crewbox-test-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(self.home, ".local", "bin"), 0o700)
        patcher = mock.patch.object(Agentbox, "argv", direct_argv)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.agent = Agentbox(user="tester", uid=os.geteuid(), gid=os.getegid(), home=self.home)

    def stand_in(self, text):
        path = os.path.join(self.home, ".local", "bin", "t3")
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, 0o755)

    def run_t3(self, timeout=60):
        shown = []
        start = time.monotonic()

        def record(text=""):
            # As the member's 80-column terminal gets it: `ui.render` lays a marked line out on marked rows.
            for row in ui.render(text, 80):
                shown.append((time.monotonic() - start, row))
        with mock.patch.object(agentbox, "say", side_effect=record), mock.patch.dict(os.environ, {"COLUMNS": "80"}):
            result = self.agent.run(["t3", "up", "--connect", "--headless", "--yes"], capture=False, pty=True,
                                    timeout=timeout)
        return result, shown, time.monotonic() - start

    def test_the_prompt_is_shown_whole_and_promptly_as_t3s(self):
        self.stand_in(PROMPT)
        result, shown, took = self.run_t3()
        self.assertEqual(result.returncode, 0)
        lines = [text for _, text in shown]
        # The link, longer than the 80 columns, is cut onto marked rows of 80, so no part of it starts a row of
        # its own; joined again it is whole. The code is on its own line as well.
        self.assertEqual(lines[0], "  t3 | Sign in to T3 Connect. Open on any device:")
        self.assertEqual([len(row) for row in lines[1:3]], [80, len("  t3 |   " + LINK) - 73])
        self.assertTrue(all(row.startswith("  t3 | ") for row in lines))
        self.assertEqual("".join(row[len("  t3 | "):] for row in lines[1:3]), "  " + LINK)
        self.assertEqual(lines[3:5], ["  t3 | Code: BCDF-GHJK",
                                      "  t3 | Waiting for approval. Expires in 10 min. Ctrl+C cancels."])
        # Shown as it came, while T3 still waits for the approval: not when it ends.
        self.assertLess(max(at for at, _ in shown[:5]), 1.2)
        # It saw a terminal, no colours, and nothing reached its input.
        self.assertEqual(lines[5], "  t3 | tty=True,True term=dumb color=1 read=0")
        # The last line, without a newline, is shown too, before the program ends.
        self.assertEqual(lines[6], "  t3 | Connected as friend")
        self.assertLess(shown[6][0], took - 0.3)

    def test_a_run_that_doesnt_end_is_stopped_at_its_limit(self):
        self.stand_in(SLOW)
        start = time.monotonic()
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(CrewboxError) as caught:
                self.run_t3(timeout=1)
        # Without a unit to stop (the test runs it directly), crewbox waits 15 s, then sends SIGTERM (`_stop`).
        self.assertLess(time.monotonic() - start, 25)
        self.assertIn("did not finish within 1 s", str(caught.exception))

    def test_a_process_left_holding_the_terminal_isnt_waited_for(self):
        pids = os.path.join(self.tmp, "pids")
        self.addCleanup(stop_recorded, pids)
        self.stand_in(LINGERS.format(pids=pids))
        result, shown, took = self.run_t3()
        self.assertEqual([text for _, text in shown], ["  t3 | done"])
        self.assertLess(took, 5)


def stop_recorded(path):
    """Stop the stand-in's leftover `sleep 30`s: only the pids it wrote at their spawn, and only while each is still
    that `sleep` (CLAUDE.md: kill only what you started and captured at spawn)."""
    try:
        with open(path) as f:
            pids = [int(line) for line in f if line.strip().isdigit()]
    except OSError:
        return
    for pid in pids:
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                if f.read() != b"sleep\x0030\x00":
                    continue
            os.kill(pid, signal.SIGTERM)
        except (OSError, ProcessLookupError):
            pass


if __name__ == "__main__":
    unittest.main()
