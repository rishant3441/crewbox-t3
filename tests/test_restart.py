import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from crewbox import restart
from crewbox.restart import Gate, Turn, TurnsUnknown
from crewbox.ui import CrewboxError, plain

NOW = datetime(2026, 12, 10, 4, 0, 0, tzinfo=timezone.utc)

# The columns crewbox reads, as T3 0.1.15's statev2.sqlite has them on a test server.
SCHEMA = """
CREATE TABLE orchestration_v2_projection_threads (
  thread_id TEXT PRIMARY KEY, project_id TEXT NOT NULL, title TEXT NOT NULL, default_provider TEXT NOT NULL,
  runtime_mode TEXT NOT NULL, interaction_mode TEXT NOT NULL, active_provider_thread_id TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, archived_at TEXT, deleted_at TEXT,
  payload_json TEXT NOT NULL, provider_instance_id TEXT, fork_run_ids_json TEXT);
CREATE TABLE orchestration_v2_projection_runs (
  run_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, ordinal INTEGER NOT NULL, provider TEXT NOT NULL,
  provider_thread_id TEXT, status TEXT NOT NULL, requested_at TEXT NOT NULL, completed_at TEXT,
  payload_json TEXT NOT NULL, provider_instance_id TEXT);
"""


def run_program(path):
    """The query program exactly as crewbox runs it as agentbox, here as the test's own user."""
    result = subprocess.run(
        [sys.executable, "-I", "-c", restart.RUNNING_TURNS, path, ",".join(restart.UNFINISHED),
         str(restart.BUSY_TIMEOUT)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
    return result.stdout


class Database(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "statev2.sqlite")
        db = sqlite3.connect(self.path)
        db.execute("PRAGMA journal_mode=WAL")  # as T3 keeps it
        db.executescript(SCHEMA)
        threads = [("t1", "Fix the tests", None), ("t2", "Write docs", None), ("t3", "Gone", "2026-12-10T00:00:00Z"),
                   ("t4", "Done", None)]
        for thread_id, title, deleted in threads:
            db.execute("INSERT INTO orchestration_v2_projection_threads (thread_id, project_id, title, "
                       "default_provider, runtime_mode, interaction_mode, created_at, updated_at, deleted_at, "
                       "payload_json) VALUES (?, 'p', ?, 'claudeAgent', 'full-access', 'default', 'x', 'x', ?, '{}')",
                       (thread_id, title, deleted))
        runs = [
            ("r1", "t1", "running", "2026-12-10T03:40:00.000Z",
             {"providerInstanceId": "claudeAgent_alex", "startedAt": "2026-12-10T03:41:00.000Z"}),
            ("r2", "t2", "waiting", "2026-12-10T03:58:00.000Z", {"providerInstanceId": "codex", "startedAt": None}),
            ("r3", "t3", "running", "2026-12-10T03:00:00.000Z", {"providerInstanceId": "codex"}),
            ("r4", "t4", "completed", "2026-12-10T02:00:00.000Z", {"providerInstanceId": "codex"}),
        ]
        for run_id, thread_id, status, requested, payload in runs:
            db.execute("INSERT INTO orchestration_v2_projection_runs (run_id, thread_id, ordinal, provider, status, "
                       "requested_at, payload_json) VALUES (?, ?, 1, 'x', ?, ?, ?)",
                       (run_id, thread_id, status, requested, json.dumps(payload)))
        db.commit()
        self.db = db  # held open, as T3 holds it
        self.addCleanup(db.close)

    def test_unfinished_runs_of_live_threads(self):
        turns = restart.parse_turns(run_program(self.path))
        self.assertEqual([t.run_id for t in turns], ["r1", "r2"])  # r3's thread is deleted, r4 finished
        first, second = turns
        self.assertEqual((first.title, first.instance, first.status), ("Fix the tests", "claudeAgent_alex", "running"))
        self.assertEqual(first.since, datetime(2026, 12, 10, 3, 41, tzinfo=timezone.utc))  # started, not asked
        self.assertEqual(second.since, datetime(2026, 12, 10, 3, 58, tzinfo=timezone.utc))  # not started yet

    def test_read_only_never_writes(self):
        before = os.stat(self.path).st_mtime_ns, sorted(os.listdir(self.tmp.name))
        restart.parse_turns(run_program(self.path))
        self.assertEqual((os.stat(self.path).st_mtime_ns, sorted(os.listdir(self.tmp.name))), before)

    def test_changed_schema_is_unknown_not_empty(self):
        self.db.execute("ALTER TABLE orchestration_v2_projection_runs RENAME TO renamed")
        self.db.commit()
        with self.assertRaises(TurnsUnknown) as caught:
            restart.parse_turns(run_program(self.path))
        self.assertIn("no such table", plain(str(caught.exception)))

    def test_missing_database_is_unknown(self):
        with self.assertRaises(TurnsUnknown):
            restart.parse_turns(run_program(os.path.join(self.tmp.name, "absent.sqlite")))


class Formatting(unittest.TestCase):
    def test_parse_time(self):
        self.assertEqual(restart.parse_time("2026-12-10T01:34:52.798Z"),
                         datetime(2026, 12, 10, 1, 34, 52, 798000, tzinfo=timezone.utc))
        self.assertIsNone(restart.parse_time(None))
        self.assertIsNone(restart.parse_time("soon"))

    def test_durations(self):
        self.assertEqual(restart.format_duration(42), "42 s")
        self.assertEqual(restart.format_duration(19 * 60 + 5), "19 min")
        self.assertEqual(restart.format_duration(3 * 3600 + 5 * 60), "3 h 05 min")
        self.assertEqual(restart.format_duration(5 * 86400), "5 days")
        self.assertEqual(restart.format_duration(-3), "0 s")

    def test_table_names_thread_instance_and_time(self):
        turn = Turn("r1", "t1", "Fix the tests", "waiting", "claudeAgent_alex", NOW - timedelta(minutes=19))
        text = restart.turns_table([turn], NOW, {"claudeAgent_alex": "Claude (alex) (claudeAgent_alex)"})
        self.assertIn("Fix the tests", plain(text))
        self.assertIn("Claude (alex) (claudeAgent_alex)", text)
        self.assertIn("19 min", text)
        self.assertIn("waiting for an answer", text)


def turn(run_id="r1", title="Fix the tests"):
    return Turn(run_id, "t-" + run_id, title, "running", "claudeAgent", NOW - timedelta(minutes=5))


class FakeClock:
    def __init__(self):
        self.now = 1000.0
        self.sleeps = 0

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps += 1
        self.now += seconds


def gate(polls, *, restart_now=False, interactive=True, answers=(), active=True, clock=None):
    """A Gate whose poll returns each item of `polls` in turn (an exception is raised)."""
    polls = list(polls)
    answers = list(answers)
    clock = clock or FakeClock()
    out = io.StringIO()

    def poll():
        value = polls.pop(0)
        if isinstance(value, BaseException):
            raise value
        return value

    def ask(_prompt):
        value = answers.pop(0)
        if isinstance(value, BaseException):
            raise value
        return value

    g = Gate(None, restart_now, poll=poll, service_active=lambda: active, interactive=lambda: interactive, ask=ask,
             clock=clock.clock, sleep=clock.sleep, now=lambda: NOW, out=out, labels={})
    return g, out, clock, polls


class Rule(unittest.TestCase):
    def test_no_turn_running_restarts_right_away(self):
        g, out, clock, _ = gate([[]], interactive=False)
        g.clear("x")
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(clock.sleeps, 0)

    def test_stopped_service_is_not_even_asked(self):
        g, out, _, polls = gate([], active=False)
        g.clear("x")
        self.assertEqual(polls, [])

    def test_restart_now_flag_restarts_without_asking(self):
        g, out, _, _ = gate([[turn()]], restart_now=True, answers=[])
        g.clear("x")
        self.assertTrue(g.approved)
        self.assertIn("Fix the tests", out.getvalue())
        self.assertIn("--restart-now: restarting now", out.getvalue())

    def test_no_terminal_stops_before_changing_anything(self):
        g, out, _, _ = gate([[turn()]], interactive=False)
        with self.assertRaises(CrewboxError) as caught:
            g.clear("x")
        self.assertIn("--restart-now", str(caught.exception))
        self.assertIn("--yes does not restart", str(caught.exception))
        self.assertIn("nothing was changed", str(caught.exception))
        self.assertIn("Fix the tests", out.getvalue())  # the running thread is still listed

    def test_restart_now(self):
        g, _, clock, _ = gate([[turn()]], answers=["r"])
        g.clear("x")
        self.assertTrue(g.approved)
        self.assertEqual(clock.sleeps, 0)

    def test_approved_once_is_not_asked_again(self):
        g, _, _, polls = gate([[turn()]], answers=["r"])
        g.clear("x")
        g.clear("y", changed_already=True)  # would pop from an empty list if it polled
        self.assertEqual(polls, [])

    def test_unclear_answer_asks_again(self):
        g, _, _, _ = gate([[turn()]], answers=["maybe", "R"])
        g.clear("x")
        self.assertTrue(g.approved)

    def test_ctrl_c_at_the_question_cancels(self):
        g, _, _, _ = gate([[turn()]], answers=[KeyboardInterrupt()])
        with self.assertRaises(CrewboxError):
            g.clear("x")


class Wait(unittest.TestCase):
    def test_waits_until_the_turns_finish(self):
        # Asked: running. Then two checks still running, the second with a new turn, then none.
        g, out, clock, polls = gate([[turn()], [turn()], [turn(), turn("r2", "Write docs")], []], answers=[""])
        g.clear("x")
        self.assertFalse(g.approved)  # it waited; nothing was interrupted
        self.assertEqual(polls, [])
        self.assertEqual(clock.sleeps, 3 * g.poll_seconds)  # a one-second countdown before each check
        text = out.getvalue()
        self.assertIn("1 turn(s) still running; waited 0 s; checking again in 10 s (Ctrl-C cancels)", text)
        self.assertIn("checking again in 1 s", text)
        self.assertIn("2 turn(s) still running; waited 20 s", text)
        self.assertIn("still running:", text)  # the list is shown again when it changes
        self.assertIn("Write docs", text)
        self.assertIn("no agent turn is running any more (waited 30 s)", text)

    def test_ctrl_c_while_waiting_cancels(self):
        clock = FakeClock()
        calls = {"n": 0}

        def sleep(seconds):
            calls["n"] += 1
            if calls["n"] == 4:
                raise KeyboardInterrupt
            clock.sleep(seconds)

        g, out, _, _ = gate([[turn()]], answers=["w"], clock=clock)
        g._sleep = sleep
        with self.assertRaises(CrewboxError) as caught:
            g.clear("x")
        self.assertIn("Stopped waiting", str(caught.exception))
        self.assertIn("nothing was changed", str(caught.exception))

    def test_a_failed_check_while_waiting_is_retried(self):
        g, out, _, _ = gate([[turn()], TurnsUnknown("database is locked"), []], answers=["w"])
        g.clear("x")
        self.assertIn("could not read T3's database this time (database is locked); trying again", out.getvalue())


class Unknown(unittest.TestCase):
    def test_unknown_with_restart_now_restarts(self):
        g, out, _, _ = gate([TurnsUnknown("no such table")], restart_now=True)
        g.clear("x")
        self.assertTrue(g.approved)
        self.assertIn("could not tell whether agent turns are running: no such table", out.getvalue())

    def test_unknown_without_terminal_stops(self):
        g, _, _, _ = gate([TurnsUnknown("no such table")], interactive=False)
        with self.assertRaises(CrewboxError):
            g.clear("x")

    def test_unknown_is_never_taken_as_quiet(self):
        g, _, _, _ = gate([TurnsUnknown("no such table")], answers=[""])  # Enter = no
        with self.assertRaises(CrewboxError):
            g.clear("x")
        g, _, _, _ = gate([TurnsUnknown("no such table")], answers=["y"])
        g.clear("x")
        self.assertTrue(g.approved)


class Restart(unittest.TestCase):
    def test_restart_checks_again_then_restarts(self):
        g, out, _, polls = gate([[]])
        with mock.patch.object(restart.apply, "t3_status", return_value={"service": {"installed": True}}), \
                mock.patch.object(restart.t3settings, "restart_t3", return_value="Restarted.") as restart_t3, \
                mock.patch.object(restart.apply, "wait_for_t3") as wait_for_t3, \
                mock.patch("crewbox.restart.plan"), mock.patch("crewbox.restart.changed"):
            g.restart("settings.json changed")
        self.assertEqual(polls, [])
        restart_t3.assert_called_once()
        wait_for_t3.assert_called_once()

    def test_no_terminal_after_the_change_says_so(self):
        g, _, _, _ = gate([[turn()]], interactive=False)
        with mock.patch.object(restart.apply, "t3_status", return_value={"service": {"installed": True}}), \
                mock.patch.object(restart.t3settings, "restart_t3") as restart_t3:
            with self.assertRaises(CrewboxError) as caught:
                g.restart("x")
        restart_t3.assert_not_called()
        self.assertIn("T3 was not restarted", str(caught.exception))

    def test_not_installed_is_not_restarted(self):
        g, _, _, polls = gate([[turn()]])
        with mock.patch.object(restart.apply, "t3_status", return_value=None), \
                mock.patch.object(restart.t3settings, "restart_t3") as restart_t3, \
                mock.patch("crewbox.restart.note"):
            g.restart("x")
        restart_t3.assert_not_called()


if __name__ == "__main__":
    unittest.main()
