"""Restarting T3's service: which agent turns would stop, and the one rule every restart follows.

A restart of T3's service stops every agent turn running on this host:

- no turn running: restart right away;
- turns running: list them (title, instance, how long running) and ask whether
  to wait or restart now; `--restart-now` restarts without asking (`--yes`
  answers ordinary questions only, never this one);
- waiting polls until the turns finish, with a visible countdown; Ctrl-C cancels.

T3 0.1.15 has no command that lists running turns across projects, so crewbox
reads T3's own database read-only, as agentbox: `mode=ro` with a short
busy timeout, never `immutable=1`, as a service of agentbox's user manager.
If that read fails, crewbox says it cannot tell, and never assumes that
nothing is running.

Commands call `Gate.clear()` before they change anything that needs a restart,
so stopping there (no, Ctrl-C, no terminal) leaves nothing half done; then
`Gate.restart()` after the change, which checks once more unless the member
already chose to restart now.
"""

from __future__ import annotations

import json
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone

from . import apply, t3settings
from .agentbox import Agentbox
from .ui import DISPLAY_MARKS, CrewboxError, Theirs, changed, clean, plain, render, is_interactive, note, plan, say, shown, table, their_json, theirs

# A run in one of these has not finished (OrchestrationV2RunStatus in T3's contracts).
# "waiting" is a turn blocked on a person's answer: a restart ends it too.
UNFINISHED = ("preparing", "queued", "starting", "running", "waiting")
BUSY_TIMEOUT = 2  # seconds SQLite waits for T3's own writes before giving up
POLL_SECONDS = 10

# Run as agentbox: one read-only query for unfinished runs, across all projects.
# Prints {"turns": [...]} or {"error": "..."}; only titles, ids, statuses and times leave it.
RUNNING_TURNS = r"""
import json, sqlite3, sys, urllib.parse
path, statuses, timeout = sys.argv[1], sys.argv[2].split(","), float(sys.argv[3])
query = (
    "SELECT r.run_id, r.thread_id, r.status, r.requested_at, r.payload_json, t.title, t.deleted_at "
    "FROM orchestration_v2_projection_runs r "
    "LEFT JOIN orchestration_v2_projection_threads t ON t.thread_id = r.thread_id "
    "WHERE r.status IN (" + ",".join("?" * len(statuses)) + ") ORDER BY r.requested_at"
)
try:
    db = sqlite3.connect("file:" + urllib.parse.quote(path) + "?mode=ro", uri=True, timeout=timeout)
    try:
        rows = db.execute(query, statuses).fetchall()
    finally:
        db.close()
except Exception as e:
    print(json.dumps({"error": type(e).__name__ + ": " + str(e)}))
    sys.exit(0)
turns = []
for run_id, thread_id, status, requested_at, payload_json, title, deleted_at in rows:
    if deleted_at:
        continue
    try:
        payload = json.loads(payload_json or "{}")
    except ValueError:
        payload = {}
    turns.append({
        "runId": run_id, "threadId": thread_id, "status": status, "title": title,
        "instance": payload.get("providerInstanceId"), "requestedAt": requested_at,
        "startedAt": payload.get("startedAt"),
    })
print(json.dumps({"turns": turns}))
"""


class TurnsUnknown(Exception):
    """crewbox could not tell which turns are running."""


@dataclass(frozen=True)
class Turn:
    run_id: str
    thread_id: str
    title: str
    status: str
    instance: str
    since: datetime | None  # when the turn started, or was asked for if it has not started


def parse_time(text: str | None) -> datetime | None:
    """An ISO time from T3 (`2026-12-10T01:34:52.798Z`) as an aware datetime; None if it is not one."""
    if isinstance(text, Theirs):
        text = text.raw  # Parsed to a date, never shown
    if not isinstance(text, str) or not text.strip():
        return None
    value = text.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(value)
        parsed = parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        # A time at the calendar's edge that is no instant in UTC (`9999-12-31T23:59:59-08:00`) is no
        # time crewbox uses; one that is (`0001-01-01T00:00:00Z`) may still not fit the local zone (devices.when).
        parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None
    return parsed


def parse_turns(stdout) -> list[Turn]:
    """The running-turn program's output, or TurnsUnknown with why. The program reads T3's database as agentbox, so
    every string in its answer is agentbox's (a Theirs)."""
    try:
        data = their_json(stdout)
    except (ValueError, TypeError) as exc:
        raise TurnsUnknown("the database query gave no result") from exc
    if not isinstance(data, dict) or "turns" not in data:
        raise TurnsUnknown(shown(data.get("error") if isinstance(data, dict) else data) or "no result")
    turns = []
    for entry in data["turns"]:
        turns.append(Turn(
            run_id=Theirs(entry.get("runId")),
            thread_id=Theirs(entry.get("threadId")),
            title=entry.get("title") or "(untitled thread)",
            status=Theirs(entry.get("status")),
            instance=entry.get("instance") or "?",
            since=parse_time(entry.get("startedAt")) or parse_time(entry.get("requestedAt")),
        ))
    return turns


def database_path(agent_home: str) -> str:
    return f"{agent_home}/.t3/userdata/statev2.sqlite"


def running_turns(agent: Agentbox) -> list[Turn]:
    """Every unfinished agent turn on this host, from T3's database (read-only). The read runs as a service of
    agentbox's user manager: the database is a file agents can write, and SQLite parses it."""
    try:
        result = agent.python(RUNNING_TURNS, [database_path(agent.home), ",".join(UNFINISHED), str(BUSY_TIMEOUT)],
                              timeout=60, managed=True)
    except CrewboxError as exc:
        raise TurnsUnknown(str(exc)) from exc
    if result.returncode != 0:
        raise TurnsUnknown(theirs((result.stderr or Theirs("")).strip()[-300:]) or f"exit {result.returncode}")
    return parse_turns(result.stdout)


def format_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} s"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return f"{hours} h {minutes:02d} min"
    return f"{hours // 24} days"


STATUS_WORDS = {
    "running": "running",
    "starting": "starting",
    "preparing": "preparing",
    "queued": "queued",
    "waiting": "waiting for an answer",
}


def turns_table(turns: list[Turn], now: datetime, labels: dict[str, str] | None = None) -> str:
    """How long running, thread title, instance, status: one row per turn. crewbox's own duration comes first, so no
    thread's title (agentbox's data) starts a line."""
    labels = labels or {}
    rows = []
    for turn in turns:
        how_long = format_duration((now - turn.since).total_seconds()) if turn.since else "?"
        # Titles, instances and statuses come from T3's database, agentbox's.
        rows.append([how_long, shown(turn.title), shown(labels.get(turn.instance, turn.instance)),
                     shown(STATUS_WORDS.get(turn.status, turn.status))])
    return "\n".join("  " + line for line in table(["Running for", "Thread", "Instance", "Status"], rows).splitlines())


def instance_labels(agent: Agentbox) -> dict[str, str]:
    """Instance id -> what to call it: the display name T3 shows, or the id."""
    try:
        instances = t3settings.list_instances(t3settings.load(agent), agent.home)
    except CrewboxError:
        return {}
    return {i.id: (f"{i.display_name} ({i.id})" if i.display_name else i.id) for i in instances}


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Gate:
    """The restart rule for one crewbox command.

    The functions it calls are parameters so the rule and its wait loop can be
    tested with a fake clock.
    """

    def __init__(self, agent: Agentbox | None, restart_now: bool, *, poll=None, service_active=None,
                 interactive=None, ask=None, clock=time.monotonic, sleep=time.sleep, now=_now,
                 out=None, labels=None, poll_seconds: int = POLL_SECONDS):
        self.agent = agent
        self.restart_now = restart_now  # --restart-now; --yes never stands in for it
        self.approved = False  # the member, or --restart-now, accepted that running turns stop
        self._poll = poll or (lambda: running_turns(agent))
        self._service_active = service_active or (lambda: apply.t3_service_active(agent))
        self._interactive = interactive or is_interactive
        self._ask = ask or input
        self._clock = clock
        self._sleep = sleep
        self._now = now
        self._out = out
        self._labels = labels
        self.poll_seconds = poll_seconds

    # --- output ---------------------------------------------------------------------

    def _say(self, message: str = "") -> None:
        if self._out is None:
            say(message)
        else:
            for row in render(clean(message)):  # Laid out as `say` lays it out
                self._out.write(row + "\n")


    def _status_line(self, message: str) -> None:
        """One line that rewrites itself on a terminal; a plain line otherwise."""
        out = self._out or sys.stdout
        if DISPLAY_MARKS.search(message):  # Never agentbox's text outside `render`; a plain line instead
            self._say(message)
            return
        message = plain(clean(message))  # crewbox's own counts and times
        if out.isatty():
            out.write("\r\x1b[K" + message)
            out.flush()
        else:
            out.write(message + "\n")

    def _end_status_line(self) -> None:
        out = self._out or sys.stdout
        if out.isatty():
            out.write("\n")

    def _labels_now(self) -> dict[str, str]:
        if self._labels is None:
            self._labels = instance_labels(self.agent) if self.agent else {}
        return self._labels

    def _show(self, turns: list[Turn]) -> None:
        for line in turns_table(turns, self._now(), self._labels_now()).split("\n"):
            self._say(line)

    # --- the rule -------------------------------------------------------------------

    def clear(self, why: str, *, changed_already: bool = False) -> None:
        """Return when T3 may restart now; raise CrewboxError when the member stops.

        Call it before changing anything that needs a restart (changed_already=False),
        so stopping leaves nothing half done.
        """
        if self.approved or not self._service_active():
            return
        after = ("crewbox has made its change, but T3 was not restarted and will not see it until it is"
                 if changed_already else "nothing was changed")
        try:
            turns = self._poll()
        except TurnsUnknown as exc:
            self._unknown(why, str(exc), after)
            return
        if not turns:
            return
        self._say(f"  note  T3 must restart ({why}), which stops every agent turn running on this host.")
        self._say(f"        {len(turns)} turn(s) running now:")
        self._show(turns)
        if self.restart_now:
            self._say("  note  --restart-now: restarting now; these turns stop.")
            self.approved = True
            return
        if not self._interactive():
            raise CrewboxError(f"{len(turns)} agent turn(s) are running, and there is no terminal to ask whether to "
                               f"wait. Rerun in a terminal, or with --restart-now to restart now (--yes does not "
                               f"restart over running turns). Not restarted; {after}.")
        while True:
            try:
                answer = self._ask("  Wait for them to finish, or restart now? [W/r] (Ctrl-C cancels) ")
            except (EOFError, KeyboardInterrupt):
                raise CrewboxError(f"Not restarted; {after}.") from None
            answer = answer.strip().lower()
            if answer in ("", "w", "wait"):
                self.wait(turns, after)
                return
            if answer in ("r", "restart", "restart now"):
                self.approved = True
                return

    def _unknown(self, why: str, reason: str, after: str) -> None:
        self._say(f"  WARN  T3 must restart ({why}), but crewbox could not tell whether agent turns are running: "
                  f"{shown(reason)}")
        if self.restart_now:
            self._say("  note  --restart-now: restarting anyway; any running turn stops.")
            self.approved = True
            return
        if not self._interactive():
            raise CrewboxError(f"Could not tell whether agent turns are running. Rerun in a terminal to decide, "
                               f"or with --restart-now to restart anyway. Not restarted; {after}.")
        try:
            answer = self._ask("  Restart T3 anyway? Any running turn stops. [y/N] ")
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            raise CrewboxError(f"Not restarted; {after}.")
        self.approved = True

    def wait(self, turns: list[Turn], after: str = "nothing was changed") -> None:
        """Poll until no turn is running, counting down to each check. Ctrl-C stops."""
        start = self._clock()
        listed = sorted(t.run_id for t in turns)
        try:
            while True:
                for remaining in range(self.poll_seconds, 0, -1):
                    waited = format_duration(self._clock() - start)
                    self._status_line(f"  wait  {len(listed)} turn(s) still running; waited {waited}; "
                                      f"checking again in {remaining} s (Ctrl-C cancels)")
                    self._sleep(1)
                try:
                    turns = self._poll()
                except TurnsUnknown as exc:
                    self._end_status_line()
                    self._say(f"  WARN  could not read T3's database this time ({shown(exc)}); trying again")
                    continue
                if not turns:
                    self._end_status_line()
                    self._say(f"  ok    no agent turn is running any more (waited "
                              f"{format_duration(self._clock() - start)})")
                    return
                ids = sorted(t.run_id for t in turns)
                if ids != listed:
                    self._end_status_line()
                    self._say("        still running:")
                    self._show(turns)
                listed = ids
        except KeyboardInterrupt:
            self._end_status_line()
            raise CrewboxError(f"Stopped waiting. Not restarted; {after}.") from None

    def restart(self, why: str) -> None:
        """Restart T3's service under the rule, then wait until it answers again."""
        status = apply.t3_status(self.agent)
        if not status or not (status.get("service") or {}).get("installed"):
            note(f"T3's service is not installed yet; it will read the new settings when it starts ({why})")
            return
        self.clear(why, changed_already=True)
        plan(f"restart T3's service ({why})")
        output = t3settings.restart_t3(self.agent)
        apply.wait_for_t3(self.agent)
        changed("T3's service restarted" + (f": {theirs(output.splitlines()[-1])}" if output else ""))
