"""crewbox's unit tests.

No unit test may act as another account. A test that forgot to stub a step that runs as agentbox would,
with a passwordless sudo rule in place, run crewbox's real code as the real agentbox (a
`revoke` of the laptop's ChatGPT plan token, from test_uninstall). So every program a test starts goes through this
check, which refuses sudo, su, runuser, doas, pkexec and setpriv; a test that mocks `subprocess.Popen` never gets here.

The check judges every word of a command, not just its first (`env sudo`), the
script of `sh -c` and a `shell=True` string word by word, `executable=`, and `os.system`, `os.exec*`, `os.spawn*`,
`os.posix_spawn*` and `pty.fork` as well as `subprocess`. It also refuses `systemd-run`, `loginctl`, and `systemctl`
or `busctl --user`, so no test reaches the developer's own systemd user manager (a test run once left 60 transient units
there), and
it refuses to run as root, since tests patch `os.geteuid` and `os.chown` process-wide. Each test file imports this
package first (`import tests`), so it holds when a file is run directly too.

Only `tests.test_managed.Live` reaches agentbox, and only with CREWBOX_LIVE=1 set for that class alone, never for
the whole suite (with a passwordless sudo rule, that once revoked a real token). The live
hostile-output tool, run by hand, allows itself in its own process (`live_program`), without the variable.
"""

import os
import pty
import shlex
import subprocess

_STARTS_AS_ANOTHER = {"sudo", "su", "runuser", "doas", "pkexec", "setpriv"}
# Programs that start or change something in a systemd manager: systemd-run always; systemctl and busctl
# with --user, the developer's own manager. (A test may ask the system manager a question, as `changes` does.)
_STARTS_UNITS = {"systemd-run", "loginctl", "machinectl"}
_USER_MANAGER = {"systemctl", "busctl"}
_SHELLS = {"sh", "bash", "dash", "zsh", "ksh"}

if os.geteuid() == 0 and os.environ.get("CREWBOX_TESTS_AS_ROOT") != "yes-i-mean-it":
    raise SystemExit("crewbox's unit tests never run as root: they patch os.geteuid and os.chown process-wide "
                     ". Run them as yourself.")


_live_program = None  # set by a live tool's own `__main__` (tests.hostile_output), never by the environment


def live_program(name: str) -> None:
    """A live tool run by hand (`python3 -m tests.hostile_output <home>`) reaches agentbox through sudo: allowed
    in that one process, by that tool's own `__main__` block, which test discovery never runs. No environment
    variable is set, so nothing it starts and no other run inherits it (CREWBOX_LIVE=1 is only for
    tests.test_managed.Live)."""
    global _live_program
    _live_program = name


def _live() -> bool:
    return os.environ.get("CREWBOX_LIVE") == "1" or _live_program is not None


def _words(command) -> list[str]:
    """Every word a command line could start: each argument, and a shell script's words, split again."""
    if isinstance(command, (str, bytes)):  # a shell's script: split as a shell would, `;`, `&&` and `|` included
        text = os.fsdecode(command)
        lex = shlex.shlex(text, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        lex.commenters = ""
        try:
            return list(lex)
        except ValueError:
            return text.replace(";", " ").replace("&", " ").replace("|", " ").split()
    words = [os.fsdecode(w) if isinstance(w, (str, bytes, os.PathLike)) else str(w) for w in command]
    out = []
    reads_only = os.path.basename(words[0]) in _SHELLS and "-n" in words[1:words.index("-c")] if "-c" in words else False
    for i, word in enumerate(words):
        out.append(word)
        if i and words[i - 1] == "-c" and not reads_only \
                and os.path.basename(words[0]) in _SHELLS | {"env"} | _STARTS_AS_ANOTHER:
            out += _words(word)  # `sh -c "sudo ..."`; `bash -n -c` only reads it
    return out


def judge(command, executable=None, how: str = "start") -> None:
    """Refuse a command a unit test must never run (see above)."""
    if _live():
        return
    words = _words(command) + ([os.fsdecode(executable)] if executable else [])
    for word in words:
        name = os.path.basename(word)
        if name in _STARTS_AS_ANOTHER:
            raise RuntimeError(f"a unit test tried to {how} {name}: tests never act as another account")
        if name in _STARTS_UNITS or (name in _USER_MANAGER and "--user" in words):
            raise RuntimeError(f"a unit test tried to {how} {name}: tests never reach the developer's own "
                               "systemd user manager, or start units anywhere")


_popen_init = subprocess.Popen.__init__


def _no_other_account(self, args, *rest, **kwargs):
    judge(args, kwargs.get("executable"))
    _popen_init(self, args, *rest, **kwargs)


subprocess.Popen.__init__ = _no_other_account


def _wrap(module, name, words_of):
    real = getattr(module, name, None)
    if real is None or getattr(real, "_crewbox_guard", False):
        return

    def guarded(*args, **kwargs):
        judge(words_of(*args, **kwargs), how=f"{module.__name__}.{name}")
        return real(*args, **kwargs)
    guarded._crewbox_guard = True
    setattr(module, name, guarded)


_wrap(os, "system", lambda command: command)
for _name in ("execv", "execve"):  # the other exec* functions and os.spawn* call these
    _wrap(os, _name, lambda path, argv, *rest: [path, *argv])
for _name in ("posix_spawn", "posix_spawnp"):
    _wrap(os, _name, lambda path, argv, *rest, **kwargs: [path, *argv])


def _no_fork(*args, **kwargs):
    if not _live():
        raise RuntimeError("a unit test tried pty.fork: what its child runs can't be judged; use "
                           "subprocess with a pty from os.openpty")
    return _pty_fork(*args, **kwargs)


_pty_fork = pty.fork
if not getattr(pty.fork, "_crewbox_guard", False):
    _no_fork._crewbox_guard = True
    pty.fork = _no_fork


# crewbox carries agentbox's text tagged (each printable ASCII character moved into the Private Use
# Area, `crewbox.ui._tag`) until a screen row is printed. A test that looks for text in a line crewbox built would
# otherwise not find it, and, worse, a test that checks a value is *not* there would pass whatever the line held. So
# for a string holding tagged text, `assertNotIn` and `assertNotRegex` check what the screen shows as well, and fail
# if either form holds the needle; `assertIn` and `assertRegex` pass if either form does.
import unittest as _unittest  # noqa: E402

_UNTAG = {0xE000 + _c: _c for _c in range(0x20, 0x7F)}


def _forms(container):
    if isinstance(container, str) and any(0xE020 <= ord(_ch) <= 0xE07E for _ch in container):
        return [container, container.translate(_UNTAG)]
    return [container]


# `ui.render` moves a word of crewbox's own that the terminal would cut at a row's end to
# the next row, with blanks before it, so a sentence crewbox printed may hold a run of blanks where it had one.
# `assertIn` and `assertRegex` also pass when the needle is in the text with each run of blanks read as one (the
# needle's too); the negative checks are unchanged (any form holding the needle fails them).
_BLANKS = __import__("re").compile(r" {2,}")


def _collapsed(text):
    return _BLANKS.sub(" ", text) if isinstance(text, str) else text


def _either(real, positive):
    if getattr(real, "_crewbox_untag", False):
        return real

    def check(self, first, second, *args, **kwargs):
        container = second
        forms = _forms(container)
        if positive and isinstance(container, str) and isinstance(first, str):
            failures = []
            for needle, form in [(first, f) for f in forms] + [(_collapsed(first), _collapsed(f)) for f in forms]:
                try:
                    return real(self, needle, form, *args, **kwargs)
                except self.failureException as exc:
                    failures.append(exc)
            raise failures[0]
        if len(forms) == 1:
            return real(self, first, second, *args, **kwargs)
        if positive:
            failures = []
            for form in forms:
                try:
                    return real(self, first, form, *args, **kwargs)
                except self.failureException as exc:
                    failures.append(exc)
            raise failures[-1]
        for form in forms:
            real(self, first, form, *args, **kwargs)
    check._crewbox_untag = True
    return check


def _either_regex(real, positive):
    if getattr(real, "_crewbox_untag", False):
        return real

    def check(self, text, regex, *args, **kwargs):
        forms = _forms(text)
        if positive and isinstance(text, str):
            failures = []
            for form in forms + [_collapsed(f) for f in forms]:
                try:
                    return real(self, form, regex, *args, **kwargs)
                except self.failureException as exc:
                    failures.append(exc)
            raise failures[0]
        if len(forms) == 1:
            return real(self, text, regex, *args, **kwargs)
        if positive:
            failures = []
            for form in forms:
                try:
                    return real(self, form, regex, *args, **kwargs)
                except self.failureException as exc:
                    failures.append(exc)
            raise failures[-1]
        for form in forms:
            real(self, form, regex, *args, **kwargs)
    check._crewbox_untag = True
    return check


_unittest.TestCase.assertIn = _either(_unittest.TestCase.assertIn, True)
_unittest.TestCase.assertNotIn = _either(_unittest.TestCase.assertNotIn, False)
_unittest.TestCase.assertRegex = _either_regex(_unittest.TestCase.assertRegex, True)
_unittest.TestCase.assertNotRegex = _either_regex(_unittest.TestCase.assertNotRegex, False)


# Every line crewbox
# lays out for the screen, in every test, is checked before `ui.render` places it. A backticked command, or a `run`
# line, that holds a value of agentbox's (tagged, a `Theirs` or a `Checked` made into text) is a bug in crewbox: the
# test fails here, with an exception crewbox's own `except Exception` can't swallow, even where `render` would have
# shown NO_COMMAND in its place. A test of that fallback itself uses `ui.render.__wrapped__`.
class AgentTextInCommand(BaseException):
    """A command crewbox built holds agentbox's text."""


def _guard_render():
    from crewbox import ui as _ui
    real = _ui.render
    if getattr(real, "_crewbox_guard", False):
        return

    def render(line, *args, **kwargs):
        parts = _ui._parts(_ui._line(line))
        found = _ui.agent_text_in_command(parts)
        if found is not None:
            raise AgentTextInCommand(f"crewbox built a command holding agentbox's text: {_ui.plain(line)!r}")
        return real(line, *args, **kwargs)
    render._crewbox_guard = True
    render.__wrapped__ = real
    _ui.render = render


_guard_render()
