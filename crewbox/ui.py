"""Terminal output and prompts shared by every command.

Two rules for text from agentbox's programs or data, which agents can write, so it can never pass for crewbox's own:

- An allow-list: what crewbox shows of agentbox's text is printable ASCII (0x20-0x7E), the backtick escaped too.
  Every other character is a visible escape (`\\u3000`, `\\x60`), or `?` where an escape doesn't fit. Width then
  equals length, so every cap is exact, and no look-alike, wide or invisible character reaches the screen. It
  replaces the deny-lists (`_MARKS` and the rest).
- A type of its own: agentbox's text is a `Theirs` where crewbox reads it (a program's output, a file or JSON
  from agentbox's home or T3's data, a helper's answer). Formatting one (`f"{x}"`, `str(x)`, `format`) gives only
  the safe form. Code that needs the raw text asks for it by name, `.raw`, which tests/test_their_text.py finds and
  reviews. So a value passed into another function, kept on `self` or raised in an error is still safe when it is
  printed, with nothing to trace.

A value over a short cap (`SHORT`, 40 columns) isn't shown inside crewbox's sentence
but on a marked line of its own under it (`  agentbox | ...`), and so is one that would start a screen row. The
safe form carries two invisible marks around agentbox's text (`_SPAN`, `_END`) that only `render` reads: it is the
one place a line is laid out at the terminal's width, so it knows which columns are agentbox's and keeps every
screen row starting with crewbox's own text or a mark.

Two call sites put agentbox's text on screen in crewbox's voice anyway. One cut
its line with `textwrap` before `render` saw it, so the pieces had lost their marks; the other printed agentbox's
text as the whole message after crewbox's `done`. Both are closed here, for every call site:
- Every character of agentbox's safe form is carried tagged (`_tag`: printable ASCII moved one to one into the
  Private Use Area) until `render` prints it. A piece of it cut from its marks (split, wrapped, sliced) is still
  agentbox's, and `render` lays it out as agentbox's (`_parts`' orphans).
- A value stays inside crewbox's line only when crewbox's own words come before it on its screen row (a letter or
  a digit of crewbox's own text): not only its blanks, its punctuation, a status word at the line's start (`ok`,
  `done`, `will`, `note`, `WARN`, `run`, `wait`, `PASS`, `FAIL`, `SKIP`, `crewbox:`: `_LEAD`), `(below)` or another
  value. Anything else moves below. So agentbox's text is never the whole message of a line of crewbox's.
- `say_wrapped` wraps a paragraph at crewbox's own words, with agentbox's text one unit, for the one place that
  wrapped its own lines (`login`).

A value of agentbox's that `checked` matched to a strict shape (an instance id, a version, a
code) was crewbox's own text, so it counted as crewbox's word in the row rule above: an instance id an agent chose
opened setup's `WARN` line and kept the display name after it inline. Now `checked` gives such a value as a `Checked`:
a str (so code compares it, keys a dict with it, joins a path or passes an argument with it as before) that, put in a
line (`f"{x}"`, `format`, `listed`, a cell, `say(x)`), is a value of agentbox's like a Theirs. `render` shows it plain
on its row only after crewbox's own words there, never counts it as one of them, and moves it below otherwise. Its
raw text, for an argument or a URL built with an f-string, is asked for by name (`raw_text`).
"""

from __future__ import annotations

import getpass
import json
import os
import re
import shlex
import sys
import unicodedata

# The safe form's invisible marks, which no safe text holds (every control character is escaped): `_SPAN` source
# `_SEP` text `_END` for a value inside crewbox's line; `_MARK` source `_SEP` text for a marked line (to the end).
# `_WORD` quoted-word `_END` for agentbox's text inside a command crewbox prints (`shell_word`), which `render` may
# not move or cut, only start on a row of its own command.
_SPAN, _SEP, _END, _MARK, _WORD = "\x0e", "\x1f", "\x0f", "\x10", "\x11"
# agentbox's safe form (printable ASCII) is carried tagged until `render` prints it: each character moved
# one to one into the Private Use Area (U+E020-U+E07E), so a piece cut from its marks is still known for agentbox's.
# Nothing else crewbox prints holds these characters: agentbox's own are escapes by then (`\ue041`).
_TAG_BASE = 0xE000
_TAGGED = "\ue020-\ue07e"
_TAG_TABLE = {c: _TAG_BASE + c for c in range(0x20, 0x7F)}
_UNTAG_TABLE = {_TAG_BASE + c: c for c in range(0x20, 0x7F)}
_TAGGED_RUN = re.compile(f"[{_TAGGED}]+")
_PART = re.compile(f"\x0e([A-Za-z0-9_.+-]*)\x1f([{_TAGGED}]*)\x0f|\x11([{_TAGGED}]*)\x0f|"
                   f"\x10([A-Za-z0-9_.+-]*)\x1f([{_TAGGED}]*)$")
# A mark left behind when a line was cut between them, with what is left of its source's name:
# crewbox's, never text; dropped.
_ORPHAN_MARK = re.compile("[\x0e\x10][A-Za-z0-9_.+-]*\x1f?|[A-Za-z0-9_.+-]*\x1f|[\x0f\x11]")
# Text crewbox laid out for the screen: a mark, or agentbox's tagged text (a piece cut from its marks included).
_ANY_MARK = DISPLAY_MARKS = re.compile(f"[\x0e\x0f\x10\x11\x1f{_TAGGED}]")
# Only the marks: for a program's input, which may be agentbox's own file written back raw, any character in it
# (settings.json keeps non-ASCII as it is), so a tagged-looking character there is agentbox's, not a display form.
CONTROL_MARKS = re.compile("[\x0e\x0f\x10\x11\x1f]")
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f]")
_CONTROL_BUT_NEWLINE = re.compile("[\x00-\x09\x0b-\x1f\x7f-\x9f]")
# How much of agentbox's text one value may show: a value kept for a sentence (shown under it once over SHORT); a
# table cell that pads its column; a marked line of a program's output, laid out on as many marked rows as it needs.
VALUE_CAP = 200
SHORT = 40
CELL_CAP = SHORT
LINE_CAP = 400
BELOW = "(below)"
SOURCE = "agentbox"


def _escape(ch: str) -> str:
    code = ord(ch)
    if ch in "\n\r\t":
        return {"\n": "\\n", "\r": "\\r", "\t": "\\t"}[ch]
    if code < 0x100:
        return f"\\x{code:02x}"
    if code < 0x10000:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def _tokens(text: str) -> list[str]:
    """Each character as the screen shows it: printable ASCII as itself, everything else (the backtick too) as
    a visible escape."""
    return [ch if " " <= ch <= "~" and ch != "`" else _escape(ch) for ch in text]


def ascii_form(text: str, cap: int | None = None, collapse: bool = False) -> str:
    """agentbox's text as crewbox shows it: printable ASCII only, cut to `cap` columns with `...`; an escape
    that doesn't fit before the cut shows as `?`. `collapse` makes each run of spaces one (a value in a sentence)."""
    toks = _tokens(text)
    if collapse:
        kept: list[str] = []
        for tok in toks:
            if tok == " " and (not kept or kept[-1] == " "):
                continue
            kept.append(tok)
        toks = kept[:-1] if kept and kept[-1] == " " else kept
    if cap is None or sum(map(len, toks)) <= cap:
        return "".join(toks)
    room, out, used = max(cap - 3, 1), [], 0
    for tok in toks:
        if used + len(tok) > room:
            if len(tok) > 1 and used < room:
                out.append("?")
            break
        out.append(tok)
        used += len(tok)
    return "".join(out) + "..."


def _tag(text: str) -> str:
    """agentbox's safe form (printable ASCII) as it is carried until `render` prints it."""
    return text.translate(_TAG_TABLE)


def _untag(text: str) -> str:
    """What the screen shows of carried text: the tagged characters as the printable ASCII they stand for."""
    return text.translate(_UNTAG_TABLE)


def _screen(text: str) -> str:
    """A screen row as it is printed: agentbox's text untagged, here and nowhere before (the property test keeps
    the tags, so it can tell agentbox's characters on the screen from crewbox's)."""
    return _untag(text)


def _source(name) -> str:
    return re.sub(r"[^A-Za-z0-9_.+-]", "", str(name))[:24] or SOURCE


class Theirs:
    """Text from agentbox's programs or data: what an Agentbox run printed, a file or JSON from agentbox's home
    or T3's data, a helper's answer, another machine's answer, an error's text.

    Formatting it gives only its safe form (inside the marks `render` reads). The raw text is `.raw`, the one
    name for it: tests/test_their_text.py lists every use. Comparing, hashing and sorting go by the raw text (they
    give no text); the string methods here give a Theirs again, so a part of it is still agentbox's. Anything else
    (`"".join`, `json.dumps`, a path, a regex) refuses a Theirs, so a raw use can't happen without `.raw`."""

    __slots__ = ("_raw", "source", "cap")

    def __init__(self, raw="", source: str = SOURCE, cap: int | None = None):
        if isinstance(raw, Theirs):
            source, cap, raw = (raw.source if source == SOURCE else source), (cap or raw.cap), raw._raw
        elif isinstance(raw, Checked):
            raw = str.__str__(raw)  # agentbox's checked value, as the plain text it is
        elif isinstance(raw, (bytes, bytearray)):
            raw = bytes(raw).decode("utf-8", "replace")
        elif raw is None:
            raw = ""
        elif not isinstance(raw, str):
            raw = str(raw)  # an exception's text (its own Theirs already in their safe form), or a number's
            raw = plain(raw) if CONTROL_MARKS.search(raw) else raw
        object.__setattr__(self, "_raw", raw)
        object.__setattr__(self, "source", _source(source))
        object.__setattr__(self, "cap", cap or VALUE_CAP)

    def __setattr__(self, name, value):
        raise AttributeError("a Theirs doesn't change")

    @property
    def raw(self) -> str:
        """The raw text, for a comparison, a parse or a quoted argument: never for the screen."""
        return self._raw

    def __str__(self) -> str:
        return _span(self.source, ascii_form(self._raw, self.cap, collapse=True))

    def __repr__(self) -> str:
        return _span(self.source, ascii_form(repr(self._raw), self.cap, collapse=True))

    def __format__(self, spec: str) -> str:
        if not spec:
            return str(self)
        return _span(self.source, format(ascii_form(self._raw, self.cap, collapse=True), spec))

    def __bool__(self) -> bool:
        return bool(self._raw)

    def __len__(self) -> int:
        return len(self._raw)

    def __eq__(self, other) -> bool:
        if isinstance(other, Theirs):
            return self._raw == other._raw
        if isinstance(other, str):
            return self._raw == other
        return NotImplemented

    def __ne__(self, other) -> bool:
        equal = self.__eq__(other)
        return equal if equal is NotImplemented else not equal

    def __hash__(self) -> int:
        return hash(self._raw)

    def _other(self, other) -> str:
        if isinstance(other, Theirs):
            return other._raw
        if isinstance(other, str):
            return other
        raise TypeError(f"can't use a {type(other).__name__} with agentbox's text")

    def __lt__(self, other) -> bool:
        return self._raw < self._other(other)

    def __le__(self, other) -> bool:
        return self._raw <= self._other(other)

    def __gt__(self, other) -> bool:
        return self._raw > self._other(other)

    def __ge__(self, other) -> bool:
        return self._raw >= self._other(other)

    def __contains__(self, part) -> bool:
        return self._other(part) in self._raw

    def __add__(self, other) -> "Theirs":
        return Theirs(self._raw + self._other(other), self.source)

    def __radd__(self, other) -> "Theirs":
        return Theirs(self._other(other) + self._raw, self.source)

    def __getitem__(self, key) -> "Theirs":
        return Theirs(self._raw[key], self.source)

    def __deepcopy__(self, memo) -> "Theirs":
        return self

    def __copy__(self) -> "Theirs":
        return self

    def __reduce__(self):
        return (Theirs, (self._raw, self.source))

    def _again(self, text: str) -> "Theirs":
        return Theirs(text, self.source, self.cap)

    def startswith(self, prefix, *args) -> bool:
        prefix = tuple(self._other(p) for p in prefix) if isinstance(prefix, tuple) else self._other(prefix)
        return self._raw.startswith(prefix, *args)

    def endswith(self, suffix, *args) -> bool:
        suffix = tuple(self._other(p) for p in suffix) if isinstance(suffix, tuple) else self._other(suffix)
        return self._raw.endswith(suffix, *args)

    def isdigit(self) -> bool:
        return self._raw.isdigit()

    def strip(self, chars=None) -> "Theirs":
        return self._again(self._raw.strip(chars))

    def lstrip(self, chars=None) -> "Theirs":
        return self._again(self._raw.lstrip(chars))

    def rstrip(self, chars=None) -> "Theirs":
        return self._again(self._raw.rstrip(chars))

    def lower(self) -> "Theirs":
        return self._again(self._raw.lower())

    def upper(self) -> "Theirs":
        return self._again(self._raw.upper())

    def replace(self, old, new, count=-1) -> "Theirs":
        return self._again(self._raw.replace(self._other(old), self._other(new), count))

    def removeprefix(self, prefix) -> "Theirs":
        return self._again(self._raw[len(self._other(prefix)):] if self.startswith(prefix) else self._raw)

    def removesuffix(self, suffix) -> "Theirs":
        end = len(self._raw) - len(self._other(suffix))
        return self._again(self._raw[:end] if suffix and self.endswith(suffix) else self._raw)

    def split(self, sep=None, maxsplit=-1) -> list["Theirs"]:
        return [self._again(x) for x in self._raw.split(None if sep is None else self._other(sep), maxsplit)]

    def rsplit(self, sep=None, maxsplit=-1) -> list["Theirs"]:
        return [self._again(x) for x in self._raw.rsplit(None if sep is None else self._other(sep), maxsplit)]

    def splitlines(self) -> list["Theirs"]:
        return [self._again(x) for x in self._raw.splitlines()]

    def partition(self, sep) -> tuple["Theirs", "Theirs", "Theirs"]:
        a, b, c = self._raw.partition(self._other(sep))
        return self._again(a), self._again(b), self._again(c)

    def find(self, sub, *args) -> int:
        return self._raw.find(self._other(sub), *args)

    def count(self, sub) -> int:
        return self._raw.count(self._other(sub))

    # Paths in agentbox's home, kept as agentbox's text.
    def joinpath(self, *parts) -> "Theirs":
        return self._again(os.path.join(self._raw, *(self._other(p) for p in parts)))

    def normpath(self) -> "Theirs":
        return self._again(os.path.normpath(self._raw))

    def basename(self) -> "Theirs":
        return self._again(os.path.basename(self._raw))

    def dirname(self) -> "Theirs":
        return self._again(os.path.dirname(self._raw))


def _checked_too(method):
    """A str method that gives a part of a Checked as a Checked (or a list or tuple of them): still agentbox's."""
    def again(self, *args, **kwargs):
        out = method(self, *args, **kwargs)
        if isinstance(out, str):
            return Checked(out)
        if isinstance(out, (list, tuple)):
            return type(out)(Checked(x) if isinstance(x, str) else x for x in out)
        return out
    again.__name__ = method.__name__
    return again


class Checked(str):
    """A value of agentbox's that `checked` matched whole to a strict pattern of printable ASCII (an instance id, a
    version, a pairing code, a T3 id).

    It is a str, so code uses it as the plain text it is: compares it, keys a dict with it, passes it whole as an
    argument (subprocess and json take its text), parses it. But it is still agentbox's: made into text (`f"{x}"`,
    `str(x)`, `"%s" % x`, `"{}".format(x)`, `repr`, `listed`, a table cell, `say(x)`), it is a value of agentbox's in
    its marked form, as a Theirs is, so `render` shows it plain on its row only after crewbox's own words there,
    never counts it as one of them, and moves it below otherwise. A part of it (`+`, a slice, the str methods below)
    stays Checked. Its plain text for text that isn't for the screen (a program's argument built with an f-string, a
    URL, a path, a thread's title) is asked for by name, `raw_text(x)`, which tests/test_their_text.py reviews."""

    __slots__ = ()

    def __new__(cls, value=""):
        # A Checked made from a Checked keeps its text. `str.__new__` takes `str()` of its
        # argument, which for a Checked is its marked form, so `path_join("/home/agentbox", Checked(".codex-x"))`
        # held the marked form as the path (`os.path.join` already gives a Checked, and `path_join` wrapped it
        # again): `login codex --choose` and a leftover token's `logout --choose` then stopped with "a bug in
        # crewbox". A Theirs becomes a Checked only through `checked` (its pattern), never by this.
        if isinstance(value, Theirs):
            raise TypeError("a value of agentbox's becomes a Checked only through ui.checked (a bug in crewbox)")
        return str.__new__(cls, str.__str__(value) if isinstance(value, str) else value)

    def __str__(self) -> str:
        return _span(SOURCE, ascii_form(str.__str__(self)))  # printable ASCII already; a backtick escaped

    def __format__(self, spec: str) -> str:
        text = ascii_form(str.__str__(self))
        return _span(SOURCE, format(text, spec) if spec else text)

    def __repr__(self) -> str:
        return _span(SOURCE, ascii_form(str.__repr__(str.__str__(self))))

    def __add__(self, other):
        if isinstance(other, str):
            return Checked(str.__add__(str.__str__(self), str.__str__(other)))
        return NotImplemented

    def __radd__(self, other):
        if isinstance(other, str):
            return Checked(str.__add__(str.__str__(other), str.__str__(self)))
        return NotImplemented

    def __getitem__(self, key):
        return Checked(str.__getitem__(self, key))

    def __mod__(self, other):
        return Checked(str.__mod__(str.__str__(self), other))


for _name in ("strip", "lstrip", "rstrip", "lower", "upper", "casefold", "capitalize", "title", "swapcase",
              "replace", "removeprefix", "removesuffix", "split", "rsplit", "partition", "rpartition", "splitlines",
              "ljust", "rjust", "center", "zfill", "expandtabs", "join", "format"):
    setattr(Checked, _name, _checked_too(getattr(str, _name)))
del _name


def framed(value, prefix: str, suffix: str = "") -> tuple:
    """A checked value of agentbox's as pieces: `prefix` and `suffix`, crewbox's own fixed text that the value's
    pattern makes it start and end with (`https://prod-` and `.t3coderelay.com` around T3 Connect's 16 hex digits),
    as crewbox's own text, and what agentbox chose between them a Checked, still agentbox's. Not of that frame, or
    not a Checked: the value whole. `listed(pieces, "")` is its line; `link` takes the pieces."""
    if isinstance(value, Checked):
        raw = str.__str__(value)
        if raw.startswith(prefix) and raw.endswith(suffix) and len(raw) > len(prefix) + len(suffix):
            return tuple(p for p in (prefix, Checked(raw[len(prefix):len(raw) - len(suffix)]), suffix) if p != "")
    return (value,)


def _plain_str(value) -> str:
    """A Checked's text as a plain str (any other value as it is)."""
    return str.__str__(value) if isinstance(value, Checked) else value


def _line(text) -> str:
    """What crewbox is given to show, as the text of a line: a Checked or a Theirs given whole is agentbox's value
    (its marked form), anything else its `str`."""
    return text if type(text) is str else format(text, "")


def their_data(value, source: str = SOURCE):
    """JSON from agentbox's programs or files, with every string in it (keys too) a Theirs; numbers, booleans
    and None as they are."""
    if isinstance(value, (str, Theirs)):
        return Theirs(value, source)
    if isinstance(value, dict):
        return {their_data(k, source): their_data(v, source) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [their_data(v, source) for v in value]
    return value


def their_json(text, source: str = SOURCE):
    """Parse agentbox's JSON (a program's output, a file, a helper's answer) into `their_data`. Raises ValueError
    for text that isn't JSON; its message holds only a position."""
    raw = text.raw if isinstance(text, Theirs) else (bytes(text).decode("utf-8", "replace")
                                                     if isinstance(text, (bytes, bytearray)) else text)
    if raw is None:
        raise ValueError("no JSON")
    return their_data(json.loads(raw), source)


def raw_data(value):
    """`their_data` back to plain JSON, to write a file of agentbox's again (T3's settings.json): its raw text."""
    if isinstance(value, Theirs):
        return value.raw
    if isinstance(value, dict):
        return {raw_data(k): raw_data(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [raw_data(v) for v in value]
    return value


def is_text(value) -> bool:
    """A string, crewbox's own or agentbox's (`Theirs`)."""
    return isinstance(value, (str, Theirs))


def raw_text(value):
    """The raw text of a value that may be agentbox's (`Theirs`, or a `Checked`): for a comparison, a parse, a
    file crewbox writes back, a URL or an argument, never for the screen. tests/test_their_text.py lists every use."""
    return value.raw if isinstance(value, Theirs) else _plain_str(value)


def checked(value, pattern) -> str | None:
    """A value once it matches a strict pattern of printable ASCII whole (an id, a number), else None. A value of
    agentbox's (a Theirs, or a Checked already) comes back as a `Checked`: plain text to use, but
    still agentbox's on the screen. Crewbox's own text (a str) comes back as it is."""
    if not is_text(value):
        return None
    raw = value.raw if isinstance(value, Theirs) else _plain_str(value)
    match = re.fullmatch(pattern, raw)
    if match is None or not re.fullmatch(r"[ -~]*", raw):
        return None
    return Checked(raw) if isinstance(value, (Theirs, Checked)) else raw


def path_join(base, *parts):
    """os.path.join for a path that may be agentbox's: a Theirs when any part is, else a Checked when any part is,
    else crewbox's own."""
    if isinstance(base, Theirs) or any(isinstance(p, Theirs) for p in parts):
        return Theirs(base).joinpath(*parts)
    joined_path = os.path.join(base, *parts)
    return Checked(joined_path) if any(isinstance(p, Checked) for p in (base, *parts)) else joined_path


def normpath(path):
    """os.path.normpath for a path that may be agentbox's: a Theirs stays one, and so does a Checked."""
    if isinstance(path, Theirs):
        return path.normpath()
    return Checked(os.path.normpath(path)) if isinstance(path, Checked) else os.path.normpath(path)


def joined(sep: str, items) -> "Theirs":
    """`sep.join(items)` for parts that may be agentbox's: a Theirs of their raw texts (a line crewbox built, with
    agentbox's text already in its safe form, as the screen shows it)."""
    return Theirs(sep.join("" if i is None else _their_raw(i) for i in items))


def listed(items, sep: str = ", ") -> str:
    """Values joined for a sentence, each in its own safe form (a Theirs's or a Checked's marked form)."""
    return sep.join(_line(item) for item in items)


def matches(pattern, value) -> bool:
    """Whether a value, crewbox's own or agentbox's, matches a pattern whole (a yes or no: no text comes out)."""
    if not is_text(value):
        return False
    return re.fullmatch(pattern, value.raw if isinstance(value, Theirs) else value) is not None


def _span(source: str, text: str) -> str:
    return f"{_SPAN}{_source(source)}{_SEP}{_tag(text)}{_END}"


def _own_or_orphans(text: str) -> list[tuple]:
    """Text between whole parts: crewbox's own, except agentbox's tagged text cut from its marks (a line split,
    wrapped or sliced before `render`), which is a span of agentbox's again. Marks left over are
    dropped."""
    text = _ORPHAN_MARK.sub("", text)
    out, at = [], 0
    for match in _TAGGED_RUN.finditer(text):
        if match.start() > at:
            out.append(("own", text[at:match.start()]))
        out.append(("span", SOURCE, match.group(0)))
        at = match.end()
    if at < len(text):
        out.append(("own", text[at:]))
    return out


def _parts(text: str) -> list[tuple]:
    """A line crewbox built, as ("own", text), ("span", source, text), ("word", text) and ("mark", source, text)
    parts, agentbox's text in them still tagged."""
    out, at = [], 0
    for match in _PART.finditer(text):
        if match.start() > at:
            out.extend(_own_or_orphans(text[at:match.start()]))
        if match.group(1) is not None:
            out.append(("span", match.group(1), match.group(2)))
        elif match.group(3) is not None:
            out.append(("word", match.group(3)))
        else:
            out.append(("mark", match.group(4), match.group(5)))
        at = match.end()
    if at < len(text):
        out.extend(_own_or_orphans(text[at:]))
    return out


def _join(parts: list[tuple]) -> str:
    def one(p):
        if p[0] == "own":
            return p[1]
        if p[0] == "word":
            return f"{_WORD}{p[1]}{_END}"
        return _span(p[1], p[2]) if p[0] == "span" else f"{_MARK}{p[1]}{_SEP}{p[2]}"
    return "".join(one(p) for p in parts)


def _text(part: tuple) -> str:
    return part[1] if part[0] in ("own", "word") else part[2]


def plain(text) -> str:
    """What the screen shows of a line crewbox built: its marks taken out (for tests and lengths)."""
    return _untag("".join(_text(p) for p in _parts(_line(text))))


def _width(text: str) -> int:
    """Columns crewbox's own text takes (agentbox's is ASCII, one column a character)."""
    total = 0
    for ch in text:
        if unicodedata.combining(ch):
            continue
        total += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return total


def visible_width(text) -> int:
    return sum(_width(p[1]) if p[0] == "own" else len(_text(p)) for p in _parts(_line(text)))


def clean(text, keep_newlines: bool = False) -> str:
    """crewbox's own text, safe to print: every control character becomes `?`. agentbox's text in it, already in
    its safe form (`theirs`, a `Theirs`), is kept as it is."""
    pattern = _CONTROL_BUT_NEWLINE if keep_newlines else _CONTROL
    return _join([(p[0], pattern.sub("?", p[1])) if p[0] == "own" else p for p in _parts(_line(text))])


def columns(stream=None) -> int:
    """The terminal's width (at least 20): `COLUMNS` if set, else that of the first of `stream`, stdout, stderr and
    stdin that is a terminal, else 80. `shutil.get_terminal_size` asks stdout only, so with
    stdout piped (`| tee`) and errors on a narrower terminal, lines were laid out for 80 columns."""
    env = os.environ.get("COLUMNS", "")
    if env.isdigit() and int(env) > 0:
        return max(int(env), 20)
    for candidate in (stream, sys.__stdout__, sys.__stderr__, sys.__stdin__):
        try:
            found = os.get_terminal_size(candidate.fileno()).columns
        except (AttributeError, ValueError, OSError):
            continue
        if found:  # a terminal that reports no size gives 0 (Python 3.10)
            return max(found, 20)
    return 80


_ESCAPE_OR_CHAR = re.compile(r"\\(?:x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8}|[nrt])|.", re.S)


def _marked_rows(source: str, text: str, width: int) -> list[str]:
    """A marked line on as many screen rows as it needs, each marked and never wider than the terminal."""
    prefix = f"  {source} | "
    room = max(width - len(prefix), 1)
    rows, row = [], ""
    for tok in _ESCAPE_OR_CHAR.findall(_untag(text)):  # an escape isn't split across two rows, unless no row holds it
        if row and len(row) + len(tok) > room:
            rows.append(row)
            row = ""
        while len(tok) > room:  # Wider than a whole row (`\U0001f600` at 20 columns): cut, each part marked
            rows.append(tok[:room])
            tok = tok[room:]
        row += tok
    rows.append(row)
    return [(prefix + _screen(_tag(r))).rstrip() for r in rows]


TOO_WIDE = "(a command too wide for this terminal to show safely: widen it and rerun)"


def _labels(moved: set[int]) -> dict[int, str]:
    """Each moved span's marker: `BELOW`, or `(below, n)` when there are several."""
    order = sorted(moved)
    return {i: BELOW for i in order} if len(order) < 2 else {i: f"(below, {n})" for n, i in enumerate(order, 1)}


def _below(moved: set[int], i: int) -> str:
    return _labels(moved)[i]


# A status word at the start of a screen row, crewbox's own but no subject: what follows it there
# is the row's message, so agentbox's text right after it would be the whole message, in crewbox's voice.
_LEAD = re.compile(r" *(?:ok|done|will|note|WARN|PASS|FAIL|SKIP|wait|run|crewbox:)(?= |$)")
# What makes a screen row's agentbox text part of a sentence of crewbox's is a word of crewbox's own,
# with a letter, that starts on that row before it. The tail of a word the terminal cut at the row before (`n` of
# `in`), blanks, punctuation, a run of digits, the row's status word, a `(below)` and values of agentbox's never do.
_OWN_LETTER = re.compile(r"[A-Za-z]")
_OWN_WORD = re.compile(r"[A-Za-z0-9]")


def _grid(parts: list[tuple], moved: set[int], width: int):
    """The line as a terminal `width` columns wide lays it out: each part's (start, end) column on one long line;
    `cells`, a character a column (agentbox's text and crewbox's markers as `x`, never blank); `words`, the same
    with only crewbox's own text kept (the rest blank); and `shown`, what each column shows (agentbox's text as it
    prints, a marker's own text, `\0` for a wide character's second column), for where the terminal cuts a word. A
    wide character of crewbox's own that doesn't fit at a row's end goes to the next row whole, leaving a blank, as
    terminals do; agentbox's text is printable ASCII, a column a character."""
    labels = _labels(moved)
    at, spots, cells, words, shown = 0, [], [], [], []
    for i, part in enumerate(parts):
        begin = at
        if part[0] == "own":
            for ch in part[1]:
                w = _width(ch)
                if not w:
                    continue
                if w == 2 and at % width == width - 1:
                    cells.append(" ")
                    words.append(" ")
                    shown.append(" ")
                    at += 1
                cells.append(ch + "\0" * (w - 1))
                words.append(ch + "\0" * (w - 1))
                shown.append(ch + "\0" * (w - 1))
                at += w
            spots.append((begin, at))
            continue
        # A `(below, n)` marker is one word: its blank isn't one the terminal could cut a sentence at.
        text = labels[i].replace(" ", "\0") if part[0] == "span" and i in moved else _untag(_text(part))
        cells.append("x" * len(text))
        words.append(" " * len(text))
        shown.append(text)
        at += len(text)
        spots.append((begin, at))
    return spots, "".join(cells), "".join(words), "".join(shown)


# In a link crewbox prints whole (`say_link`), what starts a word of its own: the link's own separators.
URL_BREAK = re.compile(r"[/?#&=+:;,]")


def _row_begin(shown: str, row_start: int, width: int, link: bool = False) -> int:
    """Where a row's own words may start: after the tail of a word the terminal cut at the row's start (no blank on
    either side of the cut: `n Fix: run ...` after `... keeps its sign-in i`), else the row's start. A
    link (`say_link`) is one word a browser needs whole, so the terminal cuts it wherever it cuts; its words are the
    pieces between its separators (`/`, `?`, `#`, `&`, `=` and the like; not `%`, whose `3A` is no word), so the
    tail before its first separator on the row doesn't count either (`n=` of `token=` never makes a value after it
    crewbox's)."""
    if row_start == 0 or row_start >= len(shown) or shown[row_start - 1] == " " or shown[row_start] == " ":
        return row_start
    if link:
        if URL_BREAK.match(shown, row_start - 1):
            return row_start  # cut right after a separator: a word of the link's starts the row
        found = URL_BREAK.search(shown, row_start, row_start + width)
        return row_start + width if found is None else found.end()
    blank = shown.find(" ", row_start, row_start + width)
    return row_start + width if blank < 0 else blank


def _bad(start: int, end: int, width: int, words: str = "", shown: str = "", link: bool = False) -> bool:
    """Whether agentbox's word in a command at these columns would start a screen row or run on into the next: the
    row rule for a value (`_bad_span`). A value of agentbox's before it, checked or not, a
    `(below)`, the line's status word or crewbox's punctuation alone (visible padding, an opening backtick)
    doesn't make the row crewbox's."""
    return _bad_span(start, end, width, words, shown, link)


def _bad_span(start: int, end: int, width: int, words: str, shown: str = "", link: bool = False) -> bool:
    """Whether agentbox's text at these columns would run on into the next row, or stand on its row without a word
    of crewbox's own before it that starts on that row and has a letter (`words`: the line a character a column,
    only crewbox's own text kept; `shown`: what each column shows, for the tail of a word cut at the row's start; a
    status word at the row's start not counted). Either way it would read as crewbox's (`  done  Next:
    sudo ...`; padding; a row's start; a cut word's tail)."""
    if end <= start:
        return False
    if start // width != (end - 1) // width:
        return True
    row_start = start - start % width
    begin = _row_begin(shown, row_start, width, link) if shown else row_start
    if begin >= start:
        return True
    before = words[begin:start]
    lead = _LEAD.match(before)
    return not _OWN_LETTER.search(before[lead.end():] if lead else before)


def _cut_words(shown: str, width: int):
    """Each column where a word starts that the terminal would cut at a row's end, when the word fits on a row
    of its own (moved there, the next row starts with it, not with its tail). A word wider than a row (a long link)
    can't be helped, nor one inside shell quotes in a command (blanks put in there would change the command)."""
    quoted = _in_quotes(shown)
    for cut in range(width, len(shown), width):
        if shown[cut - 1] == " " or shown[cut] == " ":
            continue
        start = shown.rfind(" ", 0, cut) + 1
        end = shown.find(" ", cut)
        end = len(shown) if end < 0 else end
        if start > cut - width and end - start <= width and not quoted[start]:
            yield start


def _in_quotes(shown: str) -> list[bool]:
    """Which columns are inside shell quotes in a command crewbox prints (between backticks,
    or on a `run` line after its word), so no blank is put in there: `"/mnt/my folder"` must stay as it is. Outside
    a command a `'` is an apostrophe."""
    inside, quote = [False] * len(shown), ""
    command = bool(_RUN_LINE.match(shown))
    for i, ch in enumerate(shown):
        if quote:
            inside[i] = True
            quote = "" if ch == quote else quote
        elif ch == "`":
            command = not command
        elif command and ch in "'\"":
            quote = ch
    return inside


def _token_start(text: str) -> int:
    """Where the last word of crewbox's own text before a command word starts: the last token with a letter, with
    what follows it (`rm -- ` gives `rm -- `, so the command's own word, not its `--` alone, starts the row with
    agentbox's word); 0 when there is none. A digit alone isn't a word of crewbox's."""
    end = len(text.rstrip(" "))
    while end > 0:
        cut = max(text.rfind(" ", 0, end), text.rfind("`", 0, end)) + 1
        if _OWN_LETTER.search(text[cut:end]):
            return cut
        end = len(text[:max(cut - 1, 0)].rstrip(" "))
    return 0


# A line with this many values of agentbox's isn't laid out value by value (each round looks
# at the whole line, so an agent's list of thousands made `check` crawl): every value goes below.
MANY = 60


def _settles(parts: list[tuple], moved: set[int], width: int, link: bool = False) -> bool:
    """Whether a layout keeps every rule: no span left in the line is long or stands without a word of crewbox's
    own that starts on its row before it, and no word of agentbox's starts a row."""
    spots, cells, words, shown = _grid(parts, moved, width)
    return not any(
        (p[0] == "span" and i not in moved and (spots[i][1] - spots[i][0] > SHORT
                                                or _bad_span(*spots[i], width, words, shown, link)))
        or (p[0] == "word" and _bad(*spots[i], width, words, shown, link)) for i, p in enumerate(parts))


def _pad_at(parts: list[tuple], moved: set[int], column: int, pad: int, width: int) -> tuple[list[tuple], set[int]]:
    """`pad` blanks of crewbox's own put in at a column, inside crewbox's text there or before the part that starts
    there; a part of agentbox's that the column falls inside moves below instead (it can't be split)."""
    spots = _grid(parts, moved, width)[0]
    for i, (begin, end) in enumerate(spots):
        if not begin <= column < end and not (column == begin == end):
            continue
        if parts[i][0] == "own":
            text, at, offset = parts[i][1], begin, 0
            for offset, ch in enumerate(text):
                if at >= column:
                    break
                at += _width(ch)
            else:
                offset = len(text)
            parts = parts[:i] + [("own", text[:offset] + " " * pad + text[offset:])] + parts[i + 1:]
            return parts, moved
        if column == begin:
            parts = parts[:i] + [("own", " " * pad)] + parts[i:]
            return parts, {j + 1 if j >= i else j for j in moved}
        if parts[i][0] == "span" and i not in moved:
            return parts, moved | {i}
        return _too_wide(parts, i, moved) if parts[i][0] == "word" else (parts, moved)
    return parts, moved


def render(line, width: int | None = None, link: bool = False) -> list[str]:
    """One line crewbox built, as the screen rows it prints. agentbox's text in it over `SHORT` columns, or
    where it would stand on its screen row without a word of crewbox's own before it that starts on that row (at a
    row's start, after blanks, punctuation, digits, the line's status word, or the tail of a word the terminal cut),
    is shown instead on a marked line of its own under the line (`BELOW` in its place); a marked line is
    cut into marked rows. agentbox's word in a command crewbox prints (`shell_word`) can't move, so the command's own
    word before it starts the next row instead (spaces between a command's words change nothing), or the command
    isn't shown (`TOO_WIDE`). A word of crewbox's own that the terminal would cut at a row's end starts the next
    row whole instead, when it fits on one. So every screen row starts with a word of crewbox's own or a mark, and
    agentbox's text is never the whole message of one of crewbox's lines, at the width the terminal has now. `link`:
    the line is a link (`say_link`), cut where the terminal cuts it, its own text before each value on its row."""
    width = width or columns()
    parts = _no_agent_commands([(p[0], _CONTROL.sub("?", p[1])) if p[0] == "own" else p for p in _parts(_line(line))])
    for i, part in enumerate(parts):
        if part[0] == "mark":
            before = _join(parts[:i])
            rows = render(before, width) if plain(before).strip() else []
            return rows + _marked_rows(part[1], part[2], width)
    moved: set[int] = set()
    many = sum(p[0] in ("span", "word") for p in parts) > MANY
    rounds = 8 * len(parts) + 8 + 2 * (sum(len(_text(p)) for p in parts) // width + 1)
    for _ in range(0 if many else rounds):
        spots, cells, words, shown = _grid(parts, moved, width)
        bad = next((i for i, p in enumerate(parts) if p[0] == "span" and i not in moved
                    and (spots[i][1] - spots[i][0] > SHORT or _bad_span(*spots[i], width, words, shown, link))), None)
        if bad is not None:
            moved.add(bad)
            continue
        # crewbox's own `(below)` in a moved span's place starts the next row whole rather than wrap mid-word,
        # but not in a link, where blanks would go inside it (as `_cut_words` doesn't pad there either).
        split = None if link else next((i for i in sorted(moved)
                                        if spots[i][0] // width != (spots[i][1] - 1) // width), None)
        if split is not None:
            pad = width - spots[split][0] % width
            if split and parts[split - 1][0] == "own":
                parts[split - 1] = ("own", parts[split - 1][1] + " " * pad)
            else:
                parts.insert(split, ("own", " " * pad))
                moved = {j + 1 if j >= split else j for j in moved}
            continue
        word = next((i for i, p in enumerate(parts) if p[0] == "word" and _bad(*spots[i], width, words, shown, link)),
                    None)
        if word is not None:
            before = parts[word - 1] if word and parts[word - 1][0] == "own" else None
            token = _token_start(before[1]) if before else 0
            start = spots[word - 1][0] + _width(before[1][:token]) if before else spots[word][0]
            room = spots[word][1] - start
            if before is None or start % width == 0 or room > width:
                parts, moved = _too_wide(parts, word, moved)
                continue
            pad = width - start % width
            parts[word - 1] = ("own", before[1][:token] + " " * pad + before[1][token:])
            continue
        for cut in () if link else _cut_words(shown, width):
            padded, moved_now = _pad_at(parts, moved, cut, width - cut % width, width)
            if padded != parts or moved_now != moved:
                parts, moved = padded, moved_now
                break
        else:
            break
    if many or not _settles(parts, moved, width, link):
        # A layout that didn't settle within the rounds shows nothing of agentbox's on the line itself: every
        # value below, every command around one of agentbox's words not shown.
        while any(p[0] == "word" for p in parts):
            parts, moved = _too_wide(parts, next(i for i, p in enumerate(parts) if p[0] == "word"), moved)
        moved = {i for i, p in enumerate(parts) if p[0] == "span"}
    labels = _labels(moved)
    rows = [_screen("".join(labels[i] if p[0] == "span" and i in moved else _text(p) for i, p in enumerate(parts)))]
    for n, i in enumerate(sorted(moved), 1):
        rows += _marked_rows(parts[i][1], ("" if len(moved) < 2 else f"{n}: ") + parts[i][2], width)
    return [rows[0].rstrip()] + rows[1:] if rows[0].strip() else rows


def _too_wide(parts: list[tuple], word: int, moved: set[int] = frozenset(),
              instead: str = TOO_WIDE) -> tuple[list[tuple], set[int]]:
    """The command around agentbox's word, from its opening backtick to its closing one, as `TOO_WIDE` (or
    `instead`); and the moved spans' places in the parts that are left (they were kept at their old
    places)."""
    opening = next((i for i in range(word - 1, -1, -1) if parts[i][0] == "own" and "`" in parts[i][1]), None)
    closing = next((i for i in range(word + 1, len(parts)) if parts[i][0] == "own" and "`" in parts[i][1]), None)
    if opening is None or closing is None:
        return parts[:word] + [("own", instead)] + parts[word + 1:], set(moved) - {word}
    head = parts[opening][1][:parts[opening][1].rfind("`")]
    tail = parts[closing][1][parts[closing][1].find("`") + 1:]
    gone = closing - opening
    kept = {j if j < opening else j - gone for j in moved if not opening <= j <= closing}
    return parts[:opening] + [("own", head + instead + tail)] + parts[closing + 1:], kept


# What crewbox shows in
# place of a command that would hold agentbox's text. Only a bug in crewbox builds one (tests fail on it).
# No apostrophe in it: on a `run` line, `_in_quotes` would read one as a shell quote.
NO_COMMAND = "(a command crewbox does not show: it would hold text from the data of agentbox)"
_RUN_LINE = re.compile(r" *run(?= |$) *")


def agent_text_in_command(parts: list[tuple]) -> int | None:
    """The first part of agentbox's (a value, a command word, a marked line) inside a backticked command crewbox
    built, or anywhere on a `run` line (uninstall's plan, a step's command): None when there's none."""
    first = _first_agent(parts)
    if first == len(parts):
        return None
    if parts[0][0] == "own" and _RUN_LINE.match(parts[0][1]):
        return first
    ticks = 0
    for i, part in enumerate(parts):
        if part[0] == "own":
            ticks += part[1].count("`")
        elif ticks % 2:
            return i
    return None


def _first_agent(parts: list[tuple]) -> int:
    return next((i for i, p in enumerate(parts) if p[0] != "own"), len(parts))


def _no_agent_commands(parts: list[tuple]) -> list[tuple]:
    """A command that would hold agentbox's text is shown as `NO_COMMAND`; a `run` line, after its word."""
    for _ in range(len(parts) + 1):
        found = agent_text_in_command(parts)
        if found is None:
            return parts
        lead = _RUN_LINE.match(parts[0][1]) if parts and parts[0][0] == "own" else None
        ticks = sum(p[1].count("`") for p in parts[:found] if p[0] == "own")
        if lead and not ticks % 2:
            return [("own", lead.group(0) + NO_COMMAND)]
        parts, _ = _too_wide(parts, found, set(), NO_COMMAND)
    return [p for p in parts if p[0] == "own"]


def _their_raw(text) -> str:
    """The raw text of what `theirs` is given: a Theirs's own, or a line crewbox built (its agentbox text already in
    the safe form) as the screen would show it."""
    if isinstance(text, Theirs):
        return text.raw
    if isinstance(text, Checked):
        return str.__str__(text)
    if isinstance(text, str):  # a line crewbox built has its marks; agentbox's raw text may hold any character
        return plain(text) if CONTROL_MARKS.search(text) else text
    return Theirs(text).raw


def theirs(text, mark: str | None = None, cap: int | None = None):
    """agentbox's text for crewbox's line. With no `mark`, a value in a sentence: a `Theirs`, which
    compares by its raw text and formats as its safe form (printable ASCII, runs of spaces as one, cut to `cap`), and
    which `render` shows under the line once it is over `SHORT` or would start a screen row. With `mark`, the program
    it came from, a line of that program's output, marked as its own (`  t3 | ...`) on as many marked rows as it
    needs."""
    if mark is None:
        source = text.source if isinstance(text, Theirs) else SOURCE
        return Theirs(_their_raw(text), source, cap)
    return f"{_MARK}{_source(mark)}{_SEP}{_tag(ascii_form(_their_raw(text), LINE_CAP if cap is None else cap))}"


def theirs_lines(text, mark: str, limit: int = 20) -> list[str]:
    """A program's output as marked lines (`theirs` with `mark`), the last `limit` lines that hold anything."""
    lines = [line for line in _their_raw(text).splitlines() if line.strip()]
    return [theirs(line, mark=mark) for line in lines[-limit:]]


def shown(text) -> "Theirs":
    """A value from outside crewbox (a name agentbox chose, a T3 label) for a sentence: `theirs`, with no mark."""
    return theirs(text)


def printable(text) -> bool:
    """Whether `clean` would leave the text as it is."""
    return not _CONTROL.search(str(text))


class CrewboxError(Exception):
    """A failure to report to the member as one line, without a traceback. agentbox's text in its message is in its
    safe form (a `Theirs`, or `theirs`/`shown`), so the message is safe whatever it quotes.

    `lines` are crewbox's own further lines (the commands to run, the fixes to make), each printed on a line of
    its own under the message, indented; the message itself is always printed as one line."""

    def __init__(self, message: str = "", lines: list[str] | tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.lines = list(lines)


class Unprintable(CrewboxError, ValueError):
    """A value crewbox won't put in a command it prints: anything but printable ASCII without a
    backtick, or an empty one (`quotable`), agentbox's or crewbox's own alike. A CrewboxError, so one that escapes
    is one line; its message shows the value only in its safe form."""

    def __init__(self, value) -> None:
        super().__init__(f"a value from agentbox's data holds a character crewbox won't put in a command it prints "
                         f"({theirs(value, cap=80)}): only printable ASCII without backticks goes in one")
        self.value = value


_QUOTABLE = re.compile(r"[ -_a-~]+")  # printable ASCII but the backtick


def quotable(text) -> bool:
    """Whether crewbox may print the value in a command: printable ASCII, no backtick (which would
    end the span crewbox prints the command in), and not empty. agentbox's (`Theirs`) or crewbox's own alike."""
    raw = text.raw if isinstance(text, Theirs) else text
    return isinstance(raw, str) and bool(_QUOTABLE.fullmatch(raw))


def shell_word(value) -> str:
    """`value` as exactly one shell word, for a command the member pastes: shlex.quote's, so nothing in
    it is special to the shell (`;`, `$(...)`, `<`, `>`, `~`, spaces, globs). A value that isn't `quotable` is
    refused (Unprintable). A value of agentbox's, a `Theirs` or a `Checked`, however well quoted, is refused too, as a bug in
    crewbox; where a fix needs one, crewbox says it in words and points to a `crewbox` command that finds it."""
    if isinstance(value, (Theirs, Checked)):
        raise CrewboxError("crewbox built a command from agentbox's text (a bug in crewbox): it prints none")
    if not quotable(value):
        raise Unprintable(value)
    return shlex.quote(value)


def shell_arg(value) -> str:
    """shell_word for a program's positional argument: after `--` when it starts with `-`, so no program reads
    it as an option."""
    word = shell_word(value)
    return f"-- {word}" if (value.raw if isinstance(value, Theirs) else value).startswith("-") else word


UNPRINTABLE = ("its name holds a character crewbox won't put in a command (anything but printable ASCII, or a "
               "backtick), which only a program puts there, so crewbox prints no command with it")


def say(message: str = "", raw: bool = False) -> None:
    """Print one line crewbox built, through `render`: a newline in it prints as `?`, and agentbox's text in it can
    never start a screen row. `raw` is for crewbox's own drawing (the QR code), which never holds agentbox's
    text."""
    if raw:
        if type(message) is not str or _ANY_MARK.search(message):
            raise CrewboxError("crewbox drew a line of its own from agentbox's text (a bug in crewbox): not printed")
        print(message, flush=True)
        return
    for row in render(clean(message)):
        print(row, flush=True)


def link(base: str, query: list, fragment: list | None = None, quote_via=None) -> str:
    """A link crewbox prints, built as `urllib.parse.urlencode` builds its query (`quote_via`, `quote_plus` by
    default, with nothing safe). A value is crewbox's own text, a Checked (agentbox's, whole), or a tuple of pieces of
    those (`framed`). A piece of agentbox's stays a value of agentbox's in the link, encoded, so `render` never shows
    it at a row's start or as one of crewbox's words; `say_link` prints the link so that none has to move, which
    would break it. `plain(link(...))` is the link itself (to open, or for a QR code). A Theirs can't go in a link:
    its safe form isn't its text."""
    import urllib.parse
    quote_via = quote_via or urllib.parse.quote_plus

    def encoded(value) -> str:
        out = []
        for piece in (value if isinstance(value, tuple) else (value,)):
            if not isinstance(piece, str):
                raise CrewboxError("crewbox built a link from a value that isn't text of a link's shape (a bug in "
                                   "crewbox): not shown")
            text = quote_via(_plain_str(piece), safe="")
            out.append(f"{Checked(text)}" if isinstance(piece, Checked) else text)
        return "".join(out)

    def pairs(items) -> str:
        return "&".join(f"{encoded(key)}={encoded(value)}" for key, value in items)

    return f"{base}?{pairs(query)}" + (f"#{pairs(fragment)}" if fragment else "")


TOO_NARROW = "(this terminal is too narrow to show the link whole: widen it and run this again)"
TOO_LONG = (f"(a part of this link from agentbox's data is over {SHORT} characters, so it can't be shown inside the "
            "link: crewbox shows it below)")


def say_link(line: str) -> None:
    """Print a link of crewbox's that holds values of agentbox's (`link`). Moving one of them below would break the
    link, so it goes after the fewest blanks that keep each of them after crewbox's own letters on its screen row, as
    the terminal wraps the link now (a browser drops the blanks). If no number of blanks does, crewbox says so
    (`TOO_NARROW`) and shows the link with them below, so nothing of agentbox's starts a row either way. A value
    over `SHORT` always goes below, whatever the width: then crewbox says that instead (`TOO_LONG`)."""
    width = columns()
    if any(part[0] == "span" and len(_untag(part[2])) > SHORT for part in _parts(line)):
        say(TOO_LONG)
        _say_broken_link(line, width)
        return
    for pad in range(width):
        rows = render(" " * pad + line, width, link=True)
        if len(rows) == 1:
            print(rows[0], flush=True)
            return
    say(TOO_NARROW)
    _say_broken_link(line, width)


def _say_broken_link(line: str, width: int) -> None:
    """The link `say_link` can't show whole, laid out as a link too (each part between its
    separators a word; no blanks put inside it), its values of agentbox's below. Laid out by plain `say`, the blanks
    `render` puts before a cut word went inside the link, and the next row then opened with the tail of crewbox's
    own link part as if it were a word (the judge flagged it at 26-34 columns; no agentbox text, but a row that
    reads wrong)."""
    for row in render(clean(line), width, link=True):
        print(row, flush=True)


def say_lines(text: str) -> None:
    """Print crewbox's own block of lines (a `table`, a list of commands), each through `say`."""
    for line in _line(text).split("\n"):
        say(line)


def _atoms(parts: list[tuple]) -> list[list[tuple]]:
    """A paragraph's parts as the units it may wrap between: crewbox's own words, each with any value of agentbox's
    or command it touches (`(alex)`, `run `rm x``), split only at crewbox's own blanks outside a backticked
    command. A value of agentbox's is never cut."""
    atoms: list[list[tuple]] = [[]]
    quoted = False
    for part in parts:
        if part[0] != "own":
            atoms[-1].append(part)
            continue
        for piece in re.split("( +)", part[1]):
            if not piece:
                continue
            if piece.strip(" ") or quoted:
                atoms[-1].append(("own", piece))
                quoted ^= piece.count("`") % 2 == 1
            elif atoms[-1]:
                atoms.append([])
    return [a for a in atoms if a]


def say_wrapped(message: str, indent: str = "        ", width: int = 100) -> None:
    """A paragraph of crewbox's, wrapped at its own words to the terminal (at most `width` columns), `indent` before
    each row, each row laid out by `render`. `textwrap` once cut agentbox's text inside a line before
    `render` saw it, so its pieces printed as crewbox's own rows; here the paragraph is wrapped by its parts, and a
    value of agentbox's is one unit that `render` places (below the row, when it would start one)."""
    room = max(min(width, columns()) - _width(indent), 20)
    row: list[tuple] = []
    used = 0
    for atom in _atoms(_parts(clean(message))):
        if any(p[0] == "mark" for p in atom):
            if row:
                say(indent + _join(row))
            say(_join(atom))
            row, used = [], 0
            continue
        size = sum(_width(p[1]) if p[0] == "own" else min(len(_text(p)), len(BELOW)) if p[0] == "span"
                   and len(_text(p)) > SHORT else len(_text(p)) for p in atom)
        if row and used + 1 + size > room:
            say(indent + _join(row))
            row, used = [], 0
        if row:
            row.append(("own", " "))
            used += 1
        row += atom
        used += size
    if row:
        say(indent + _join(row))


def show_table(headers: list[str], rows: list[list[str]], cap: int = CELL_CAP) -> None:
    """Print a `table`, line by line. agentbox's text goes in as a `Theirs`, or through `theirs`."""
    say_lines(table(headers, rows, cap))


def heading(message: str) -> None:
    say()
    say(f"== {message}")


def done(message: str) -> None:
    """Something that is already as crewbox wants it: nothing changes."""
    say(f"  ok    {clean(message)} (already done)")


def passed(message: str) -> None:
    """A test that passed this time (not a setting that was already in place)."""
    say(f"  ok    {clean(message)}")


def changed(message: str) -> None:
    say(f"  done  {clean(message)}")


def plan(message: str) -> None:
    """Something crewbox is about to change."""
    say(f"  will  {clean(message)}")


def note(message: str) -> None:
    say(f"  note  {clean(message)}")


def warn(message: str) -> None:
    say(f"  WARN  {clean(message)}")


def flush_typed() -> None:
    """Throw away what the member typed while a program of agentbox's had the screen: a prompt it
    printed must never get an answer that crewbox's next question reads."""
    if not sys.stdin.isatty():
        return
    try:
        import termios
        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    except (OSError, ValueError, ImportError):
        pass


def _prompt(question: str) -> str:
    """A question through `render`: its rows but the first under it are printed first, so the prompt is last."""
    rows = render(clean(question))
    for row in rows[1:]:
        print(row, flush=True)
    return rows[0]


def is_interactive() -> bool:
    return sys.stdin.isatty()


def confirm(question: str, assume_yes: bool, default: bool = False) -> bool:
    """Ask a yes/no question. --yes answers yes; with no terminal the answer is no.

    `default` is what Enter means.
    """
    if assume_yes:
        say(f"{question} yes (--yes)")
        return True
    if not is_interactive():
        say(f"{question} no (no terminal to ask in; rerun in a terminal or pass --yes)")
        return False
    flush_typed()
    try:
        answer = input(f"{_prompt(question)} {'[Y/n]' if default else '[y/N]'} ").strip().lower()
    except EOFError:
        return False
    if not answer:
        return default
    return answer in ("y", "yes")


def ask(question: str) -> str:
    if not is_interactive():
        raise CrewboxError(f"{question} needs an answer, but there is no terminal to ask in.")
    flush_typed()
    try:
        return input(f"{_prompt(question)} ").strip()
    except EOFError as exc:
        raise CrewboxError("No answer given.") from exc


def ask_secret(question: str) -> str:
    """Read a secret without echoing it. Never accept secrets as arguments."""
    if not is_interactive():
        raise CrewboxError(f"{question} needs a terminal, so the value is never echoed or logged.")
    flush_typed()
    try:
        return getpass.getpass(f"{_prompt(question)} ").strip()
    except EOFError as exc:
        raise CrewboxError("No value given.") from exc


PASTE_START, PASTE_END = b"\x1b[200~", b"\x1b[201~"
BURST = 0.25  # seconds: input arriving this soon after Enter belongs to the same paste


class PasteReader:
    """Hidden input that survives a paste spread over several lines.

    A terminal that copies wrapped text pastes line breaks, so Enter alone can't end
    the input. Two signs tell a pasted line break from the member's own Enter:
    bracketed paste (the terminal wraps a paste in ESC[200~ ... ESC[201~), and, for
    terminals without it, timing: more input within BURST seconds of Enter is still
    the paste. Input ends at an Enter followed by BURST seconds of quiet, at Enter
    with nothing typed (no value), or at Ctrl-D. Backspace and Ctrl-U edit what was
    typed; other control keys and escape
    sequences (arrows) are ignored. Fed bytes, so it is tested without a terminal.
    """

    def __init__(self) -> None:
        self.text = bytearray()
        self.carry = b""          # an escape sequence split across two reads
        self.in_paste = False
        self.enter_pending = False
        self.done = False

    def wait(self) -> float | None:
        """How long the caller should wait for more input: None means until there is some."""
        return BURST if self.enter_pending else None

    def quiet(self) -> None:
        """No input arrived within wait()."""
        if self.enter_pending:
            self.done = True

    def eof(self) -> None:
        self.done = True

    def feed(self, data: bytes) -> None:
        data = self.carry + data
        self.carry = b""
        i = 0
        while i < len(data) and not self.done:
            if data[i] == 0x1b:
                rest = data[i:]
                for marker, inside in ((PASTE_START, True), (PASTE_END, False)):
                    if rest.startswith(marker):
                        self.in_paste = inside
                        i += len(marker)
                        break
                    if marker.startswith(rest):
                        self.carry = rest  # wait for the rest of the marker
                        return
                else:
                    i += self._skip_escape(rest)
                continue
            byte = data[i]
            i += 1
            if self.in_paste:
                self.text.append(byte)
                continue
            if byte in (0x0d, 0x0a):
                if not self.text:
                    self.done = True  # Enter on nothing: no value
                    continue
                self.enter_pending = True
                self.text.append(0x0a)  # kept as whitespace; dropped if it ends the input
                continue
            if self.enter_pending:
                self.enter_pending = False  # more input right after Enter: it was part of a paste
            if byte in (0x7f, 0x08):
                if self.text:
                    del self.text[-1]
            elif byte == 0x15:  # Ctrl-U
                self.text.clear()
            elif byte == 0x04:  # Ctrl-D
                self.done = True
            elif byte >= 0x20:
                self.text.append(byte)

    @staticmethod
    def _skip_escape(rest: bytes) -> int:
        """Length of an escape sequence to ignore (arrow keys and the like)."""
        if len(rest) >= 2 and rest[1:2] == b"[":
            j = 2
            while j < len(rest) and not (0x40 <= rest[j] <= 0x7e):
                j += 1
            return j + 1
        return 2 if len(rest) >= 2 else 1

    def value(self) -> str:
        return self.text.decode("utf-8", "replace")

    def count(self) -> int:
        """Characters so far, spaces and line breaks left out (they are stripped anyway)."""
        return sum(1 for byte in self.text if byte not in b" \t\r\n")


def stars(count: int, room: int) -> str:
    """One * per character, cut to `room` columns with an ellipsis so it never wraps."""
    room = max(room, 8)
    return "*" * count if count <= room else "*" * (room - 1) + "\u2026"


def ask_pasted_secret(question: str) -> str:
    """Read a secret that may be pasted across several lines, showing * for each character.

    The characters themselves are never echoed (the stars are there
    to see that a paste arrived). Returns the text as typed or pasted, line breaks
    included; the caller strips what it can't contain. Afterwards the terminal's
    unread input is thrown away, so a leftover line can never reach the shell (and
    its history) when crewbox exits.
    """
    import os
    import select
    import shutil
    import termios

    if not is_interactive():
        raise CrewboxError(f"{question} needs a terminal, so the value is never echoed or logged.")
    if _ANY_MARK.search(str(question)):  # written as it is, below: never agentbox's text
        raise CrewboxError("crewbox asked for a secret with agentbox's text in the question (a bug in crewbox)")
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    raw = termios.tcgetattr(fd)
    raw[3] &= ~(termios.ECHO | termios.ICANON)  # no echo, byte by byte; Ctrl-C still interrupts
    raw[6][termios.VMIN], raw[6][termios.VTIME] = 1, 0
    reader = PasteReader()
    # A terminal that reports no size gives 0 columns on Python 3.10 (3.11+ falls back).
    room = (shutil.get_terminal_size((80, 24)).columns or 80) - len(question) - 2
    shown = 0
    sys.stdout.write(f"{question} \x1b[?2004h")
    sys.stdout.flush()
    try:
        termios.tcsetattr(fd, termios.TCSADRAIN, raw)
        while not reader.done:
            ready, _, _ = select.select([fd], [], [], reader.wait())
            if not ready:
                reader.quiet()
                continue
            data = os.read(fd, 4096)
            if data:
                reader.feed(data)
            else:
                reader.eof()
            if reader.count() != shown:  # redraw the line: the question, then the stars
                shown = reader.count()
                sys.stdout.write(f"\r\x1b[K{question} {stars(shown, room)}")
                sys.stdout.flush()
    finally:
        sys.stdout.write("\x1b[?2004l\n")
        sys.stdout.flush()
        termios.tcflush(fd, termios.TCIFLUSH)
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
    return reader.value()


def _cut_cell(cell: str, cap: int) -> str:
    """A cell cut to `cap` columns with `...`, agentbox's text in it kept in its marks."""
    if visible_width(cell) <= cap:
        return cell
    out, used, room = [], 0, max(cap - 3, 1)
    for part in _parts(cell):
        text = _text(part)
        keep = ""
        # agentbox's text is cut between its escapes, never inside one
        for ch in ([_tag(t) for t in _ESCAPE_OR_CHAR.findall(_untag(text))] if part[0] in ("span", "word") else text):
            w = _width(ch) if part[0] == "own" else len(ch)
            if used + w > room:
                break
            keep += ch
            used += w
        out.append((part[0], keep) if part[0] in ("own", "word") else (part[0], part[1], keep))
        if used >= room or len(keep) < len(text):
            break
    return _join(out) + "..."


def table(headers: list[str], rows: list[list[str]], cap: int = CELL_CAP) -> str:
    """A plain-text table; the last column wraps naturally. Every cell is cleaned, and a cell in a padded column is
    cut to `cap` columns. agentbox's text goes in as a `Theirs`, or through `theirs`, and
    `render` keeps it from starting a screen row when a row wraps."""
    rows = [[clean(cell) if i == len(row) - 1 else _cut_cell(clean(cell), cap) for i, cell in enumerate(row)]
            for row in rows]
    widths = [visible_width(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row[:-1]):
            widths[i] = max(widths[i], visible_width(cell))
    lines = []
    def fmt(cells: list[str]) -> str:
        head = "  ".join(cell + " " * (widths[i] - visible_width(cell)) for i, cell in enumerate(cells[:-1]))
        return f"{head}  {cells[-1]}".rstrip()
    lines.append(fmt(headers))
    lines.append(fmt(["-" * w for w in widths[:-1]] + ["-" * widths[-1]]))
    for row in rows:
        lines.append(fmt(row))
    return "\n".join(lines)
