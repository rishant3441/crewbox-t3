"""The marked-text rule's second layer: agentbox's text is a `ui.Theirs` from where crewbox reads it, and its raw form is
used only where reviewed.

The first layer is the type. Every way agentbox's text enters crewbox wraps it: `Agentbox.run` (and `t3`, `python`)
gives its output as Theirs, `read_file` and `stat` give Theirs, JSON from agentbox is read with `their_json` (every
key and string a Theirs), and a process names itself in `hostinfo.processes_of` as a Theirs. A Theirs formats only
as its safe form (printable ASCII, every other character an escape), so it is safe wherever it is printed,
raised, stored or passed, with nothing to follow. This file checks the type's three edges:

- `Boundaries`: each way in, run, gives a Theirs.
- `Entries`: every other place text enters crewbox's own process (json parsed with `json`, a process crewbox starts
  with `subprocess`, a network answer, a file `open`ed in crewbox's own process, bytes decoded) is on a reviewed
  list with why its text isn't agentbox's, or why it is wrapped at once; a new one fails until it is reviewed.
- `RawUses`: every raw use (`.raw`, `raw_text`, `raw_data`, `checked`), the names the rule asks for, is on a reviewed list
  with what it does with the raw text (compare, parse, pass as an argument, check a shape); a new one fails.

And the static trace stays as a third, `TheirText`: it follows each raw use, and the other ways in
(a process crewbox starts, a network answer, an exception caught as anything but a CrewboxError), through names,
attributes, containers, loops, comprehensions, f-strings, calls, parameters and return values, and fails where
one reaches `print`, `say` and its kin, a question, an exception's message, a table cell, a `check` row or a line
written to the terminal without `theirs`, `shown`, a `Theirs` or a quoted command. `ui.py` itself is the one module
it doesn't follow into: it is where the safe form is made (tests/test_ui.py and the property test check it).
"""

from __future__ import annotations
import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone

import ast
import glob
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES = sorted(p for p in glob.glob(os.path.join(ROOT, "crewbox", "*.py")) if not p.endswith("__main__.py"))

# Where agentbox's text stops: what makes a Theirs or shows one. Not `checked`. Given a Theirs it
# gives a Checked, agentbox's still (nothing to follow, as for a Theirs); given raw text (`raw_text(...)`) it gives a
# str, which would be crewbox's own text, so the trace follows that raw text through it.
SANITIZERS = {"theirs", "shown", "theirs_lines", "Theirs", "their_json", "their_data", "_theirs_or_none"}
# A program's arguments, raw as the program must get them (`agentbox._arg`, `_args`): handed to subprocess, never
# shown (each is a reviewed raw use below).
ARGUMENTS = {"_arg", "_args"}
# Encodings whose output holds only their own alphabet ([A-Za-z0-9_=-], hex): a shape, like `checked`'s.
ENCODERS = {"b64url", "_b64url", "urlsafe_b64encode", "b64encode", "hexdigest", "env_secret_name", "ip_address",
            "ip_network"}
# Builders of printed commands: each refuses a value with a newline, a control character or a backtick
# (ui.Unprintable), so what they return is one line. And URL encoding, which leaves none of them.
QUOTERS = {"shell_word", "shell_arg", "managed_command", "claude_login_command", "login_command", "urlencode",
           "quote", "quote_plus"}
# Calls whose result holds no text from their arguments.
NO_TEXT = {"type", "isoformat", "strftime", "total_seconds", "format_duration", "len", "int", "float", "bool",
           "isinstance", "issubclass", "hasattr", "callable", "id", "hash", "abs", "round", "any", "all", "ord",
           "exists", "isdir", "isfile", "islink", "isabs", "access", "S_IMODE", "S_ISDIR", "S_ISLNK", "S_ISREG",
           "S_ISSOCK", "geteuid", "getuid", "getpid", "isatty", "isdigit", "isidentifier", "startswith", "endswith",
           "monotonic", "time", "sleep", "printable", "quotable", "sum", "fullmatch_id", "count", "index", "find",
           "matches", "is_text", "fnmatch", "lexists", "valid_instance_id"}
# Attributes that hold no text.
NO_TEXT_ATTRS = {"returncode", "st_mode", "st_uid", "st_gid", "st_size", "st_mtime", "st_ctime", "st_ino",
                 "st_dev", "pid", "errno", "days", "seconds", "year", "month", "day", "hour", "minute", "uid", "gid",
                 "port"}
# Parameters of these types hold no text of agentbox's: crewbox's own objects and numbers.
# And a CrewboxError: its message is crewbox's own, checked here where it is made.
CLEAN_TYPES = {"Agentbox", "int", "bool", "float", "datetime", "timedelta", "Gate", "Check", "Account", "None",
               "Context", "Found", "CrewboxError"}
# The raw uses: where crewbox asks for agentbox's raw text by name. `._raw` (the slot itself) counts too.
RAW_ATTRS = {"raw", "_raw"}
RAW_FUNCS = {"raw_text", "raw_data"}
# Other ways text crewbox didn't write reaches its own process: a process it starts, a network answer.
SOURCE_FUNCS = {"Popen", "urlopen"}
# Modules that aren't crewbox's own output: the plan-token helper runs as agentbox (crewbox reads what it prints, an
# agentbox run), and ui.py makes the safe form itself (its own tests check it).
NOT_SINK_MODULES = {"planhelper", "ui"}
# Modules whose functions the trace doesn't look inside: ui.py uses the raw text to make the safe form, so each of
# its functions is taken to return the text it is given (a sanitizer above returns none).
OPAQUE_MODULES = {"ui"}
# Where text reaches the member: printed, asked, raised, a table, a check row, a line written to the terminal.
SINK_FUNCS = {"print", "say", "say_lines", "show_table", "heading", "done", "passed", "changed", "plan", "note", "warn",
              "confirm", "ask", "ask_secret", "ask_pasted_secret", "input", "table", "_say", "Row", "_emit"}
# A check row: `Check.add` and `Check.amend`, its target and detail alike (a target of crewbox's own is cleaned,
# not wrapped, so one from a raw use must be wrapped where it is made).
ROW_METHODS = {"add", "amend"}
SINK_METHODS = {"say", "warn", "note", "done", "plan", "changed", "heading", "table", "_say",
                "confirm", "ask", "passed"}
# Where a value reaches the member, checked at every call: no taint flows into these from their callers.
BOUNDARIES = {("ui", name) for name in SINK_FUNCS | SINK_METHODS} | {("check", "Check.add"), ("check", "Check.amend"),
                                                                      ("restart", "Gate._say"), ("cli", "_emit")}
# Errors that show the value they are given only through `theirs`.
SANITIZING_ERRORS = {"Unprintable"}
WRITE_RECEIVERS = {"sys.stdout", "sys.stderr", "out", "self._out", "stream"}


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        inner = dotted(node.value)
        return f"{inner}.{node.attr}" if inner else None
    return None


def last_name(func):
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def clean_type(annotation) -> bool:
    if annotation is None:
        return False
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        try:
            annotation = ast.parse(annotation.value, mode="eval").body
        except SyntaxError:
            return False
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        return clean_type(annotation.left) and clean_type(annotation.right)
    if isinstance(annotation, ast.Constant) and annotation.value is None:
        return True
    name = dotted(annotation)
    return bool(name) and name.split(".")[-1] in CLEAN_TYPES


class Function:
    def __init__(self, mod, qual, node, cls, parent):
        self.mod, self.qual, self.node, self.cls, self.parent = mod, qual, node, cls, parent
        args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs if node is not None else []
        self.params = [a.arg for a in args]
        self.clean_params = {a.arg for a in args if clean_type(a.annotation)}
        self.is_method = cls is not None
        self.is_property = node is not None and any(last_name(d) == "property" for d in node.decorator_list)

    @property
    def key(self):
        return (self.mod, self.qual)

    def bound_params(self, via_attribute: bool) -> list[str]:
        if self.is_method and self.params[:1] in (["self"], ["cls"]) and via_attribute:
            return self.params[1:]
        return self.params


class Program:
    """crewbox's modules, parsed once: functions by qualified name, their classes, imports."""

    def __init__(self, sources: dict[str, str]):
        self.trees = {mod: ast.parse(text) for mod, text in sources.items()}
        self.functions: dict[tuple[str, str], Function] = {}
        self.by_name: dict[str, list[Function]] = {}  # bare name -> functions and methods
        self.owner: dict[int, Function] = {}  # id(node) -> its innermost function
        self.parent: dict[int, ast.AST] = {}
        self.from_imports: dict[str, dict[str, tuple[str, str]]] = {}
        self.module_names: dict[str, dict[str, str]] = {}
        self.other_modules: dict[str, set[str]] = {}  # module -> names bound to modules that aren't crewbox's
        self.crewbox_errors = {"CrewboxError"}
        for mod, tree in self.trees.items():
            top = Function(mod, "<module>", None, None, None)
            self.functions[top.key] = top
            self._index(mod, tree, top, None, "")
            self.from_imports[mod], self.module_names[mod], self.other_modules[mod] = {}, {}, set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.other_modules[mod].add(alias.asname or alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and not ((node.level or 0) >= 1 or
                                                               (node.module or "").startswith("crewbox")):
                    for alias in node.names:  # from datetime import datetime: a class, not crewbox's
                        self.other_modules[mod].add(alias.asname or alias.name)
                if isinstance(node, ast.ImportFrom) and ((node.level or 0) >= 1 or
                                                         (node.module or "").startswith("crewbox")):
                    module = (node.module or "").replace("crewbox", "").strip(".")
                    for alias in node.names:
                        local = alias.asname or alias.name
                        if not module:
                            self.module_names[mod][local] = alias.name
                        else:
                            self.from_imports[mod][local] = (module.split(".")[-1], alias.name)
        changed = True
        while changed:  # CrewboxError's subclasses, any depth
            changed = False
            for tree in self.trees.values():
                for node in ast.walk(tree):
                    if isinstance(node, ast.ClassDef) and node.name not in self.crewbox_errors and \
                            any(last_name(b) in self.crewbox_errors for b in node.bases):
                        self.crewbox_errors.add(node.name)
                        changed = True

    def _index(self, mod, node, owner, cls, prefix):
        for child in ast.iter_child_nodes(node):
            self.parent[id(child)] = node
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{prefix}{child.name}"
                fn = Function(mod, qual, child, cls, owner if owner.qual != "<module>" else None)
                if fn.key in self.functions:  # the same name twice in one scope (a property's setter): one key
                    qual = f"{qual}#{child.lineno}"
                    fn = Function(mod, qual, child, cls, fn.parent)
                self.functions[fn.key] = fn
                self.by_name.setdefault(child.name, []).append(fn)
                self.owner[id(child)] = owner
                self._index(mod, child, fn, None, qual + ".")
            elif isinstance(child, ast.ClassDef):
                self.owner[id(child)] = owner
                self._index(mod, child, owner, child.name, f"{prefix}{child.name}.")
            else:
                self.owner[id(child)] = owner
                self._index(mod, child, owner, cls, prefix)

    def resolve(self, caller: Function, func) -> list[Function]:
        """The crewbox functions a call may reach, by name."""
        mod = caller.mod
        if isinstance(func, ast.Name):
            scope = caller
            while scope is not None:  # a function defined in the caller or around it
                found = self.functions.get((mod, f"{scope.qual}.{func.id}"))
                if found:
                    return [found]
                scope = scope.parent
            if (mod, func.id) in self.functions:
                return [self.functions[(mod, func.id)]]
            target = self.from_imports[mod].get(func.id)
            if target and target in self.functions:
                return [self.functions[target]]
            return []
        if isinstance(func, ast.Attribute):
            receiver = dotted(func.value)
            if receiver and receiver.split(".")[0] in self.other_modules[mod]:
                return []  # subprocess.run, os.path.join, json.loads: not crewbox's
            if receiver in self.module_names[mod]:
                key = (self.module_names[mod][receiver], func.attr)
                return [self.functions[key]] if key in self.functions else []
            methods = [f for f in self.by_name.get(func.attr, []) if f.is_method]
            if receiver in ("self", "cls"):
                cls = self.class_of(caller)
                own = [f for f in methods if f.mod == mod and f.cls == cls]
                return own or [f for f in methods if f.mod == mod] or methods
            return methods
        return []

    def class_of(self, fn: Function | None):
        while fn is not None and fn.cls is None:
            fn = fn.parent
        return fn.cls if fn else None


class Taint:
    """The analysis: a fixpoint over parameters, attributes and what each function returns."""

    def __init__(self, program: Program):
        self.p = program
        keys = list(program.functions)
        self.param_taint: dict = {k: set() for k in keys}
        self.returns_always: dict = {k: False for k in keys}
        self.returns_from: dict = {k: set() for k in keys}  # the parameters whose text the function returns
        self._nodes: dict = {}
        self.attrs: set[tuple[str, str, str]] = set()  # (module, class, attribute) that held agentbox's text
        self.names: dict = {k: set() for k in keys}
        self._solve()

    # --- expressions ---------------------------------------------------------------

    def tainted(self, fn: Function, expr, names) -> bool:
        if expr is None or isinstance(expr, (ast.Constant, ast.Lambda)):
            return False
        if isinstance(expr, ast.Name):
            return expr.id in names
        if isinstance(expr, ast.Attribute):
            if expr.attr in NO_TEXT_ATTRS:
                return False
            if expr.attr in RAW_ATTRS:
                return True  # agentbox's raw text, asked for by name
            props = [f for f in self.p.by_name.get(expr.attr, []) if f.is_property]
            if props:
                receiver = self.tainted(fn, expr.value, names) or \
                    (dotted(expr.value) == "self" and "self" in names)
                return any(self.returns_always[f.key] or ("self" in self.returns_from[f.key] and receiver)
                           for f in props)
            if isinstance(expr.value, ast.Name) and expr.value.id in ("self", "cls"):
                if "self" in names:
                    return True
                return (fn.mod, self.p.class_of(fn), expr.attr) in self.attrs
            return self.tainted(fn, expr.value, names)
        if isinstance(expr, ast.Subscript):
            return self.tainted(fn, expr.value, names)
        if isinstance(expr, ast.Call):
            return self.call_tainted(fn, expr, names)
        if isinstance(expr, ast.Compare):
            return False
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Sub, ast.Div, ast.FloorDiv, ast.Pow)):
            return False  # a number, never text
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
            return False
        if isinstance(expr, ast.IfExp):
            return self.tainted(fn, expr.body, names) or self.tainted(fn, expr.orelse, names)
        if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self.tainted(fn, expr.elt, names)
        if isinstance(expr, ast.DictComp):
            return self.tainted(fn, expr.key, names) or self.tainted(fn, expr.value, names)
        if isinstance(expr, ast.NamedExpr):
            return self.tainted(fn, expr.value, names)
        if isinstance(expr, ast.Dict):
            return any(self.tainted(fn, x, names) for x in list(expr.keys) + list(expr.values) if x is not None)
        return any(self.tainted(fn, child, names) for child in ast.iter_child_nodes(expr)
                   if isinstance(child, ast.expr))

    def is_source(self, call) -> bool:
        return last_name(call.func) in SOURCE_FUNCS | RAW_FUNCS

    def call_tainted(self, fn: Function, call, names) -> bool:
        name = last_name(call.func)
        if name in SANITIZERS or name in QUOTERS or name in NO_TEXT or name in ARGUMENTS or name in ENCODERS:
            return False
        if self.is_source(call):
            return True
        if name == "getattr" and len(call.args) >= 2 and dotted(call.args[0]) in ("self", "cls") and \
                isinstance(call.args[1], ast.Constant):  # getattr(self, "x", ...): self.x
            return "self" in names or (fn.mod, self.p.class_of(fn), call.args[1].value) in self.attrs or \
                any(self.tainted(fn, a, names) for a in call.args[2:])
        args = list(call.args) + [k.value for k in call.keywords]
        targets = self.p.resolve(fn, call.func)
        if targets:
            receiver = isinstance(call.func, ast.Attribute) and \
                dotted(call.func.value) not in self.p.module_names[fn.mod] and \
                (self.tainted(fn, call.func.value, names) if dotted(call.func.value) != "self" else "self" in names)
            for target in targets:
                if self.returns_always[target.key]:
                    return True
                flows = self.returns_from[target.key]
                if not flows:
                    continue
                if receiver and "self" in flows:
                    return True
                if self.tainted_params(fn, call, target, names) & flows:
                    return True
            return False
        if name == "get" and isinstance(call.func, ast.Attribute):
            # A mapping's value, or the default: never the key it is asked for.
            return self.tainted(fn, call.func.value, names) or \
                (len(call.args) > 1 and self.tainted(fn, call.args[1], names))
        args_tainted = any(self.tainted(fn, a, names) for a in args)
        if isinstance(call.func, ast.Attribute) and self.tainted(fn, call.func.value, names):
            return True
        return args_tainted

    def tainted_params(self, fn: Function, call, target: Function, names) -> set[str]:
        """The parameters of `target` a call passes agentbox's text to (a *args or **kwargs: all of them)."""
        bound = target.bound_params(isinstance(call.func, ast.Attribute))
        out = set()
        for i, arg in enumerate(call.args):
            if not self.tainted(fn, arg, names):
                continue
            if isinstance(arg, ast.Starred) or i >= len(bound):
                out |= set(bound[i:]) or set(target.params)
            else:
                out.add(bound[i])
        for kw in call.keywords:
            if self.tainted(fn, kw.value, names):
                out |= {kw.arg} if kw.arg in target.params else set(target.params)
        return out

    # --- functions -----------------------------------------------------------------

    def body_nodes(self, node):
        """Nodes of a function, without the bodies of the functions and classes defined in it."""
        stack = list(ast.iter_child_nodes(node))
        while stack:
            child = stack.pop()
            yield child
            if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                stack.extend(ast.iter_child_nodes(child))

    def caught_text(self, handler) -> bool:
        """Whether an exception caught here may carry text crewbox didn't check: anything but a CrewboxError."""
        if handler.name is None:
            return False
        kinds = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
        return not all(last_name(k) in self.p.crewbox_errors for k in kinds if k is not None)

    def nodes_of(self, fn: Function):
        if fn.key not in self._nodes:
            self._nodes[fn.key] = self._nodes_of(fn)
        return self._nodes[fn.key]

    def _nodes_of(self, fn: Function):
        if fn.node is None:  # a module's own code, classes' bodies included, not its functions'
            tree = self.p.trees[fn.mod]
            out, stack = [], list(ast.iter_child_nodes(tree))
            while stack:
                child = stack.pop()
                out.append(child)
                if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    stack.extend(ast.iter_child_nodes(child))
            return out
        return list(self.body_nodes(fn.node))

    def analyze(self, fn: Function, start: set[str], record: bool) -> tuple[set[str], bool]:
        names = set(start)
        nodes = self.nodes_of(fn)
        while True:
            before = (len(names), len(self.attrs))
            for node in nodes:
                if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    if node.value is not None and self.tainted(fn, node.value, names):
                        for target in targets:
                            self._bind(fn, target, names, record)
                elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                    if self.tainted(fn, node.iter, names):
                        target = node.target
                        if isinstance(node.iter, ast.Call) and last_name(node.iter.func) == "enumerate" and \
                                isinstance(target, ast.Tuple) and len(target.elts) == 2:
                            target = target.elts[1]  # enumerate's count is crewbox's own number
                        self._bind(fn, target, names, record)
                elif isinstance(node, ast.withitem):
                    if node.optional_vars is not None and self.tainted(fn, node.context_expr, names):
                        self._bind(fn, node.optional_vars, names, record)
                elif isinstance(node, ast.ExceptHandler):
                    if self.caught_text(node):
                        names.add(node.name)
                elif isinstance(node, ast.NamedExpr):
                    if self.tainted(fn, node.value, names):
                        self._bind(fn, node.target, names, record)
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                        node.func.attr in ("append", "extend", "insert", "add", "update", "setdefault", "appendleft") \
                        and dotted(node.func.value) not in ("self", "cls"):
                    if any(self.tainted(fn, a, names) for a in list(node.args) + [k.value for k in node.keywords]):
                        self._bind(fn, node.func.value, names, record)
            if (len(names), len(self.attrs)) == before:
                break
        returns = any(self.tainted(fn, n.value, names) for n in nodes
                      if isinstance(n, (ast.Return, ast.Yield)) and n.value is not None)
        return names, returns

    def _bind(self, fn, target, names, record):
        if isinstance(target, ast.Name):
            names.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._bind(fn, elt, names, record)
        elif isinstance(target, ast.Starred):
            self._bind(fn, target.value, names, record)
        elif isinstance(target, ast.Attribute):
            if dotted(target.value) in ("self", "cls"):
                if record:
                    self.attrs.add((fn.mod, self.p.class_of(fn), target.attr))
            else:
                self._bind(fn, target.value, names, record)
        elif isinstance(target, ast.Subscript):
            self._bind(fn, target.value, names, record)

    def outer_names(self, fn: Function) -> set[str]:
        """The names a nested function reads from the functions around it."""
        out, scope = set(), fn.parent
        while scope is not None:
            out |= self.names.get(scope.key, set())
            scope = scope.parent
        return out - {"self"}

    def _state(self):
        return (sum(map(len, self.param_taint.values())), sum(self.returns_always.values()),
                sum(map(len, self.returns_from.values())), len(self.attrs))

    def _solve(self):
        for fn in self.p.functions.values():
            if fn.mod in OPAQUE_MODULES:  # ui.py: what one of its functions returns holds what it was given
                self.returns_from[fn.key] = set(fn.params)
        for _ in range(50):
            state = self._state()
            for fn in self.p.functions.values():
                if fn.mod in OPAQUE_MODULES:
                    continue
                outer = self.outer_names(fn)
                start = (self.param_taint[fn.key] - fn.clean_params - {"self", "cls"}) | outer
                self.names[fn.key], _ = self.analyze(fn, start, record=True)
                if not self.returns_always[fn.key]:
                    _, always = self.analyze(fn, outer, record=False)
                    self.returns_always[fn.key] |= always
                if self.returns_always[fn.key]:
                    continue
                candidates = (set(fn.params) - fn.clean_params - self.returns_from[fn.key]) | \
                    ({"self"} if fn.is_method and "self" not in self.returns_from[fn.key] else set())
                if not candidates:
                    continue
                _, any_flow = self.analyze(fn, candidates | outer, record=False)
                if not any_flow:
                    continue
                for param in candidates:
                    _, flows = self.analyze(fn, {param} | outer, record=False)
                    if flows:
                        self.returns_from[fn.key].add(param)
            for fn in self.p.functions.values():  # parameters, from every call that passes agentbox's text
                names = self.names[fn.key]
                for node in self.nodes_of(fn):
                    if not isinstance(node, ast.Call):
                        continue
                    for target in self.p.resolve(fn, node.func):
                        if target.key in BOUNDARIES:
                            continue
                        bound = target.bound_params(isinstance(node.func, ast.Attribute))
                        for i, arg in enumerate(node.args):
                            if i < len(bound) and self.tainted(fn, arg, names):
                                self.param_taint[target.key].add(bound[i])
                        for kw in node.keywords:
                            if kw.arg in target.params and self.tainted(fn, kw.value, names):
                                self.param_taint[target.key].add(kw.arg)
            if state == self._state():
                return
        raise AssertionError("the analysis didn't settle")

    # --- sinks ---------------------------------------------------------------------

    def leaves(self, fn, expr, names) -> list[str]:
        """The parts of a sink's argument that carry agentbox's text, as source text."""
        if not self.tainted(fn, expr, names):
            return []
        if isinstance(expr, ast.JoinedStr):
            return [ast.unparse(v.value) for v in expr.values
                    if isinstance(v, ast.FormattedValue) and self.tainted(fn, v.value, names)]
        if isinstance(expr, ast.BinOp):
            return self.leaves(fn, expr.left, names) + self.leaves(fn, expr.right, names)
        if isinstance(expr, ast.IfExp):
            return self.leaves(fn, expr.body, names) + self.leaves(fn, expr.orelse, names)
        if isinstance(expr, ast.BoolOp):
            return [x for v in expr.values for x in self.leaves(fn, v, names)]
        if isinstance(expr, (ast.List, ast.Tuple)):
            return [x for v in expr.elts for x in self.leaves(fn, v, names)]
        return [ast.unparse(expr)]

    def sink_args(self, node, fn: Function | None = None) -> list | None:
        """A call's arguments that reach the member, or None if it isn't a sink."""
        name = last_name(node.func)
        if isinstance(node.func, ast.Attribute) and name in ROW_METHODS and dotted(node.func.value) == "self" and \
                fn is not None and fn.mod == "check" and self.p.class_of(fn) == "Check":
            return list(node.args) + [k.value for k in node.keywords]
        args = list(node.args) + [k.value for k in node.keywords
                                  if k.arg not in ("file", "flush", "end", "raw", "assume_yes", "default", "sep")]
        if isinstance(node.func, ast.Name) and name in SINK_FUNCS:
            return args
        if isinstance(node.func, ast.Attribute) and name in SINK_METHODS and \
                dotted(node.func.value) not in ("subprocess", "os", "re", "parser", "names", "seen"):
            return args
        if isinstance(node.func, ast.Attribute) and name == "write" and dotted(node.func.value) in WRITE_RECEIVERS:
            return args
        if name in SANITIZING_ERRORS:
            return None
        if name and (name in self.p.crewbox_errors or
                     (name.endswith(("Error", "Exception")) and isinstance(self.p.parent.get(id(node)), ast.Raise))):
            return args
        return None

    def problems(self) -> list[tuple[str, int, str, str]]:
        """(module, line, function, expression) for each part of agentbox's text that reaches the member."""
        out = []
        for fn in self.p.functions.values():
            if fn.mod in NOT_SINK_MODULES or fn.key in BOUNDARIES:
                continue  # the plan helper's own output; the sinks themselves
            names = self.names[fn.key] | self.outer_names(fn)
            for node in self.nodes_of(fn):
                if not isinstance(node, ast.Call):
                    continue
                args = self.sink_args(node, fn)
                for arg in args or []:
                    for leaf in self.leaves(fn, arg, names):
                        out.append((fn.mod, node.lineno, fn.qual, leaf))
        return out


def crewbox_sources() -> dict[str, str]:
    out = {}
    for path in SOURCES:
        with open(path, encoding="utf-8") as f:
            out[os.path.basename(path)[:-3]] = f.read()
    return out




def _qualname_sites(sources: dict[str, str], match) -> dict[tuple[str, str, str], int]:
    """{(module, function's qualified name, kind): how many} for every node `match(node)` names a kind of."""
    out: dict[tuple[str, str, str], int] = {}

    def visit(mod, node, qual):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                visit(mod, child, f"{qual}.{child.name}" if qual else child.name)
                continue
            kind = match(child)
            if kind:
                key = (mod, qual or "<module>", kind)
                out[key] = out.get(key, 0) + 1
            visit(mod, child, qual)

    for mod, text in sources.items():
        if mod not in NOT_SINK_MODULES:
            visit(mod, ast.parse(text), "")
    return out


# A raw use by another spelling. A format string's field that reads the attribute
# (`"{0._raw}".format(t)`, `"{t.raw}".format_map(...)`), and a call given the attribute's name as text
# (`getattr(t, "raw")`, `operator.attrgetter("_raw")`, `object.__getattribute__(t, "_raw")`).
_FORMAT_FIELD_RAW = re.compile(r"\{[^{}]*?(?:\.|\[)_?raw\b[^{}]*\}")


def raw_use(node) -> str | None:
    """The raw uses, by the names the build gave them."""
    if isinstance(node, ast.Attribute) and node.attr in RAW_ATTRS:
        return ".raw" if node.attr == "raw" else "._raw"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in RAW_FUNCS | {"checked"}:
        return node.func.id
    if isinstance(node, ast.Call) and any(isinstance(a, ast.Constant) and a.value in RAW_ATTRS for a in node.args):
        return "the attribute by name"
    if isinstance(node, ast.Constant) and isinstance(node.value, str) and _FORMAT_FIELD_RAW.search(node.value):
        return "a format field"
    return None


def entry(node) -> str | None:
    """A place text crewbox didn't write enters its own process other than through an Agentbox run."""
    if not isinstance(node, ast.Call):
        return None
    func = node.func
    name = last_name(func)
    receiver = dotted(func.value) if isinstance(func, ast.Attribute) else None
    if receiver == "json" and name in ("load", "loads"):
        return f"json.{name}"
    if receiver == "subprocess" and name in ("run", "Popen", "check_output"):
        return f"subprocess.{name}"
    if name == "urlopen":
        return "urlopen"
    if isinstance(func, ast.Name) and name == "open":
        return "open"
    if receiver == "os" and name == "read":
        return "os.read"
    if name == "decode":
        return "decode"
    return None


# Shared reasons for the reviewed lists below.
ROOTS_PROGRAM = ("a root program crewbox starts itself on root's files or crewbox's own rules (nft, systemctl, sshd -t, "
                 "loginctl, passwd -S, crontab -u, unshare); what it prints names no text agentbox chose")
MEMBERS = "run as the member, in the member's own account: the member's text, not agentbox's"
OWN_FILE = "a file root, the member or Windows owns, which agentbox can't write"
PROC = "a kernel file under /proc: numbers and fields the kernel writes"
SHAPE = "encodes bytes crewbox made: its output is the encoding's own ASCII alphabet"
WINDOWS = "Windows' own program, run as the member (wsl.exe, cmd.exe, wslpath, wslinfo): the member's PC"
AGENTBOX_RUN = ("inside Agentbox's own run: what it reads is wrapped as a Theirs before it leaves (`_theirs_or_none`, "
                "`PtyLines._show` through `theirs`); tests.test_their_text.Boundaries runs it")


class Entries(unittest.TestCase):
    """Every place text enters crewbox's own process other than an Agentbox run, reviewed (agentbox's text is
    wrapped where it is read; anything else read here is said not to be agentbox's)."""

    REVIEWED: dict[tuple[str, str, str], str] = {
        ("agentbox", "Agentbox.run", "subprocess.Popen"): AGENTBOX_RUN,
        ("agentbox", "Agentbox.run", "decode"): AGENTBOX_RUN,
        ("agentbox", "Agentbox._run_on_pty", "subprocess.Popen"): AGENTBOX_RUN,
        ("agentbox", "Agentbox._run_on_pty", "os.read"): AGENTBOX_RUN,
        ("agentbox", "Agentbox._stop_unit", "subprocess.run"): "its output isn't read (stopping agentbox's unit)",
        ("agentbox", "Agentbox.manager_running", "subprocess.run"):
            "the system's systemctl, as the member or root, compared with `active`; never shown",
        ("agentbox", "PtyLines.feed", "decode"): AGENTBOX_RUN,
        ("agentbox", "PtyLines.flush", "decode"): AGENTBOX_RUN,
        ("changes", "_run", "subprocess.run"): "`changes` asks root's systemctl and dpkg about crewbox's own units",
        ("changes", "<module>", "open"): "README.md, written by `python3 -m crewbox.changes` in the repo",
        ("chatgptplan", "helper_source", "open"): "crewbox's own planhelper.py",
        ("chatgptplan", "_b64url", "decode"): SHAPE,
        ("check", "member_umasks", "subprocess.run"): MEMBERS,
        ("check", "login_defs_umask", "open"): "/etc/login.defs: root's file, only its UMASK line, as an octal number",
        ("check", "run_as_member", "subprocess.run"): MEMBERS + " (`ss`'s process names are wrapped in parse_ss)",
        ("config", "load", "open"): "crewbox's config in the member's own home",
        ("config", "load", "json.load"): "crewbox's config in the member's own home",
        ("config", "_read_json", "json.load"): "crewbox's config in the member's own home",
        ("firewall", "public_addresses", "json.loads"): "`ip -j`, run as the member: the kernel's addresses",
        ("firewall", "_system", "subprocess.run"): ROOTS_PROGRAM,
        ("firewall", "_read", "open"): OWN_FILE + ", or " + PROC,
        ("firewall", "lookup_public", "urlopen"): "a public-address service, checked to an IP address and never shown",
        ("firewall", "lookup_public", "decode"): "a public-address service, checked to an IP address and never shown",
        ("firewall", "member_probe", "subprocess.run"): MEMBERS,
        ("firewall", "member_probe", "json.loads"): MEMBERS,
        ("ghcheck", "_get", "urlopen"): "GitHub's API, asked with the member's pasted token in crewbox's process; "
                                        "github.judge shows its repository names through `shown`",
        ("ghcheck", "_get", "json.load"): "GitHub's API, as above",
        ("ghcheck", "push_status", "decode"): SHAPE,
        ("ghcheck", "push_status", "urlopen"): "GitHub's API: only its status code is read",
        ("hidepid", "_system", "subprocess.run"): ROOTS_PROGRAM,
        ("hidepid", "_read", "open"): OWN_FILE + ", or " + PROC,
        ("hidepid", "backup_fstab", "open"): "root's /etc/fstab, copied",
        ("hidepid", "setup", "open"): "root's /etc/fstab, appended to",
        ("hidepid", "trial", "subprocess.run"): ROOTS_PROGRAM,
        ("hostinfo", "processes_of", "open"): PROC + "; the process's own name is wrapped in parse_status",
        ("hostinfo", "is_wsl", "open"): PROC,
        ("hostscan", "read_mounts", "open"): PROC,
        ("hostscan", "human_owners", "open"): "root's /etc/subuid",
        ("hostscan", "_read", "open"): OWN_FILE + ", or " + PROC,
        ("jobs", "_system", "subprocess.run"): ROOTS_PROGRAM,
        ("laptop_setup", "preflight", "open"): PROC,
        ("launcher", "_on_wsl", "open"): PROC,
        ("limits", "read_record", "json.loads"): "a record root's boot scripts write under /var/lib/crewbox",
        ("rootfile", "read", "open"): OWN_FILE,
        ("server_setup", "_root", "subprocess.run"): ROOTS_PROGRAM + " (output not captured)",
        ("server_setup", "password_status", "subprocess.run"): ROOTS_PROGRAM,
        ("server_setup", "manager_status", "subprocess.run"): ROOTS_PROGRAM,
        ("server_setup", "manager_status", "open"): PROC + " (agentbox's manager: crewbox reads its numbers)",
        ("server_setup", "setup_limits", "subprocess.run"): ROOTS_PROGRAM,
        ("server_setup", "ensure_user_manager", "subprocess.run"): ROOTS_PROGRAM,
        ("sshd", "_sshd", "subprocess.run"): ROOTS_PROGRAM,
        ("sshd", "read_config", "open"): "root's sshd config",
        ("sshd", "matched_values", "open"): "root's sshd config",
        ("t3settings", "b64url", "decode"): SHAPE,
        ("uninstall", "_run", "subprocess.run"): ROOTS_PROGRAM,
        ("uninstall", "wslconfig_changes", "open"): "the member's .wslconfig backup on Windows",
        ("update", "latest_codex_version", "urlopen"): "GitHub's release page: only a version of its pattern is kept",
        ("update", "latest_codex_version", "json.load"): "GitHub's release page, as above",
        ("wsl", "_read", "open"): OWN_FILE + ", or " + PROC,
        ("wsl", "_system", "subprocess.run"): ROOTS_PROGRAM,
        ("wsl", "windows_profile", "subprocess.run"): WINDOWS,
        ("wsl", "decode_wslconfig", "decode"): "the member's .wslconfig on Windows",
        ("wsl", "read_wslconfig", "open"): "the member's .wslconfig on Windows",
        ("wsl", "backup_wslconfig", "open"): "the member's .wslconfig on Windows",
        ("wsl", "write_wslconfig", "open"): "the member's .wslconfig on Windows",
        ("wsl", "live_networking_mode", "subprocess.run"): WINDOWS,
        ("wsl", "restore_wslconfig", "open"): "the member's .wslconfig on Windows",
        ("wsl", "windows_addresses", "subprocess.run"): WINDOWS,
        ("wsl", "running_distros", "subprocess.run"): WINDOWS,
        ("wsl", "running_distros", "decode"): WINDOWS,
        ("wsl", "desktop_settings", "open"): "Claude Desktop's settings in the member's Windows profile",
        ("wsl", "desktop_settings", "json.load"): "Claude Desktop's settings in the member's Windows profile",
    }

    def test_every_entry_is_reviewed(self):
        found = _qualname_sites(crewbox_sources(), entry)
        new = sorted(f"{m}.py {q}: {k}" for m, q, k in found if (m, q, k) not in self.REVIEWED)
        self.assertEqual(new, [], "text enters crewbox here: wrap it (`Theirs`, `their_json`) if it is agentbox's, "
                                  "and say why here either way")
        self.assertEqual(sorted(set(self.REVIEWED) - set(found)), [])  # no stale review


class RawUses(unittest.TestCase):
    """The rule: "Code that needs the raw value (to compare, parse or pass as a quoted argument) asks for it explicitly, by
    a name the tests can find". Each use, by function, how many, and what it does with the raw text."""

    REVIEWED: dict[tuple[str, str, str], tuple[int, str]] = {
        ("agentbox", "Agentbox.run", ".raw"): (1, "input for agentbox's own program (its own text back)"),
        ("agentbox", "_arg", "raw_text"): (2, "a program's argument, raw as the program must get it; never shown "
                                              "(a Checked too, for `argv`'s env assignments; "
                                              "a Checked's text searched for display marks, refused if it has one)"),
        ("apply", "codex_config", "raw_text"): (1, "config.toml, parsed and written back as agentbox's file"),
        ("apply", "codex_key_provider", "raw_text"): (1, "config.toml, as above"),
        ("apply", "codex_plan_provider", "raw_text"): (1, "config.toml, as above"),
        ("chatgptplan", "exchange", "raw_text"): (1, "The saved client ID (a Checked), sent to OpenAI in a form"),
        ("chatgptplan", "helper", "raw_data"): (1, "the helper's input as JSON (agentbox's records back to it)"),
        ("chatgptplan", "host_id", "checked"): (1, "the helper's host id, only of its urn:uuid shape (a Checked)"),
        ("chatgptplan", "registration_name", "raw_text"): (1, "The name's pieces joined, the text sent to OpenAI"),
        ("chatgptplan", "registration_parts", "raw_text"): (1, "An instance id, its unsafe characters dropped, then "
                                                               "a Checked again when it was one"),
        ("chatgptplan", "revoke_unstored", "raw_text"): (1, "The client ID, sent to OpenAI's revocation endpoint"),
        ("check", "Check.check_claude", "raw_text"): (1, "An instance id in a thread's title, given to `t3` (an "
                                                         "argument, never shown by crewbox)"),
        ("check", "Check.check_codex", "raw_text"): (2, "config.toml, parsed for a yes or no; an instance id in a "
                                                        "thread's title, given to `t3`"),
        ("check", "Check.check_groups", "raw_text"): (1, "/proc status lines, parsed for numbers (the name is wrapped)"),
        ("check", "Check.check_homes_thread.judge", "raw_text"): (1, "searched for a refusal: a yes or no"),
        ("check", "Check.check_instances", "raw_text"): (1, "repr of a refused id, then `shown`"),
        ("check", "Check.ensure_project", "raw_text"): (1, "searched for T3's project id, of T3's id shape"),
        ("check", "Check.start_thread", "checked"): (1, "a thread id, only of T3's id shape"),
        ("connect", "_address", "checked"): (1, "an address, only of a T3 server's shape; else `shown` (one of "
                                                "agentbox's stays a Checked)"),
        ("connect", "address_pieces", "raw_text"): (1, "An address matched against T3 Connect's shape"),
        ("connect", "environment", "checked"): (2, "the environment id, only of T3's id shape"),
        ("connect", "environment", "raw_text"): (1, "The address urllib asks (it makes it text with str(), which "
                                                    "for an address from T3's log, a Checked, is its display form)"),
        ("connect", "trace_hosts", "checked"): (1, "a T3 Connect host, only of its prod-<16 hex> shape; a "
                                                   "Checked, still agentbox's when shown"),
        ("devices", "quoted", "raw_text"): (1, "repr of a value of agentbox's, then `shown`"),
        ("devices", "revoke", "checked"): (1, "a session id, only of its shape, passed to `t3`"),
        ("firewall", "parse_t3_port", "raw_text"): (1, "T3's origin, parsed for a port number"),
        ("hidepid", "_number", "raw_text"): (1, "a uid key, parsed to a number"),
        ("hidepid", "trial", "checked"): (1, "the trial's folder, only of crewbox's own pattern, before rmdir"),
        ("hostinfo", "parse_status", ".raw"): (1, "/proc status lines, parsed (the name is wrapped)"),
        ("hostscan", "asked_credential", "raw_text"): (1, "a path, compared with crewbox's globs and looked at"),
        ("hostscan", "capability_names", "raw_text"): (1, "hex digits, parsed to capability bits"),
        ("hostscan", "own_credential", "raw_text"): (1, "a path, compared with crewbox's own names; crewbox's own "
                                                       "string is what's printed"),
        ("hostscan", "usual", "raw_text"): (1, "a path, matched against crewbox's list"),
        ("login", "_config_changes", "raw_text"): (1, "config.toml, parsed for a yes or no"),
        ("login", "plan_sign_in", "raw_text"): (1, "The name's pieces joined, then shown as agentbox's (`shown`)"),
        ("login", "sign_in_codex_plan", "checked"): (1, "the saved client id, only of OpenAI's shape, sent to OpenAI"),
        ("logout", "delete_secrets", "checked"): (1, "the helper's count, digits only"),
        ("pair", "create_pairing", "checked"): (2, "the pairing code and id, only of a credential's shape"),
        ("providers", "cheapest_model", "checked"): (1, "a model slug, only of its shape, passed to T3"),
        ("providers", "claude_auth_status", "raw_data"): (1, "the helper's input as JSON (agentbox's own data back)"),
        ("restart", "parse_time", ".raw"): (1, "parsed to a date"),
        ("t3logs", "_short", ".raw"): (1, "cut and token-shapes hidden, then wrapped again as a Theirs"),
        ("t3logs", "_unwrap_shell", "raw_text"): (1, "a shell command, split, then wrapped again as a Theirs"),
        ("t3logs", "payloads", "raw_text"): (1, "a log's lines, each parsed with `their_json`"),
        ("t3settings", "_raw_file", ".raw"): (1, "service.env, edited and written back as agentbox's file"),
        ("t3settings", "checked_id", "checked"): (1, "an instance id, only of T3's pattern"),
        ("t3settings", "dumps", "raw_data"): (1, "settings.json, written back as agentbox's file"),
        ("t3settings", "env_secret_path", ".raw"): (1, "a variable name, base64ed to a file name"),
        ("update", "parse_version", "raw_text"): (1, "searched for a version; only ASCII of its pattern comes out"),
        ("update", "peer_versions", "raw_text"): (1, "a key in the member's own config"),
        ("wsl", "judge_windows_program", "raw_text"): (1, "searched for /init's refusal and its errno"),
    }

    def test_every_raw_use_is_reviewed(self):
        found = _qualname_sites(crewbox_sources(), raw_use)
        changed = sorted(f"{m}.py {q}: {k} x{n}" for (m, q, k), n in found.items()
                         if self.REVIEWED.get((m, q, k), (None,))[0] != n)
        self.assertEqual(changed, [], "a raw use of agentbox's text: say here what it does with it")
        self.assertEqual(sorted(set(self.REVIEWED) - set(found)), [])  # no stale review


class RawUseSpellings(unittest.TestCase):
    """The review above finds a raw use however it is spelled."""

    def test_each_spelling_is_found(self):
        planted = {
            "a = t.raw": ".raw",
            "a = t._raw": "._raw",
            "a = '{0._raw}'.format(t)": "a format field",
            "a = '{v.raw}'.format(v=t)": "a format field",
            "a = '{0[raw]}'.format(t)": "a format field",
            "a = getattr(t, 'raw')": "the attribute by name",
            "a = getattr(t, '_raw')": "the attribute by name",
            "a = operator.attrgetter('_raw')(t)": "the attribute by name",
            "a = object.__getattribute__(t, '_raw')": "the attribute by name",
            "a = raw_text(t)": "raw_text",
        }
        for code, kind in planted.items():
            with self.subTest(code=code):
                found = _qualname_sites({"planted": f"def f(t):\n    {code}\n"}, raw_use)
                self.assertEqual(found, {("planted", "f", kind): 1})

    def test_crewbox_spells_none_but_the_reviewed_ones(self):
        found = _qualname_sites(crewbox_sources(), raw_use)
        self.assertEqual(sorted(k for k in found if k[2] not in (".raw", "raw_text", "raw_data", "checked")), [])


# A line cut before `render` saw it. `render` is the one place a line is laid out at the terminal's width
#; a call site that wraps, splits or slices a line of crewbox's and prints the pieces lays out a line of its
# own. agentbox's text keeps its tags in a piece (ui's `_own_or_orphans`), so a piece is still shown as
# agentbox's; this test keeps the call sites from doing it at all. Splitting at a line break stays allowed: agentbox's
# safe form never holds one (the safe form shows it as `\n`), so a whole line of crewbox's is never cut.
CUTS = {"split", "rsplit", "splitlines", "partition", "rpartition", "wrap", "fill", "shorten", "dedent", "indent"}
LINE_BREAK = "\n"
# Where a cut piece would reach the screen: every sink, and an error's text or a check row (`_emit` and `show_table`
# print them later).
CUT_SINKS = SINK_FUNCS | {"CrewboxError", "add", "amend"}


def cut(node) -> str | None:
    """A call that cuts text into pieces anywhere but at a line break, or a slice of text; None for anything else."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in CUTS:
        if dotted(node.func.value) == "textwrap":
            return f"textwrap.{node.func.attr}"
        if node.func.attr in ("split", "rsplit") and node.args and isinstance(node.args[0], ast.Constant) \
                and node.args[0].value == LINE_BREAK:
            return None
        if node.func.attr in ("wrap", "fill", "shorten", "dedent", "indent"):
            return None  # only textwrap's are cuts; a method of crewbox's own by that name isn't
        return f".{node.func.attr}()"
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
        return "a slice"
    return None


def _inside_sanitizer(arg, target) -> bool:
    """Whether `target` sits inside a call that wraps its result as agentbox's whole (`theirs(out.splitlines()[-1])`):
    a cut of agentbox's raw text before it is wrapped, not a cut of a line crewbox laid out."""
    for call in ast.walk(arg):
        if isinstance(call, ast.Call) and last_name(call.func) in SANITIZERS and call is not target and \
                any(n is target for a in call.args for n in ast.walk(a)):
            return True
    return False


def cut_lines(sources: dict[str, str]) -> list[tuple[str, str, str]]:
    """Each place a piece of a cut line reaches a sink of crewbox's (SINK_FUNCS), as (module, function, what): as a
    sink's argument, or as a name a `for` loop or comprehension takes from a cut and uses in a sink's argument."""
    found = []

    def sink_calls(nodes):
        for stmt in nodes:
            for call in ast.walk(stmt):
                if isinstance(call, ast.Call) and last_name(call.func) in CUT_SINKS:
                    yield call

    def visit(mod, node, qual):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                visit(mod, child, f"{qual}.{child.name}" if qual else child.name)
                continue
            where = qual or "<module>"
            loops = []
            if isinstance(child, ast.For):
                loops.append((child.target, child.iter, child.body))
            if isinstance(child, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
                loops += [(g.target, g.iter, [child]) for g in child.generators]
            for target, source, body in loops:
                how = cut(source)
                if not how:
                    continue
                names = {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}
                for call in sink_calls(body):
                    if any(isinstance(n, ast.Name) and n.id in names
                           for a in [*call.args, *(k.value for k in call.keywords)] for n in ast.walk(a)):
                        found.append((mod, where, f"a piece of {how} printed by {last_name(call.func)}"))
            if isinstance(child, ast.Call) and last_name(child.func) in CUT_SINKS:
                for arg in [*child.args, *(k.value for k in child.keywords)]:
                    for inner in ast.walk(arg):
                        how = cut(inner)
                        if how and not _inside_sanitizer(arg, inner):
                            found.append((mod, where, f"{how} printed by {last_name(child.func)}"))
            if isinstance(child, (ast.Import, ast.ImportFrom)):
                names = [a.name for a in child.names] + ([child.module] if isinstance(child, ast.ImportFrom) else [])
                if "textwrap" in names:
                    found.append((mod, where, "imports textwrap"))
            visit(mod, child, qual)

    for mod, text in sources.items():
        if mod not in NOT_SINK_MODULES:
            visit(mod, ast.parse(text), "")
    return found


class CutLines(unittest.TestCase):
    # Cuts that print only crewbox's own text, each with why: (module, function, what) -> why.
    HOST = ("a root-run system tool's error (%s) on crewbox's own arguments: the host's words, never agentbox's; "
            "cut at its end, before any mark")
    REVIEWED: dict[tuple[str, str, str], str] = {
        ("cli", "report_error", "a piece of a slice printed by _emit"):
            "the last six frames of a traceback (a list, not text): each crewbox's own file, line and function",
        ("check", "Check.check_instances", "a slice printed by add"):
            "the first five refused instance ids (a list), each shown as agentbox's",
        ("check", "Check.check_firewall", ".split() printed by add"):
            "`systemctl is-enabled` of crewbox's own units, the system manager's words (one a unit), as a list",
        ("check", "Check.check_firewall", "a slice printed by add"): "argv[1:], a list of crewbox's own arguments",
        ("check", "Check.check_wsl", ".split() printed by add"):
            "`systemctl is-enabled` of crewbox's own lock units, the system manager's words, as a list",
        ("check", "Check.check_limits", "a slice printed by add"):
            "the first four of the system manager's drop-in paths for agentbox's user manager (a list): root's folders",
        ("firewall", "setup", "a slice printed by CrewboxError"): HOST % "nft",
        ("hidepid", "setup", "a slice printed by CrewboxError"): HOST % "mount",
        ("hidepid", "setup_dbus_policy", "a slice printed by CrewboxError"): HOST % "systemctl reload dbus",
        ("hidepid", "ensure_group", "a slice printed by CrewboxError"): HOST % "groupadd, gpasswd",
        ("jobs", "setup", "a slice printed by CrewboxError"): HOST % "crontab -r",
        ("sshd", "setup", "a slice printed by CrewboxError"): HOST % "sshd -t",
        ("uninstall", "_step", "a slice printed by CrewboxError"): HOST % "loginctl, userdel, systemctl, nft, mount",
        ("wsl", "setup_lock", "a slice printed by CrewboxError"): HOST % "systemctl",
    }

    def test_no_line_is_cut_before_render(self):
        found = [f for f in cut_lines(crewbox_sources()) if f not in self.REVIEWED]
        self.assertEqual(found, [], "a line cut before `render` lays it out: give `say` the whole line "
                                    "(`ui.say_wrapped` wraps a paragraph), or review it here")
        self.assertEqual(sorted(set(self.REVIEWED) - set(cut_lines(crewbox_sources()))), [])  # no stale review

    def test_the_two_sites_a_review_found_are_caught(self):
        planted = {
            "login": "import textwrap\n"
                     "def wrap(text):\n"
                     "    for line in textwrap.wrap(text, width=92):\n"
                     "        say('        ' + line)\n",
            "elsewhere": "def show(text):\n"
                         "    for word in text.split(' '):\n"
                         "        note(word)\n"
                         "    say(text[:80])\n"
                         "    [warn(p) for p in text.partition(':')]\n",
        }
        found = cut_lines(planted)
        self.assertEqual([f for f in found if f[0] == "login"],
                         [("login", "<module>", "imports textwrap"),
                          ("login", "wrap", "a piece of textwrap.wrap printed by say")])
        self.assertEqual([f[2] for f in found if f[0] == "elsewhere"],
                         ["a piece of .split() printed by note", "a slice printed by say",
                          "a piece of .partition() printed by warn"])

    def test_an_errors_text_and_a_check_row_are_screens_too(self):
        found = cut_lines({"m": "def f(line, row):\n"
                                "    raise CrewboxError(line[:80])\n"
                                "def g(self, line):\n"
                                "    self.add('row', 'x', 'PASS', line.split(' ')[0])\n"})
        self.assertEqual(found, [("m", "f", "a slice printed by CrewboxError"), ("m", "g", ".split() printed by add")])

    def test_a_split_at_line_breaks_and_a_cut_of_raw_text_are_allowed(self):
        self.assertEqual(cut_lines({"m": "def f(t):\n"
                                         "    for line in t.split('\\n'):\n"
                                         "        say(line)\n"
                                         "    changed('done: ' + f'{theirs(t.splitlines()[-1])}')\n"}), [])


class TheirText(unittest.TestCase):
    # Parts of the trace's text that are safe, each with why: (module, function, expression).
    REVIEWED: dict[tuple[str, str, str], str] = {
        ("cli", "report_error", "frame.name"):
            "a function's name in crewbox's own code, from the traceback of an error crewbox didn't expect",
        ("cli", "report_error", "os.path.basename(frame.filename)"): "one of crewbox's own files, as above",
        ("cli", "report_error", "frame.lineno"): "a line number in crewbox's own code, as above",
    }

    def test_raw_text_reaches_the_member_only_wrapped(self):
        taint = Taint(Program(crewbox_sources()))
        problems, used = [], set()
        for mod, line, func, leaf in taint.problems():
            if (mod, func, leaf) in self.REVIEWED:
                used.add((mod, func, leaf))
            else:
                problems.append(f"{mod}.py:{line} in {func}: {leaf}")
        self.assertEqual(sorted(set(problems)), [], "\n".join(sorted(set(problems))))
        self.assertEqual(used, set(self.REVIEWED))  # no stale review

    # Each kind of site, and each way the text moves, planted once in a module of its own: the trace must flag it.
    PLANTS = {
        "a raw output, printed": "def f(agent):\n    out = agent.run(['x']).stdout.raw\n    say(out)\n",
        "raw_text, in an error": "def f(agent):\n    r = agent.t3('x')\n    raise CrewboxError(f'failed: {raw_text(r.stdout)}')\n",
        "raw_data, in a warning": "def f(agent):\n    data = raw_data(agent.python('x', []))\n    warn(data.get('d'))\n",
        "a raw file, printed": "def f(agent):\n    print(raw_text(agent.read_file('/home/agentbox/x')))\n",
        "a raw path, in a table": "def f(agent):\n    found = agent.stat('a')\n    show_table(['p'], [[p.raw] for p in found])\n",
        "a network answer": "import urllib.request\ndef f():\n    with urllib.request.urlopen('https://x') as r:\n"
                            "        note(r.read())\n",
        "a process crewbox starts": "import subprocess\ndef f():\n    p = subprocess.Popen(['x'])\n"
                                    "    say(p.stdout.read())\n",
        "a caught exception": "def f():\n    try:\n        g()\n    except OSError as exc:\n        warn(f'{exc}')\n",
        "through a return value": "def get(agent):\n    return agent.run(['x']).stdout.raw\ndef f(agent):\n    say(get(agent))\n",
        "through a parameter": "def show(text):\n    say(text)\ndef f(agent):\n    show(raw_text(agent.t3('x').stdout))\n",
        "through an attribute": "class C:\n    def load(self, agent):\n        self.v = raw_text(agent.read_file('x'))\n"
                                "    def show(self):\n        say(self.v)\n",
        "through a loop and a list": "def f(agent):\n    rows = []\n    for line in raw_text(agent.run(['x']).stdout).split():\n"
                                     "        rows.append(line)\n    print(' '.join(rows))\n",
        "through a comprehension": "def f(agent):\n    say(', '.join(x.raw for x in agent.stat('a')))\n",
        "through a nested function": "def f(agent):\n    text = agent.t3('x').stdout.raw\n    def g():\n"
                                     "        say(text)\n    g()\n",
        "a check row's detail": "class Check:\n    def add(self, check, target, result, detail):\n        pass\n"
                                "    def f(self, agent):\n        self.add('r', 't', 'FAIL', agent.run(['x']).stdout.raw)\n",
        "a check row's target": "class Check:\n    def add(self, check, target, result, detail):\n        pass\n"
                                "    def f(self, agent):\n        self.add('r', raw_text(agent.run(['x']).stdout), 'FAIL', 'd')\n",
        "a line written to the terminal": "import sys\ndef f(agent):\n    sys.stdout.write(agent.run(['x']).stdout.raw)\n",
        "a question": "def f(agent):\n    confirm(f'use {raw_text(agent.read_file(1))}?', False)\n",
        "another error's message": "def f(agent):\n    raise ValueError(agent.t3('x').stdout.raw)\n",
        "a method's sink": "def f(agent, gate):\n    gate._say(agent.t3('x').stdout.raw)\n",
        # Raw text that matched a shape is still agentbox's, never crewbox's own words.
        "raw text through a shape check": "def f(agent):\n    say(f'id {checked(raw_text(agent.t3(1).stdout), ID)}')\n",
    }
    # And what stops it: the trace must flag none of these.
    CLEAN = {
        "a Theirs, printed": "def f(agent):\n    say(agent.run(['x']).stdout)\n",
        "a Theirs in a sentence": "def f(agent):\n    warn(f'bad {agent.read_file(1)}')\n",
        "raw text through theirs": "def f(agent):\n    say(theirs(agent.run(['x']).stdout.raw))\n",
        "raw text through shown, in a sentence": "def f(agent):\n    warn(f'bad {shown(raw_text(agent.read_file(1)))}')\n",
        "a Theirs shape checked (a Checked)": "def f(agent):\n    say(f'id {checked(agent.t3(1).stdout, ID)}')\n",
        "a count": "def f(agent):\n    say(f'{len(agent.run([1]).stdout.raw)} lines')\n",
        "a comparison": "def f(agent):\n    if raw_text(agent.t3(1).stdout) == 'ok':\n        say('it said ok')\n",
        "a quoted command": "def f(agent):\n    say(f'`rm {shell_arg(raw_text(agent.read_file(1)))}`')\n",
        "a mapping's key": "def f(agent):\n    data = {'a': 'b'}\n    say(data.get(raw_text(agent.t3('x').stdout)))\n",
        "a CrewboxError caught": "def f():\n    try:\n        g()\n    except CrewboxError as exc:\n        warn(f'{exc}')\n",
        "a program's argument": "def f(agent, v):\n    cmd = [_arg(v)]\n    say(f'ran {len(cmd)}')\n",
    }

    def test_the_trace_sees_each_kind(self):
        for name, text in self.PLANTS.items():
            module = "check" if "class Check" in text else "plant"
            found = Taint(Program({module: text})).problems()
            self.assertTrue(found, f"the trace misses {name}")
        for name, text in self.CLEAN.items():
            found = Taint(Program({"plant": text})).problems()
            self.assertEqual(found, [], f"the trace flags {name}")

    def test_a_planted_leak_in_crewbox_itself_is_caught(self):
        # Reintroduce an old bug at its site: a helper's stderr in a check row, raw.
        sources = crewbox_sources()
        site = "theirs(last[0])}\"\n        return self._process_probe"
        self.assertIn(site, sources["check"])
        sources["check"] = sources["check"].replace(site, "last[0].raw}\"\n        return self._process_probe", 1)
        found = [p for p in Taint(Program(sources)).problems() if p[0] == "check"]
        self.assertTrue(found)


class Boundaries(unittest.TestCase):
    """The rule, run: each way agentbox's text enters crewbox gives a Theirs. The test account plays agentbox in a private
    scratch home, with `Agentbox.argv` running each program directly (tests/test_hostile_output.py)."""

    def setUp(self):
        from crewbox.agentbox import Agentbox
        from tests.test_hostile_output import direct_argv
        self.tmp = tempfile.mkdtemp(prefix="crewbox-test-")
        self.addCleanup(shutil.rmtree, self.tmp)
        home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(home, ".local", "bin"), 0o700)
        patcher = mock.patch.object(Agentbox, "argv", direct_argv)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.agent = Agentbox(user="tester", uid=os.geteuid(), gid=os.getegid(), home=home)
        with open(os.path.join(home, ".local", "bin", "t3"), "w") as f:
            f.write("#!/bin/sh\necho 'out \u3000`x`'\necho 'err' >&2\n")
        os.chmod(os.path.join(home, ".local", "bin", "t3"), 0o755)

    def theirs(self, value):
        from crewbox.ui import Theirs
        self.assertIsInstance(value, Theirs, repr(type(value)))
        return value

    @unittest.skipUnless(os.path.exists("/usr/bin/env") and os.path.exists("/usr/bin/python3"), "needs env, python3")
    def test_runs_give_their_output_as_theirs(self):
        result = self.agent.t3("x", timeout=30)
        self.assertEqual(self.theirs(result.stdout), "out \u3000`x`\n")
        self.theirs(result.stderr)
        self.theirs(self.agent.run(["t3"], timeout=30).stdout)
        self.theirs(self.agent.python("import sys; print(sys.argv[1])", ["hi"], timeout=30).stdout)
        path = self.agent.path_in_home("f")
        self.agent.write_file(path, "a\u3000b", mode=0o600)
        self.theirs(self.agent.read_file(path))
        found = self.agent.stat(path)
        self.assertTrue(all(isinstance(k, str) or self.theirs(k) for k in found))
        self.assertIsInstance(found[path], dict)

    def test_json_from_agentbox_is_theirs_throughout(self):
        from crewbox.ui import their_json
        data = their_json(json.dumps({"a": ["b", {"c": "d"}], "n": 1}))
        key = next(iter(data))
        self.theirs(key)
        self.theirs(data["a"][0])
        self.theirs(data["a"][1]["c"])
        self.assertEqual(data["n"], 1)

    def test_settings_and_processes_are_theirs(self):
        from crewbox import hostinfo, t3settings
        settings = {"providerInstances": {"codex_x": {"driver": "codex", "displayName": "X",
                                                      "config": {"homePath": "/home/agentbox/.codex-x"}}}}
        with mock.patch.object(self.agent, "read_file", return_value=self.theirs_text(json.dumps(settings))):
            loaded = t3settings.load(self.agent)
        instance = [i for i in t3settings.list_instances(loaded, "/home/agentbox") if i.id == "codex_x"][0]
        self.theirs(instance.home)
        self.theirs(instance.display_name)
        process = hostinfo.parse_status(1, "Name:\tevil`x`\nUid:\t1 1 1 1\nGid:\t1 1 1 1\n")
        self.theirs(process.name)
        listener = hostinfo.parse_ss('LISTEN 0 4096 127.0.0.1:9 0.0.0.0:* users:(("evil`x`",pid=1,fd=3))')[0]
        self.theirs(listener.process)

    def theirs_text(self, text):
        from crewbox.ui import Theirs
        return Theirs(text)

    def test_another_t3s_answer_is_theirs(self):
        from crewbox import connect
        answer = mock.MagicMock()
        answer.__enter__.return_value.read.return_value = json.dumps(
            {"environmentId": "abc-123", "label": "evil`x`", "serverVersion": "0.1.15"}).encode()
        with mock.patch.object(connect._OPENER, "open", return_value=answer):
            found = connect.environment("https://x.example")
        self.theirs(found["label"])
        self.assertEqual(found["environmentId"], "abc-123")  # checked to T3's id shape
        self.assertNotIsInstance(found["environmentId"], type(found["label"]))
        from crewbox.ui import Checked
        self.assertIsInstance(found["environmentId"], Checked)  # Still agentbox's (another T3's) when shown
