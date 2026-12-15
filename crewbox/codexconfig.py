"""Edit a Codex home's config.toml: `[features] apps = false`, and the API-key provider.

Python 3.10 has no TOML parser in the standard library, so this is a small,
line-based editor for the few keys crewbox owns. Anything it cannot edit safely
is reported, not guessed at.

Codex 0.175.0's app-server, which T3 runs, never reads an API key from its
environment for the built-in OpenAI provider (`AuthManager::shared_from_config(
&config, false)`, `app-server/src/lib.rs:613`); it reads only `auth.json`. A key
kept in T3's secret store reaches Codex as the variable OPENAI_API_KEY, so the
instance's config.toml chooses a provider of crewbox's that reads it there: a
"custom model provider" with `env_key`, which OpenAI documents for Codex
(learn.chatgpt.com/docs/auth, "Alternative model providers"). It sends the same
requests to api.openai.com that an API-key sign-in does.
"""

from __future__ import annotations

import json
import re

_HEADER = re.compile(r"^\s*\[\s*([^\[\]]+?)\s*\]\s*(#.*)?$")
_ARRAY_HEADER = re.compile(r"^\s*\[\[")
_KEY = re.compile(r"""^\s*(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_.-]+))\s*=\s*(.*)$""")


class UnsupportedConfig(Exception):
    """config.toml sets features in a form crewbox does not rewrite."""


def _table_name(raw: str) -> str:
    return ".".join(part.strip().strip('"').strip("'") for part in raw.split("."))


def _scan(text: str):
    """Yield (index, table, key, value) for each key line outside multi-line strings."""
    table = ""
    in_multiline: str | None = None
    for index, line in enumerate(text.split("\n")):
        if in_multiline:
            if line.count(in_multiline) % 2 == 1:
                in_multiline = None
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _ARRAY_HEADER.match(line):
            table = "[[array]]"
            yield index, table, None, None
            continue
        header = _HEADER.match(line)
        if header:
            table = _table_name(header.group(1))
            yield index, table, None, None
            continue
        key = _KEY.match(line)
        if key:
            name = key.group(1) or key.group(2) or key.group(3)
            value = key.group(4)
            for quote in ('"""', "'''"):
                if value.startswith(quote) and value.count(quote) == 1:
                    in_multiline = quote
            yield index, table, name, value


def _value_is_false(value: str) -> bool:
    return value.split("#", 1)[0].strip() == "false"


def apps_setting(text: str) -> bool | None:
    """The value of features.apps: True, False, or None when not set."""
    for _, table, key, value in _scan(text):
        if key is None:
            continue
        if (table == "features" and key == "apps") or (table == "" and key == "features.apps"):
            return not _value_is_false(value)
        if table == "" and key == "features" and value.strip().startswith("{"):
            raise UnsupportedConfig("features is an inline table")
    return None


def set_apps_false(text: str) -> tuple[str, bool]:
    """Return (new text, changed). Keeps every other line as it was."""
    lines = text.split("\n")
    features_header: int | None = None
    for index, table, key, value in _scan(text):
        if key is None:
            if table == "features" and features_header is None:
                features_header = index
            continue
        if table == "" and key == "features" and value.strip().startswith("{"):
            raise UnsupportedConfig("features is an inline table; set apps = false in it by hand")
        if (table == "features" and key == "apps") or (table == "" and key == "features.apps"):
            if _value_is_false(value):
                return text, False
            indent = re.match(r"^\s*", lines[index]).group(0)
            name = "apps" if table == "features" else "features.apps"
            lines[index] = f"{indent}{name} = false"
            return "\n".join(lines), True
    if features_header is not None:
        lines.insert(features_header + 1, "apps = false")
        return "\n".join(lines), True
    body = text
    if body and not body.endswith("\n"):
        body += "\n"
    if body.strip():
        body += "\n"
    return body + "[features]\napps = false\n", True


# --- the API-key provider -----------------------------------------------------

PROVIDER_ID = "crewbox_openai"
KEY_VARIABLE = "OPENAI_API_KEY"
PROVIDER_TABLE = f"model_providers.{PROVIDER_ID}"
PROVIDER_KEYS = (
    ("name", '"OpenAI API key (crewbox)"'),
    ("base_url", '"https://api.openai.com/v1"'),
    ("env_key", f'"{KEY_VARIABLE}"'),
    ("wire_api", '"responses"'),
    ("requires_openai_auth", "false"),  # true would make Codex ignore env_key
)


def _plain(value: str) -> str:
    """A one-line TOML value without its comment or quotes."""
    text = value.split("#", 1)[0].strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _one_line(value: str) -> bool:
    """Whether a value ends on its own line (not a multi-line string, array or table)."""
    text = value.split("#", 1)[0].strip() if not value.lstrip().startswith(('"', "'")) else value.strip()
    if text.startswith(('"""', "'''")):
        return False
    for opening, closing in (("[", "]"), ("{", "}")):
        if text.startswith(opening) and text.count(opening) != text.count(closing):
            return False
    return True


def provider_setting(text: str) -> str | None:
    """The top-level `model_provider`, or None when not set."""
    for _, table, key, value in _scan(text):
        if table == "" and key == "model_provider":
            return _plain(value)
    return None


def uses_key_provider(text: str) -> bool:
    """Whether config.toml routes Codex to crewbox's provider, with crewbox's values in it."""
    if provider_setting(text) != PROVIDER_ID:
        return False
    found = {key: value.split("#", 1)[0].strip() for _, table, key, value in _scan(text)
             if key is not None and table == PROVIDER_TABLE}
    return all(found.get(key) == value for key, value in PROVIDER_KEYS)


def remove_tables(text: str, names) -> str:
    """The text without crewbox's tables in `names` (header and key lines); every other line is kept.

    After a switch between a key and a plan token, the other provider's table
    stayed in config.toml, unused. A blank line left in front of a removed table goes too.
    """
    names = set(names)
    drop = set()
    for index, table, key, value in _scan(text):
        if table in names:
            if key is not None and not _one_line(value):
                raise UnsupportedConfig(f"[{table}] has a value over several lines; remove the table and run this "
                                        "again")
            drop.add(index)
    if not drop:
        return text
    lines = text.split("\n")
    kept: list[str] = []
    for index, line in enumerate(lines):
        if index in drop:
            if kept and kept[-1].strip() == "" and (index - 1) not in drop:
                kept.pop()
            continue
        kept.append(line)
    new = "\n".join(kept)
    return new if new.endswith("\n") or not text.endswith("\n") else new + "\n"


def set_key_provider(text: str) -> tuple[str, bool]:
    """Route Codex to crewbox's API-key provider. Returns (new text, changed); every other line is kept.

    Sets `model_provider = "crewbox_openai"` at the top level (before the first
    table) and writes crewbox's `[model_providers.crewbox_openai]` table, replacing
    the keys of one already there, and takes crewbox's plan-provider tables out. A
    provider chosen or defined in a form this editor can't rewrite (inline tables,
    dotted keys) is refused.
    """
    original = text
    text = remove_tables(text, (PLAN_TABLE, PLAN_AUTH_TABLE))
    lines = text.split("\n")
    first_header = None
    provider_line = None
    table_header = None
    table_keys: list[int] = []
    for index, table, key, value in _scan(text):
        if key is None:
            if first_header is None:
                first_header = index
            if table == PROVIDER_TABLE and table_header is None:
                table_header = index
            continue
        if table == "" and key == "model_provider":
            if not _one_line(value):
                raise UnsupportedConfig("model_provider is set over several lines; set it by hand")
            provider_line = index
        elif table == "" and (key == "model_providers" or key.startswith("model_providers.")):
            raise UnsupportedConfig("model_providers is set with an inline table or dotted keys; "
                                    f"remove that and run this again, or add [{PROVIDER_TABLE}] by hand")
        elif table == "model_providers" and key == PROVIDER_ID:
            raise UnsupportedConfig(f"{PROVIDER_ID} is an inline table under [model_providers]; remove it")
        elif table == PROVIDER_TABLE:
            if not _one_line(value):
                raise UnsupportedConfig(f"[{PROVIDER_TABLE}] has a value over several lines; remove the table "
                                        "and run this again")
            table_keys.append(index)
    if uses_key_provider(text) and len(table_keys) == len(PROVIDER_KEYS):
        return text, text != original
    wanted = [f"{key} = {value}" for key, value in PROVIDER_KEYS]
    # Every change below the first header leaves the lines above it where they were.
    if table_header is not None:
        for index in reversed(table_keys):
            del lines[index]
        lines[table_header + 1:table_header + 1] = wanted
    else:
        while lines and lines[-1] == "":
            lines.pop()
        if any(line.strip() for line in lines):
            lines.append("")
        lines.extend([f"[{PROVIDER_TABLE}]", *wanted, ""])
    setting = f'model_provider = "{PROVIDER_ID}"'
    if provider_line is not None:
        lines[provider_line] = setting
    elif first_header is not None:
        lines[first_header:first_header] = [setting, ""]  # top-level keys go before the first table
    else:
        lines.insert(0, setting)
    new = "\n".join(lines)
    if not new.endswith("\n"):
        new += "\n"
    return new, new != original


# --- the ChatGPT plan-token provider -------------------------------------------
#
# Codex 0.175.0 can take a provider's bearer token from a command
# (`[model_providers.<id>.auth]`, `protocol/src/config_types.rs:577-604`): it reruns the
# command after `refresh_interval_ms` and after a 401, and keeps the process running, so a
# renewed token reaches a running thread with no restart. `auth` can't be
# combined with `env_key` or `requires_openai_auth = true` (`model-provider-info/src/lib.rs:
# 431-458`). The guide asks for `supports_websockets = false`. These are the
# values measured, with crewbox's helper as the command.

PLAN_PROVIDER_ID = "crewbox_chatgpt_plan"
PLAN_TABLE = f"model_providers.{PLAN_PROVIDER_ID}"
PLAN_AUTH_TABLE = f"{PLAN_TABLE}.auth"
PLAN_TIMEOUT_MS = 60000  # the helper waits up to 40 s for another renewal's lock
PLAN_REFRESH_INTERVAL_MS = 60000  # Codex asks the helper at least once a minute while it works


def toml_string(text: str) -> str:
    """A TOML basic string (JSON's escapes, ASCII only, are valid TOML)."""
    return json.dumps(text, ensure_ascii=True)


def plan_tables(command: str, args: list[str], cwd: str) -> list[tuple[str, tuple[tuple[str, str], ...]]]:
    return [
        (PLAN_TABLE, (
            ("name", '"ChatGPT plan (crewbox)"'),
            ("base_url", '"https://api.openai.com/v1"'),
            ("wire_api", '"responses"'),
            ("requires_openai_auth", "false"),
            ("supports_websockets", "false"),
        )),
        (PLAN_AUTH_TABLE, (
            ("command", toml_string(command)),
            ("args", "[" + ", ".join(toml_string(a) for a in args) + "]"),
            ("cwd", toml_string(cwd)),
            ("timeout_ms", str(PLAN_TIMEOUT_MS)),
            ("refresh_interval_ms", str(PLAN_REFRESH_INTERVAL_MS)),
        )),
    ]


def _refuse_forms(text: str, provider_id: str) -> None:
    """Refuse provider settings this line editor can't rewrite safely."""
    for _, table, key, value in _scan(text):
        if key is None:
            continue
        if table == "" and key == "model_provider" and not _one_line(value):
            raise UnsupportedConfig("model_provider is set over several lines; set it by hand")
        if table == "" and (key == "model_providers" or key.startswith("model_providers.")):
            raise UnsupportedConfig("model_providers is set with an inline table or dotted keys; "
                                    f"remove that and run this again, or add [model_providers.{provider_id}] by hand")
        if table == "model_providers" and key == provider_id:
            raise UnsupportedConfig(f"{provider_id} is an inline table under [model_providers]; remove it")


def _table_values(text: str, name: str) -> dict[str, str] | None:
    """A table's keys and one-line values (comment cut), or None if it isn't there."""
    found, present = {}, False
    for _, table, key, value in _scan(text):
        if table != name:
            continue
        present = True
        if key is not None:
            found[key] = value.split("#", 1)[0].strip()
    return found if present else None


def uses_plan_provider(text: str, command: str, args: list[str], cwd: str) -> bool:
    """Whether config.toml routes Codex to crewbox's plan provider, with exactly crewbox's values."""
    if provider_setting(text) != PLAN_PROVIDER_ID:
        return False
    return all(_table_values(text, name) == dict(keys) for name, keys in plan_tables(command, args, cwd))


def set_plan_provider(text: str, command: str, args: list[str], cwd: str) -> tuple[str, bool]:
    """Route Codex to crewbox's plan provider. Returns (new text, changed); every other line is kept.

    crewbox's two tables are taken out wherever they are and written again at the end,
    `model_provider` is set at the top level (before the first table), and crewbox's
    API-key provider table is taken out.
    """
    _refuse_forms(text, PLAN_PROVIDER_ID)
    original = text
    text = remove_tables(text, (PROVIDER_TABLE,))
    if uses_plan_provider(text, command, args, cwd):
        return text, text != original
    tables = plan_tables(command, args, cwd)
    names = {name for name, _ in tables}
    lines = text.split("\n")
    drop = set()
    for index, table, key, value in _scan(text):
        if table in names:
            if key is not None and not _one_line(value):
                raise UnsupportedConfig(f"[{table}] has a value over several lines; remove the table and run this "
                                        "again")
            drop.add(index)
    lines = [line for index, line in enumerate(lines) if index not in drop]
    # The top-level setting, in the text without crewbox's tables.
    provider_line = first_header = None
    for index, table, key, _ in _scan("\n".join(lines)):
        if key is None:
            first_header = index if first_header is None else first_header
        elif table == "" and key == "model_provider":
            provider_line = index
    setting = f'model_provider = "{PLAN_PROVIDER_ID}"'
    if provider_line is not None:
        lines[provider_line] = setting
    elif first_header is not None:
        lines[first_header:first_header] = [setting, ""]
    else:
        lines.insert(0, setting)
    while lines and lines[-1].strip() == "":
        lines.pop()
    for name, keys in tables:
        lines.extend(["", f"[{name}]", *[f"{key} = {value}" for key, value in keys]])
    new = "\n".join(lines) + "\n"
    return new, new != original
