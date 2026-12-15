"""Read T3's per-thread provider event logs.

T3 writes one log per thread at `~/.t3/userdata/logs/provider/events.<segment>.log`
(`apps/server/src/provider/EventNdjsonLogger.ts`). Each line is
`[<iso time>] <STREAM>: <json>`; the provider's own frames are under
`event.payload`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex

from .ui import Theirs, is_text, joined, plain, raw_text, shown, their_json, theirs

_SEGMENT_MAX = 80  # ATTACHMENT_ID_THREAD_SEGMENT_MAX_CHARS
_LINE = re.compile(r"^\[[^\]]*\]\s+([A-Z]+):\s(.*)$")


def thread_log_segment(thread_id: str) -> str:
    """T3's resolveThreadSegment: the file-name part for a thread id."""
    segment = thread_id.strip().lower()
    segment = re.sub(r"[^a-z0-9_-]+", "-", segment)
    segment = re.sub(r"-+", "-", segment)
    segment = re.sub(r"^[-_]+|[-_]+$", "", segment)
    segment = segment[:_SEGMENT_MAX]
    segment = re.sub(r"[-_]+$", "", segment)
    if not segment:
        return "_global"
    if segment == "pending":
        segment = "_pending"
    if len(thread_id) <= _SEGMENT_MAX:
        return segment
    digest = hashlib.sha256(thread_id.encode()).hexdigest()[:16]
    return f"{segment}-{digest}"


def thread_log_path(agent_home: str, thread_id: str) -> str:
    return os.path.join(agent_home, ".t3", "userdata", "logs", "provider",
                        f"events.{thread_log_segment(thread_id)}.log")


def payloads(text) -> list[dict]:
    """The provider frames (`event.payload`) in a log, oldest first. The log is agentbox's to write: every string in
    a frame is a Theirs."""
    found = []
    for line in (raw_text(text) or "").splitlines():  # Raw only to parse it
        match = _LINE.match(line)
        if not match:
            continue
        try:
            record = their_json(match.group(2))
        except ValueError:
            continue
        event = record.get("event") if isinstance(record, dict) else None
        payload = event.get("payload") if isinstance(event, dict) else None
        if isinstance(payload, dict):
            found.append(payload)
    return found


def claude_mcp_servers(frames: list[dict]) -> list[tuple[str, str]] | None:
    """(name, status) of every server in the thread's system/init frames; None if no init frame."""
    servers: list[tuple[str, str]] = []
    seen_init = False
    for frame in frames:
        if frame.get("type") == "system" and frame.get("subtype") == "init":
            seen_init = True
            for server in frame.get("mcp_servers") or []:
                if isinstance(server, dict) and is_text(server.get("name")):
                    # A thread's log is agentbox's to write: each name shown on one line.
                    servers.append((shown(server["name"]), shown(server.get("status", ""))))
    return servers if seen_init else None


def codex_mcp_servers(frames: list[dict]) -> list[str] | None:
    """Servers named in the thread's mcpServer/startupStatus/updated events; None if there are none."""
    names: list[str] = []
    for frame in frames:
        if frame.get("method") == "mcpServer/startupStatus/updated":
            name = (frame.get("params") or {}).get("name")
            if is_text(name) and shown(name) not in names:
                names.append(shown(name))  # agentbox's log: shown on one line
    return names or None


def claude_bash_calls(frames: list[dict]) -> list[dict]:
    """Every Bash tool call in a Claude thread: {command, output, is_error}."""
    calls: dict[str, dict] = {}
    order: list[str] = []
    for frame in frames:
        message = frame.get("message") if isinstance(frame.get("message"), dict) else {}
        content = message.get("content")
        if not isinstance(content, list):
            continue
        for block in content:
            if not isinstance(block, dict):
                continue
            if frame.get("type") == "assistant" and block.get("type") == "tool_use":
                calls[block.get("id")] = {
                    "tool": block.get("name"),
                    "command": (block.get("input") or {}).get("command"),
                    "output": None,
                    "is_error": None,
                }
                order.append(block.get("id"))
            elif frame.get("type") == "user" and block.get("type") == "tool_result":
                call = calls.get(block.get("tool_use_id"))
                if call is None:
                    continue
                result = block.get("content")
                if isinstance(result, list):
                    result = joined("\n", (part.get("text", "") for part in result if isinstance(part, dict)))
                call["output"] = result if is_text(result) else ""
                call["is_error"] = bool(block.get("is_error"))
    return [calls[i] for i in order]


def claude_turn_finished(frames: list[dict]) -> bool:
    return any(frame.get("type") == "result" for frame in frames)


def _claude_text(message: dict):
    content = message.get("content") if isinstance(message, dict) else None
    if is_text(content):
        return Theirs(content)
    if not isinstance(content, list):
        return Theirs("")
    return joined(" ", (b.get("text") or "" for b in content if isinstance(b, dict) and b.get("type") == "text"))


def _short(text, limit: int = 200) -> Theirs:
    """A message from a thread's log, which agents can write: anything token-shaped hidden, then shown on one line
    and cut."""
    raw = text.raw if isinstance(text, Theirs) else plain(str(text))
    return theirs(_TOKENISH.sub("[...]", " ".join(raw.split())), cap=limit)


def claude_turn_outcome(frames: list[dict]) -> tuple[bool, str]:
    """(the model replied, how the turn ended), from a Claude thread's frames.

    A reply is a `result` frame with subtype `success` and `is_error` false, after an
    assistant message with text from a real model and no `error`. Claude Code reports a
    failed request as an assistant message from the model `<synthetic>`, often with an
    `error` such as `authentication_failed`, then a result (T3's ClaudeAdapterV2.ts), and
    its MCP servers start before any request, so the server list alone passed a token the
    API refused with a 401.
    """
    results = [f for f in frames if f.get("type") == "result"]
    if not results:
        return False, "the turn never finished"
    result = results[-1]
    errors, replies, statuses = [], 0, []
    for frame in frames:
        kind = frame.get("type")
        if kind == "system" and frame.get("subtype") == "api_retry":
            status = frame.get("error_status")
            if isinstance(status, int) and status not in statuses:
                statuses.append(status)
            if is_text(frame.get("error")) and frame["error"] not in errors:
                errors.append(frame["error"])
        if kind != "assistant" or frame.get("parent_tool_use_id"):
            continue
        message = frame.get("message") if isinstance(frame.get("message"), dict) else {}
        text = _claude_text(message).strip()
        error = frame.get("error")
        if is_text(error) and error:
            errors.append(error + ": " + text if text else error)
        elif message.get("model") == "<synthetic>" or frame.get("isApiErrorMessage"):
            errors.append(text or "a reply Claude Code made up itself (<synthetic>), not the model's")
        elif text:
            replies += 1
    status = result.get("api_error_status")
    if isinstance(status, int) and status not in statuses:
        statuses.append(status)
    http = shown(f"HTTP {', '.join(str(s) for s in statuses)}: ") if statuses else ""
    said = result.get("result") if is_text(result.get("result")) else ""
    if result.get("is_error") is not False or result.get("subtype") != "success":
        why = _short(errors[-1] if errors else said) or f"subtype {_short(result.get('subtype'))}"
        return False, f"the turn ended with an error: {http}{why}; no reply from the model"
    if errors:
        return False, f"the turn ended with an error: {http}{_short(errors[-1])}; no reply from the model"
    if not replies:
        return False, "the turn ended with no reply from the model"
    return True, "the model replied"


def codex_turn_finished(frames: list[dict]) -> bool:
    return any(frame.get("method") == "turn/completed" for frame in frames)


_TOKENISH = re.compile(r"[A-Za-z0-9_\-.~+/=]{32,}")


def _error_text(error) -> str:
    """An error's message and HTTP status, cut short, with anything token-shaped hidden."""
    if not isinstance(error, dict):
        return ""
    message = error.get("message") if is_text(error.get("message")) else ""
    info = error.get("codexErrorInfo") if isinstance(error.get("codexErrorInfo"), dict) else {}
    status = next((v.get("httpStatusCode") for v in info.values() if isinstance(v, dict)
                   and isinstance(v.get("httpStatusCode"), int)), None)
    message = _short(message)
    if status is not None and str(status) not in message:
        message = f"HTTP {status}: {message}" if message else f"HTTP {status}"
    return message


def codex_turn_outcome(frames: list[dict]) -> tuple[bool, str]:
    """(the model replied, how the turn ended), from a Codex thread's frames.

    A reply is a `turn/completed` whose turn has status `completed`, with an
    `agentMessage` item that has text, and no error that Codex gave up on. MCP servers
    start before any model call, so a thread whose sign-in OpenAI refuses still logs
    them: only the reply shows a model call succeeded.
    """
    completed = [f for f in frames if f.get("method") == "turn/completed"]
    if not completed:
        return False, "the turn never completed"
    turn = (completed[-1].get("params") or {}).get("turn")
    turn = turn if isinstance(turn, dict) else {}
    status = _short(turn.get("status"), 40) if is_text(turn.get("status")) else "unknown"

    final = [(f.get("params") or {}).get("error") for f in frames if f.get("method") == "error"
             and not (f.get("params") or {}).get("willRetry")]
    error = shown(_error_text(turn.get("error")) or next((_error_text(e) for e in reversed(final) if _error_text(e)),
                                                         ""))

    replies = 0
    for frame in frames:
        item = (frame.get("params") or {}).get("item") if frame.get("method") == "item/completed" else None
        text = item.get("text") if isinstance(item, dict) and item.get("type") == "agentMessage" else None
        if is_text(text) and text.strip():
            replies += 1
    if status != "completed":
        return False, f"the turn {status}" + (f": {error}" if error else "") + "; no reply from the model"
    if error:
        return False, f"the turn completed with an error: {error}"
    if not replies:
        return False, "the turn completed with no reply from the model"
    return True, "the model replied"


_SHELL_WRAPPER = re.compile(r"^\S*/?(?:ba|z|da)?sh\s+-l?c\s+")


def _unwrap_shell(command):
    """`/bin/bash -lc 'ls /home'` -> `ls /home`: Codex runs each command through a login shell. The command is the
    model's, agentbox's (a Theirs): its raw text only to split it."""
    raw = raw_text(command)
    if not _SHELL_WRAPPER.match(raw):
        return command
    try:
        parts = shlex.split(raw)
    except ValueError:
        return command
    if len(parts) == 3 and parts[1] in ("-c", "-lc"):
        return Theirs(parts[2])
    return command


def codex_command_calls(frames: list[dict]) -> list[dict]:
    """Every finished command in a Codex thread: {command, output, exit_code}.

    Codex reports each as an `item/completed` notification whose item has
    `type: commandExecution`, the command as run (wrapped in a shell),
    `aggregatedOutput` and `exitCode` (T3's codex app-server schema).
    """
    calls = []
    for frame in frames:
        if frame.get("method") != "item/completed":
            continue
        item = (frame.get("params") or {}).get("item")
        if not isinstance(item, dict) or item.get("type") != "commandExecution":
            continue
        command = item.get("command") if is_text(item.get("command")) else ""
        actions = [a.get("command") for a in item.get("commandActions") or []
                   if isinstance(a, dict) and is_text(a.get("command"))]
        output = item.get("aggregatedOutput")
        calls.append({
            "command": _unwrap_shell(command),
            "actions": actions,
            "output": output if is_text(output) else None,
            "exit_code": item.get("exitCode"),
        })
    return calls
