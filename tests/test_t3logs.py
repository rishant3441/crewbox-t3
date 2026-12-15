import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import json
import unittest

from crewbox import t3logs
from crewbox.ui import plain


def line(payload, stream="NTIVE"):
    record = {"provider": "claudeAgent", "kind": "protocol",
              "event": {"direction": "incoming", "stage": "decoded", "payload": payload}}
    return f"[2026-12-10T03:52:54.853Z] {stream}: {json.dumps(record)}"


# The shape of a Claude thread that ran `whoami`, as T3 0.1.15 logged it on a test server.
CLAUDE_LOG = "\n".join([
    line({"type": "query.open"}),
    line({"type": "system", "subtype": "init", "mcp_servers": [{"name": "t3-code", "status": "connected"}]}),
    line({"type": "assistant", "message": {"content": [
        {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {"command": "whoami", "description": "x"}}]}}),
    line({"type": "user", "message": {"role": "user", "content": [
        {"tool_use_id": "toolu_1", "type": "tool_result", "content": "agentbox", "is_error": False}]}}),
    "not a log line",
    "[2026-12-10T03:52:55.000Z] NTIVE: {broken json",
    line({"type": "result", "subtype": "success"}),
])


class Segments(unittest.TestCase):
    def test_mcp_thread_ids(self):
        self.assertEqual(t3logs.thread_log_segment("mcp:5a7c1e3b-9d2f-4b8a-a6c4-0e3f7b1d9c25"),
                         "mcp-5a7c1e3b-9d2f-4b8a-a6c4-0e3f7b1d9c25")

    def test_special_cases(self):
        self.assertEqual(t3logs.thread_log_segment("  "), "_global")
        self.assertEqual(t3logs.thread_log_segment("pending"), "_pending")
        self.assertEqual(t3logs.thread_log_segment("A__B--C!!"), "a__b-c")

    def test_long_ids_get_a_hash(self):
        raw = "launch:" + "f" * 90
        segment = t3logs.thread_log_segment(raw)
        self.assertEqual(len(segment), 80 + 1 + 16)
        self.assertTrue(segment.startswith("launch-fff"))

    def test_path(self):
        self.assertEqual(t3logs.thread_log_path("/home/agentbox", "mcp:x"),
                         "/home/agentbox/.t3/userdata/logs/provider/events.mcp-x.log")


class Frames(unittest.TestCase):
    def test_claude_log(self):
        frames = t3logs.payloads(CLAUDE_LOG)
        self.assertEqual(len(frames), 5)
        self.assertEqual(t3logs.claude_mcp_servers(frames), [("t3-code", "connected")])
        self.assertEqual(t3logs.claude_bash_calls(frames),
                         [{"tool": "Bash", "command": "whoami", "output": "agentbox", "is_error": False}])
        self.assertTrue(t3logs.claude_turn_finished(frames))

    def test_unprotected_baseline_is_seen(self):
        frames = t3logs.payloads(line({"type": "system", "subtype": "init", "mcp_servers": [
            {"name": "claude.ai Gmail", "status": "needs-auth"},
            {"name": "claude-artifacts", "status": "connected"}]}))
        self.assertEqual([n for n, _ in t3logs.claude_mcp_servers(frames)], ["claude.ai Gmail", "claude-artifacts"])

    def test_no_init_frame(self):
        self.assertIsNone(t3logs.claude_mcp_servers(t3logs.payloads(line({"type": "query.open"}))))
        self.assertFalse(t3logs.claude_turn_finished([]))

    def test_tool_result_as_list(self):
        frames = [
            {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "a", "name": "Bash",
                                                            "input": {"command": "ls /home/sam"}}]}},
            {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "a", "is_error": True,
                                                       "content": [{"type": "text", "text": "ls: cannot open directory '/home/sam': Permission denied"}]}]}},
        ]
        call = t3logs.claude_bash_calls(frames)[0]
        self.assertTrue(call["is_error"])
        self.assertIn("Permission denied", call["output"])

    def test_codex_frames(self):
        frames = [
            {"method": "mcpServer/startupStatus/updated", "params": {"name": "t3-code", "status": "starting"}},
            {"method": "mcpServer/startupStatus/updated", "params": {"name": "t3-code", "status": "ready"}},
            {"method": "mcpServer/startupStatus/updated", "params": {"name": "codex_apps", "status": "ready"}},
            {"method": "turn/completed", "params": {}},
        ]
        self.assertEqual(t3logs.codex_mcp_servers(frames), ["t3-code", "codex_apps"])
        self.assertTrue(t3logs.codex_turn_finished(frames))
        self.assertIsNone(t3logs.codex_mcp_servers([{"method": "turn/started"}]))


def codex_command(command, output, exit_code, actions=None, method="item/completed"):
    """A commandExecution item as T3 0.1.15 logged it on a test server for Codex 0.175.0."""
    status = "inProgress" if method != "item/completed" else ("completed" if exit_code == 0 else "failed")
    return {"method": method, "params": {"item": {
        "type": "commandExecution", "id": "exec-1", "command": command, "cwd": "/home/agentbox/.crewbox/check",
        "status": status, "source": "unifiedExecStartup",
        "commandActions": actions or [{"type": "unknown", "command": command}],
        "aggregatedOutput": output if method == "item/completed" else None,
        "exitCode": exit_code if method == "item/completed" else None}, "threadId": "x", "turnId": "y"}}


class CodexCommands(unittest.TestCase):
    def test_wrapped_commands_are_unwrapped(self):
        frames = [
            codex_command("/bin/bash -lc whoami", None, None, method="item/started"),
            codex_command("/bin/bash -lc whoami", "agentbox\n", 0),
            codex_command("/bin/bash -lc 'ls /home/sam'",
                          "ls: cannot open directory '/home/sam': Permission denied\n", 2,
                          actions=[{"type": "listFiles", "command": "ls /home/sam", "path": "sam"}]),
            {"method": "item/completed", "params": {"item": {"type": "agentMessage", "text": "agentbox"}}},
        ]
        calls = t3logs.codex_command_calls(frames)
        self.assertEqual([c["command"] for c in calls], ["whoami", "ls /home/sam"])
        self.assertEqual(calls[0]["output"], "agentbox\n")
        self.assertEqual(calls[1]["exit_code"], 2)
        self.assertEqual(calls[1]["actions"], ["ls /home/sam"])

    def test_unwrap_leaves_other_commands(self):
        self.assertEqual(t3logs._unwrap_shell("/bin/zsh -lc \"echo 'a b'\""), "echo 'a b'")
        self.assertEqual(t3logs._unwrap_shell("bash -c 'ls /home/a /home/b'"), "ls /home/a /home/b")
        self.assertEqual(t3logs._unwrap_shell("whoami"), "whoami")
        self.assertEqual(t3logs._unwrap_shell("/bin/bash -lc 'unbalanced"), "/bin/bash -lc 'unbalanced")




def codex_error(message, status, will_retry, kind="httpConnectionFailed"):
    """An `error` frame as T3 0.1.15 logged it for Codex 0.175.0 on a test server (2026-12-10)."""
    return {"method": "error", "params": {"threadId": "t", "turnId": "u", "willRetry": will_retry, "error": {
        "message": message, "codexErrorInfo": {kind: {"httpStatusCode": status}}, "additionalDetails": None,
        "misalignment": None}}}


REFUSED = ("unexpected status 401 Unauthorized: Encountered invalidated oauth token for user, failing request, "
           "url: https://api.openai.com/v1/responses, cf-ray: a67fabb3781")


class CodexTurnOutcome(unittest.TestCase):
    """Only a reply shows the model call succeeded: servers start before it."""

    START = [{"method": "mcpServer/startupStatus/updated", "params": {"name": "t3-code", "status": "ready"}},
             {"method": "turn/started", "params": {}},
             {"method": "item/completed", "params": {"item": {"type": "userMessage"}}}]

    def test_a_reply_passes(self):
        frames = self.START + [
            {"method": "item/completed", "params": {"item": {"type": "agentMessage", "text": "ok"}}},
            {"method": "turn/completed", "params": {"turn": {"status": "completed", "error": None}}}]
        self.assertEqual(t3logs.codex_turn_outcome(frames), (True, "the model replied"))

    def test_a_retried_error_that_then_works_passes(self):
        frames = self.START + [
            codex_error("Reconnecting... 1/5", 502, True, "responseStreamDisconnected"),
            {"method": "item/completed", "params": {"item": {"type": "agentMessage", "text": "ok"}}},
            {"method": "turn/completed", "params": {"turn": {"status": "completed"}}}]
        self.assertTrue(t3logs.codex_turn_outcome(frames)[0])

    def test_a_refused_token_fails_with_openais_status(self):
        # The check thread at 22:26Z, after the owner disconnected crewbox in ChatGPT.
        frames = self.START + [codex_error(f"Reconnecting... {n}/5", 401, True, "responseStreamDisconnected")
                               for n in range(1, 6)]
        frames += [codex_error(REFUSED, 401, False),
                   {"method": "turn/completed", "params": {"threadId": "t", "turn": {
                       "status": "failed", "items": [], "error": codex_error(REFUSED, 401, False)["params"]["error"]}}}]
        replied, how = t3logs.codex_turn_outcome(frames)
        self.assertFalse(replied)
        self.assertIn("the turn failed: unexpected status 401 Unauthorized", plain(how))
        self.assertIn("invalidated oauth token", plain(how))
        self.assertIn("no reply from the model", how)

    def test_no_reply_or_no_end_fails(self):
        done = {"method": "turn/completed", "params": {"turn": {"status": "completed"}}}
        self.assertEqual(t3logs.codex_turn_outcome(self.START + [done]),
                         (False, "the turn completed with no reply from the model"))
        empty = {"method": "item/completed", "params": {"item": {"type": "agentMessage", "text": "  "}}}
        self.assertFalse(t3logs.codex_turn_outcome(self.START + [empty, done])[0])
        self.assertEqual(t3logs.codex_turn_outcome(self.START), (False, "the turn never completed"))
        self.assertFalse(t3logs.codex_turn_outcome(
            self.START + [{"method": "turn/completed", "params": {"turn": {"status": "interrupted"}}}])[0])

    def test_a_final_error_with_a_reply_still_fails(self):
        frames = self.START + [
            {"method": "item/completed", "params": {"item": {"type": "agentMessage", "text": "ok"}}},
            codex_error("stream ended", 500, False),
            {"method": "turn/completed", "params": {"turn": {"status": "completed"}}}]
        replied, how = t3logs.codex_turn_outcome(frames)
        self.assertEqual((replied, plain(how)), (False, "the turn completed with an error: HTTP 500: "
                                                                    "stream ended"))

    def test_error_text_is_short_and_hides_anything_token_shaped(self):
        token = "eyJ" + "a" * 60
        frames = [codex_error(f"bad token {token} " + "x " * 200, 401, False),
                  {"method": "turn/completed", "params": {"turn": {"status": "failed"}}}]
        _, how = t3logs.codex_turn_outcome(frames)
        self.assertNotIn(token, how)
        self.assertNotIn("a" * 32, how)
        self.assertIn("[...]", plain(how))
        self.assertLess(len(how), 300)
        self.assertIn("HTTP 401", how)



class ClaudeTurnOutcome(unittest.TestCase):
    """The connectors row passes only on a reply from the model."""

    INIT = {"type": "system", "subtype": "init", "mcp_servers": [{"name": "t3-code", "status": "connected"}]}
    REPLY = {"type": "assistant", "parent_tool_use_id": None,
             "message": {"model": "claude-haiku-5-5", "content": [{"type": "text", "text": "ok"}]}}
    DONE = {"type": "result", "subtype": "success", "is_error": False, "result": "ok"}

    def test_a_reply_passes(self):
        self.assertEqual(t3logs.claude_turn_outcome([self.INIT, self.REPLY, self.DONE]), (True, "the model replied"))

    def test_a_refused_token_fails(self):
        # Init with T3's server, two api_retry with 401, then a synthetic reply.
        retry = {"type": "system", "subtype": "api_retry", "error_status": 401, "error": "authentication_failed"}
        synthetic = {"type": "assistant", "parent_tool_use_id": None, "error": "authentication_failed",
                     "message": {"model": "<synthetic>", "content": [
                         {"type": "text", "text": "Failed to authenticate. API Error: 401 " + "x" * 40}]}}
        result = {"type": "result", "subtype": "success", "is_error": True,
                  "result": "Failed to authenticate. API Error: 401", "api_error_status": 401}
        replied, how = t3logs.claude_turn_outcome([self.INIT, retry, retry, synthetic, result])
        self.assertFalse(replied)
        self.assertIn("HTTP 401", plain(how))
        self.assertIn("authentication_failed", how)
        self.assertNotIn("x" * 40, how)  # anything token-shaped is hidden

    def test_a_synthetic_reply_with_no_error_flag_fails(self):
        synthetic = {"type": "assistant", "message": {"model": "<synthetic>",
                                                      "content": [{"type": "text", "text": "No response requested."}]}}
        replied, how = t3logs.claude_turn_outcome([self.INIT, synthetic, self.DONE])
        self.assertFalse(replied)
        self.assertIn("No response requested.", plain(how))

    def test_no_result_or_no_text_fails(self):
        self.assertEqual(t3logs.claude_turn_outcome([self.INIT, self.REPLY]), (False, "the turn never finished"))
        self.assertFalse(t3logs.claude_turn_outcome([self.INIT, self.DONE])[0])
        error_result = dict(self.DONE, subtype="error_during_execution", is_error=True, result="")
        self.assertFalse(t3logs.claude_turn_outcome([self.INIT, self.REPLY, error_result])[0])

    def test_a_subagents_text_is_not_the_reply(self):
        sub = dict(self.REPLY, parent_tool_use_id="toolu_1")
        self.assertFalse(t3logs.claude_turn_outcome([self.INIT, sub, self.DONE])[0])


if __name__ == "__main__":
    unittest.main()
