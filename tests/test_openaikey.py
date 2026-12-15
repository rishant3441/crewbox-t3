"""The OpenAI API key check: one tool-less model call, only a reply with text passes,
and the key goes nowhere else.

The requests go to small servers on 127.0.0.1, never to OpenAI.
"""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import http.server
import json
import threading
import unittest

from crewbox import openaikey

KEY = "sk-proj-" + "Ab3_" * 30
MODEL = "gpt-6-luna"


def sse(*events):
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


REPLY = sse({"type": "response.created"}, {"type": "response.output_item.added", "item": {"type": "message"}},
            {"type": "response.output_text.delta", "delta": "ok"}, {"type": "response.completed"})


class Server:
    """A local HTTP server answering every request with (status, headers, body); it records each request."""

    def __init__(self, status, body=b"", headers=None):
        self.requests = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                data = json.loads(self.rfile.read(length) or b"{}") if length else None
                outer.requests.append({"method": self.command, "path": self.path, "headers": dict(self.headers),
                                       "body": data})
                self.send_response(status)
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = answer

            def log_message(self, *args):
                pass

        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}/v1"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class KeyCheck(unittest.TestCase):
    def serve(self, *args, **kwargs):
        server = Server(*args, **kwargs)
        self.addCleanup(server.close)
        return server

    def check(self, base, key=KEY):
        return openaikey.check_key(key, MODEL, base)

    def test_a_reply_passes_with_one_tool_less_call_carrying_the_key(self):
        server = self.serve(200, REPLY, {"Content-Type": "text/event-stream"})
        ok, what = self.check(server.base)
        self.assertTrue(ok, what)
        self.assertIn(f"{MODEL} answered with text", what)
        self.assertEqual(len(server.requests), 1)
        request = server.requests[0]
        self.assertEqual((request["method"], request["path"]), ("POST", "/v1/responses"))
        self.assertEqual(request["headers"]["Authorization"], f"Bearer {KEY}")
        self.assertEqual(request["body"]["model"], MODEL)
        self.assertNotIn("tools", request["body"])  # no tools offered
        self.assertIs(request["body"]["store"], False)
        self.assertNotIn(KEY, what)

    def test_listing_models_alone_no_longer_passes(self):
        # A 200 that isn't a reply with text (what GET /v1/models gives) fails.
        server = self.serve(200, json.dumps({"data": [{"id": "a"}]}).encode())
        ok, what = self.check(server.base)
        self.assertFalse(ok)
        self.assertIn("did not complete with text", what)

    def test_a_tool_item_fails(self):
        body = sse({"type": "response.output_item.added", "item": {"type": "function_call"}},
                   {"type": "response.output_text.delta", "delta": "ok"}, {"type": "response.completed"})
        ok, what = self.check(self.serve(200, body).base)
        self.assertFalse(ok)
        self.assertIn("function_call", what)

    def test_a_refusal_shows_status_code_and_type_never_the_message(self):
        # OpenAI's real message quotes part of the key; crewbox never shows it.
        body = json.dumps({"error": {"message": f"Incorrect API key provided: {KEY[:8]}****{KEY[-4:]}",
                                     "type": "invalid_request_error", "code": "invalid_api_key"}}).encode()
        ok, what = self.check(self.serve(401, body).base)
        self.assertFalse(ok)
        self.assertEqual(what, "the call with the key failed: HTTP 401, invalid_api_key, invalid_request_error")
        self.assertNotIn(KEY[-4:], what)

    def test_odd_error_words_are_left_out(self):
        server = self.serve(403, json.dumps({"error": {"code": "has spaces\nand lines", "type": None}}).encode())
        self.assertEqual(self.check(server.base), (False, "the call with the key failed: HTTP 403"))
        server = self.serve(500, b"<html>not json</html>")
        self.assertEqual(self.check(server.base), (False, "the call with the key failed: HTTP 500"))

    def test_a_redirect_is_not_followed(self):
        # urllib would carry the Authorization header to the new address.
        elsewhere = self.serve(200, REPLY)
        server = self.serve(302, headers={"Location": elsewhere.base + "/responses"})
        ok, what = self.check(server.base)
        self.assertFalse(ok)
        self.assertIn("302", what)
        self.assertEqual(elsewhere.requests, [])

    def test_no_answer_names_only_the_host_and_error_type(self):
        server = self.serve(200)
        base = server.base
        server.close()
        ok, what = self.check(base)
        self.assertFalse(ok)
        self.assertRegex(what, r"could not reach 127\.0\.0\.1 \([A-Za-z]+\)$")

    def test_something_that_is_not_a_key_is_never_sent(self):
        server = self.serve(200, REPLY)
        for bad in ("", "short", "sk-proj-has space" + "x" * 20, "sk-" + "x" * 20 + "\n" + "y" * 5, "sk-é" + "x" * 30):
            self.assertFalse(self.check(server.base, bad)[0], bad)
        self.assertEqual(server.requests, [])

    def test_clean_takes_out_spaces_and_line_breaks(self):
        self.assertEqual(openaikey.clean(f"  {KEY[:40]}\n{KEY[40:]} \r\n"), KEY)
        self.assertTrue(openaikey.valid_shape(KEY))

    def test_the_real_address(self):
        self.assertEqual(openaikey.API_BASE, "https://api.openai.com/v1")
        self.assertEqual(openaikey.RESPONSES_URL, "https://api.openai.com/v1/responses")


if __name__ == "__main__":
    unittest.main()
