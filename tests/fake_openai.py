"""A stand-in for OpenAI's sign-in and API, on 127.0.0.1, for the ChatGPT plan-token tests.

It answers what was measured: the token endpoint (a code
exchange with PKCE, refresh grants that replace the refresh token), the revocation
endpoint (an empty 200, which ends every token of that sign-in), `GET /v1/models`
(401 `token_revoked` once revoked) and a streamed `POST /v1/responses`. `authorize()`
plays the browser: it reads crewbox's link and returns the address the browser would
end on. Every request is recorded, so tests can show what crewbox sent.
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import secrets
import threading
import time
import urllib.parse

PLAN_SCOPES = "chatgpt.tokens.use.direct email offline_access openid profile resource.invoke"
ISSUER = "https://auth.openai.com"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def jwt(claims: dict) -> str:
    header = b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "fake"}).encode())
    return f"{header}.{b64url(json.dumps(claims).encode())}.{b64url(secrets.token_bytes(32))}"


class FakeOpenAI:
    def __init__(self, *, issued_client: str = "oaiapp_fake123", subject: str = "user-fake"):
        self.issued_client = issued_client
        self.subject = subject
        self.callback_scope = PLAN_SCOPES  # what the browser's address carries
        self.claim_scope = PLAN_SCOPES  # what the access token's claims carry
        self.response_scope = PLAN_SCOPES  # what the token response carries
        self.expires_in = 3600
        self.early = 360  # earliest_refresh_at = exp - early
        self.include_client_id = True  # the issued client ID in the first sign-in's address
        self.id_token_changes: dict = {}
        self.usage_limited = 0  # how many more Responses calls fail with the usage-limit code
        self.tool_item = False
        self.refresh_fails = False
        self.refresh_delay = 0.0  # seconds each refresh takes, to widen a race
        self.revoke_lag = 0  # how many API calls a revoked access token still works for (one was seen)
        self.revoke_fails = False  # the revocation endpoint answers 503 and revokes nothing
        self.requests: list[dict] = []
        self.issued_codes: list[str] = []
        self.codes: dict[str, dict] = {}
        self.grants: dict[str, dict] = {}  # grant id -> {"client_id", "revoked"}
        self.refresh_tokens: dict[str, str] = {}  # refresh token -> grant id (current ones only)
        self.access_tokens: dict[str, str] = {}  # access token -> grant id
        self.lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _body(self) -> bytes:
                length = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(length) if length else b""

            def _send(self, status: int, body: bytes = b"", ctype: str = "application/json"):
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):  # noqa: N802
                raw = self._body()
                path = urllib.parse.urlsplit(self.path).path
                auth = self.headers.get("Authorization")
                if self.headers.get("Content-Type", "").startswith("application/x-www-form-urlencoded"):
                    data = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode()).items()}
                else:
                    data = json.loads(raw or b"{}")
                with outer.lock:
                    outer.requests.append({"method": "POST", "path": path, "data": data, "auth": auth})
                    status, body, ctype = outer.post(path, data, auth)
                self._send(status, body, ctype)

            def do_GET(self):  # noqa: N802
                path = urllib.parse.urlsplit(self.path).path
                auth = self.headers.get("Authorization")
                with outer.lock:
                    outer.requests.append({"method": "GET", "path": path, "data": None, "auth": auth})
                    status, body = outer.get(path, auth)
                self._send(status, body)

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    @property
    def api(self) -> str:
        return self.base + "/v1"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def paths(self, path: str) -> list[dict]:
        return [r for r in self.requests if r["path"] == path]

    # --- the browser ---------------------------------------------------------------------

    def authorize(self, url: str, *, error: str | None = None) -> str:
        """The address the browser ends on after signing in with crewbox's link."""
        query = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).items()}
        if error:
            return f"{query['redirect_uri']}?error={error}&state={query['state']}"
        code = "code-" + secrets.token_hex(12)
        self.issued_codes.append(code)
        registering = query["client_id"] == "dynamic_agent_client"
        client_id = self.issued_client if registering else query["client_id"]
        self.codes[code] = {"challenge": query["code_challenge"], "client_id": client_id,
                            "redirect_uri": query["redirect_uri"], "nonce": query["nonce"], "query": query}
        params = {"code": code, "iss": ISSUER, "scope": self.callback_scope, "state": query["state"]}
        if registering and self.include_client_id:
            params["client_id"] = client_id
        return query["redirect_uri"] + "?" + urllib.parse.urlencode(params)

    # --- endpoints -------------------------------------------------------------------------

    def issue(self, grant: str, client_id: str, nonce: str | None) -> dict:
        now = int(time.time())
        access = jwt({"iss": ISSUER, "aud": "https://api.openai.com/v1", "client_id": client_id,
                      "exp": now + self.expires_in, "iat": now, "nbf": now, "jti": secrets.token_hex(8),
                      "scope": self.claim_scope, "sub": self.subject})
        refresh = "rt_" + secrets.token_urlsafe(32)
        self.access_tokens[access] = grant
        self.refresh_tokens[refresh] = grant
        tokens = {"access_token": access, "refresh_token": refresh, "expires_in": self.expires_in,
                  "earliest_refresh_at": now + self.expires_in - self.early, "scope": self.response_scope,
                  "token_type": "Bearer"}
        if nonce is not None:
            claims = {"iss": ISSUER, "aud": client_id, "exp": now + 3600, "iat": now, "nonce": nonce,
                      "sub": self.subject, "email": "friend@example.com", "name": "Friend"}
            claims.update(self.id_token_changes)
            tokens["id_token"] = jwt(claims)
        return tokens

    def post(self, path: str, data: dict, auth: str | None):
        if path == "/api/accounts/oauth/token":
            if data.get("grant_type") == "authorization_code":
                entry = self.codes.pop(data.get("code"), None)
                challenge = b64url(hashlib.sha256((data.get("code_verifier") or "").encode()).digest())
                if (entry is None or entry["challenge"] != challenge or entry["client_id"] != data.get("client_id")
                        or entry["redirect_uri"] != data.get("redirect_uri")
                        or data.get("resource") != "https://api.openai.com/v1"):
                    return 400, json.dumps({"error": "invalid_grant", "error_description": "secret detail"}).encode(), \
                        "application/json"
                grant = "g" + secrets.token_hex(4)
                self.grants[grant] = {"client_id": entry["client_id"], "revoked": False}
                return 200, json.dumps(self.issue(grant, entry["client_id"], entry["nonce"])).encode(), \
                    "application/json"
            if data.get("grant_type") == "refresh_token":
                time.sleep(self.refresh_delay)
                grant = self.refresh_tokens.pop(data.get("refresh_token"), None)
                if (self.refresh_fails or grant is None or self.grants[grant]["revoked"]
                        or self.grants[grant]["client_id"] != data.get("client_id")):
                    if grant is not None and not self.refresh_fails:
                        self.refresh_tokens[data["refresh_token"]] = grant
                    return 400, json.dumps({"error": "invalid_grant"}).encode(), "application/json"
                return 200, json.dumps(self.issue(grant, self.grants[grant]["client_id"], None)).encode(), \
                    "application/json"
            return 400, b'{"error": "unsupported_grant_type"}', "application/json"
        if path == "/api/accounts/oauth/revoke":
            if self.revoke_fails:
                return 503, b'{"error": "temporarily_unavailable"}', "application/json"
            grant = self.refresh_tokens.get(data.get("token"))
            if grant is not None:
                self.grants[grant]["revoked"] = True
            return 200, b"", "application/json"
        if path == "/v1/responses":
            problem = self.bearer_problem(auth)
            if problem:
                return 401, json.dumps({"error": {"code": problem, "message": "token xyz"}}).encode(), \
                    "application/json"
            events = [{"type": "response.created", "response": {"model": data.get("model")}}]
            if self.usage_limited > 0:
                self.usage_limited -= 1
                events += [{"type": "error", "code": "subscription_sharing_usage_limit_exceeded",
                            "message": "limit"},
                           {"type": "response.failed", "response": {"error": {
                               "code": "subscription_sharing_usage_limit_exceeded"}}}]
            else:
                if self.tool_item:
                    events.append({"type": "response.output_item.added", "item": {"type": "function_call"}})
                events += [{"type": "response.output_item.added", "item": {"type": "message"}},
                           {"type": "response.output_text.delta", "delta": "ok"},
                           {"type": "response.completed", "response": {"model": data.get("model")}}]
            body = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()
            return 200, body, "text/event-stream"
        return 404, b"{}", "application/json"

    def bearer_problem(self, auth: str | None) -> str | None:
        token = (auth or "")[len("Bearer "):]
        grant = self.access_tokens.get(token)
        if grant is None:
            return "invalid_token"
        if self.grants[grant]["revoked"]:
            if self.revoke_lag > 0:
                self.revoke_lag -= 1
                return None
            return "token_revoked"
        return None

    def get(self, path: str, auth: str | None):
        if path == "/v1/models":
            problem = self.bearer_problem(auth)
            if problem:
                return 401, json.dumps({"error": {"code": problem, "message": "token xyz"}}).encode()
            return 200, json.dumps({"models": [{"slug": "gpt-6-luna", "visibility": "list"}]}).encode()
        return 404, b"{}"

    # --- for tests -----------------------------------------------------------------------

    def signed_in(self, client_id: str | None = None) -> dict:
        """A token response for a sign-in that already happened (no ID token)."""
        with self.lock:
            grant = "g" + secrets.token_hex(4)
            self.grants[grant] = {"client_id": client_id or self.issued_client, "revoked": False}
            return self.issue(grant, client_id or self.issued_client, None)

    def all_tokens(self) -> list[str]:
        return list(self.access_tokens) + list(self.refresh_tokens) + [
            r["data"]["refresh_token"] for r in self.requests if r["data"] and "refresh_token" in r["data"]]

    def revoke_all(self) -> None:
        """What "Remove access" in ChatGPT's settings did."""
        for grant in self.grants.values():
            grant["revoked"] = True
