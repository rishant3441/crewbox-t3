"""Codex by ChatGPT plan token: the sign-in, and crewbox's calls to its helper.

The sign-in is OpenAI's flow for open-source apps: PKCE, a first-time
registration with `client_id=dynamic_agent_client` that returns an issued client ID, and a
sign-in again with that saved ID later. OpenAI has no device-code flow, and the member's
browser is usually on another device than the host, so crewbox doesn't wait for the browser
to reach it. It prints the link; the member signs in anywhere; the browser is sent to
`http://127.0.0.1:1455/auth/callback?code=…` on the member's own device, where nothing
answers, and the member copies that address and pastes it at crewbox's star prompt. The
code in it works once, and only with the PKCE verifier that never leaves this crewbox run.

Before anything is stored: the state must match, the issued client ID must come back, the
code exchange must succeed, the ID token must name OpenAI, the client and this sign-in's
nonce, `chatgpt.tokens.use.direct` must be in the granted scopes and in the access token's
own claims, and one Responses call with no tools must answer. A sign-in that
fails a check after the exchange is revoked at once, so nothing is left live.

The record then goes to agentbox on stdin, to `planhelper.py` (crewbox's own copy of its
source, run with `python3 -I -c`), which keeps it at mode 600. Codex runs a copy of the
helper in agentbox's home to get the access token, renewed when due.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import time
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache

from . import planhelper, revoke
from .agentbox import Agentbox, system_program
from .ui import (SHORT, Checked, CrewboxError, changed, checked, framed, link, plain, raw_data, raw_text, shown,
                 their_json, theirs)

CALLBACK_PORT = 1455  # the port OpenAI's flow uses (measured)
REDIRECT_URI = f"http://127.0.0.1:{CALLBACK_PORT}/auth/callback"
APP_NAME = "crewbox"  # the first agent_name_hint, and the fallback name: what ChatGPT shows
# The name: "crewbox (<host>, <instance>)", so ChatGPT's entries can be told apart. OpenAI's limits on the name weren't measured: T3 sends
# "T3 Code", so a space is taken; parentheses, commas and length were tried live.
# The name keeps to letters, digits, `-`, `_`, spaces, a comma and parentheses, and to NAME_LIMIT characters.
NAME_LIMIT = 64
DYNAMIC_CLIENT = "dynamic_agent_client"
CLIENT_PREFIX = "oaiapp_"  # how the client ID OpenAI issues starts
USAGE_LIMIT_CODE = "subscription_sharing_usage_limit_exceeded"  # measured
WARN_DAYS = 7


@lru_cache(maxsize=None)
def helper_source() -> str:
    with open(planhelper.__file__, encoding="utf-8") as f:
        return f.read()


def store(agent: Agentbox) -> str:
    return planhelper.store_dir(agent.home)


def helper_file(agent: Agentbox) -> str:
    return os.path.join(store(agent), "helper.py")


def record_path(agent: Agentbox, instance_id: str) -> str:
    return planhelper.record_path(store(agent), instance_id)


def helper(agent: Agentbox, command: str, instance_id: str | None = None, *, data: dict | None = None,
           extra: tuple[str, ...] = ()) -> dict:
    """Run crewbox's own copy of the helper as agentbox; its JSON answer (never token text)."""
    args = [command, "--store", store(agent), "--auth-base", planhelper.AUTH_BASE,
            "--api-base", planhelper.API_BASE, *extra]
    if instance_id:
        args += ["--instance", instance_id]
    result = agent.python(helper_source(), args, input=None if data is None else json.dumps(raw_data(data)),
                          timeout=150)
    try:
        answer = their_json(result.stdout)  # The helper runs as agentbox, so its answer is agentbox's
    except (ValueError, TypeError):
        answer = None
    if result.returncode != 0 or not isinstance(answer, dict):
        # The helper never prints a token; its error text is its own.
        raise CrewboxError(f"crewbox's plan-token helper failed ({command}, exit {result.returncode}): "
                           f"{theirs((result.stderr or '').strip()[-300:])}")
    return answer


def status(agent: Agentbox, instance_id: str) -> dict:
    return helper(agent, "status", instance_id)


def all_status(agent: Agentbox) -> dict[str, dict]:
    """{instance id: facts} for every record in crewbox's store. The helper keeps only instance ids; crewbox checks
    again in its own process, since the helper runs as agentbox."""
    from .t3settings import checked_id
    records = helper(agent, "status").get("records") or {}
    # Only an id T3 accepts is listed; checked, it is still agentbox's (a Checked).
    return {checked_id(k): v for k, v in records.items() if checked_id(k)} if isinstance(records, dict) else {}


def probe(agent: Agentbox, instance_id: str, model: str) -> dict:
    """Renew the instance's plan token if due, then one tool-less model call with it."""
    return helper(agent, "probe", instance_id, extra=("--model", model))


def key_probe(agent: Agentbox, instance_id: str, secret_path: str, model: str) -> dict:
    """One tool-less model call with the instance's stored OpenAI API key, made as agentbox."""
    return helper(agent, "key-probe", instance_id, extra=("--model", model, "--secret-file", secret_path))


def call_failure(call: dict, login: str) -> str:
    """Why a plan token's test call didn't answer, with the fix. `login` signs the instance in."""
    # The helper runs as agentbox: what it says is its text.
    detail = shown(call.get("call_detail") or "no answer")
    renew = shown(call.get("renew_error") or "")
    if call.get("call_code") == USAGE_LIMIT_CODE:
        return (f"OpenAI takes the token but refused the test call ({detail}): crewbox is switched off, or at its "
                f"limit, for this account under ChatGPT's {revoke.CHATGPT_USAGE}; switch it on there")
    if renew.startswith(("HTTP 400", "HTTP 401")) or detail.startswith("HTTP 401"):
        return (f"OpenAI refuses the token ({renew or detail}): it was revoked, removed under ChatGPT's Login "
                f"connections, or unused for 30 days. Sign in again with `{login}`")
    return f"the test call got no answer ({detail}), so crewbox can't show the token works"


def host_id(agent: Agentbox) -> str:
    """The helper's id for this host, sent to OpenAI with a sign-in: only one of an id's shape, since the helper
    runs as agentbox. A Checked, still agentbox's when shown (`Attempt.link` frames it as `urn:uuid:` and the
    36 characters agentbox's file chose)."""
    found = checked(helper(agent, "host-id").get("host_id"), r"urn:uuid:[0-9a-f-]{36}")  # the helper's own shape
    if found is None:
        raise CrewboxError("crewbox's plan-token helper gave a host id of a shape it doesn't take. Nothing was changed.")
    return found


def token_command(agent: Agentbox, instance_id: str) -> tuple[str, list[str], str]:
    """(command, args, cwd) Codex runs to get the access token."""
    return (system_program("python3"),
            ["-I", helper_file(agent), "token", "--store", store(agent), "--instance", instance_id],
            store(agent))


def install_helper(agent: Agentbox) -> None:
    """crewbox's helper where Codex runs it (mode 600, agentbox only); written when it differs."""
    path = helper_file(agent)
    if agent.read_file(path) == helper_source():
        return
    agent.makedirs(store(agent))
    agent.write_file(path, helper_source(), mode=0o600)
    changed(f"installed crewbox's plan-token helper at {path}")


def day(ts) -> str:
    if not isinstance(ts, (int, float)):
        return "an unknown date"
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")


def renewal_left(facts: dict, now: float | None = None) -> float | None:
    ends = facts.get("renewal_ends_at")
    return None if not isinstance(ends, (int, float)) else ends - (time.time() if now is None else now)


def judge_renewal(facts: dict, fix: str, now: float | None = None) -> tuple[bool, str]:
    """(warn, detail) for a plan token's renewal lifetime (30 days from its last renewal)."""
    left = renewal_left(facts, now)
    if left is None:
        return True, f"crewbox doesn't know when its renewal lifetime ends; {fix}"
    ends = shown(day(facts["renewal_ends_at"]))

    if left <= 0:
        return True, f"its renewal lifetime ended on {ends}, so it no longer works; sign in again with `{fix} --new-token`"
    if left <= WARN_DAYS * 86400:
        return True, (f"it can renew itself only until {ends} (in {left / 86400:.1f} days); renew it now with "
                      f"`{fix}`, which also tells you if it no longer works")
    return False, f"renews itself while in use; if unused, it stops on {ends} (in {int(left // 86400)} days)"


def login_command(instance_id: str) -> str:
    """The `crewbox login codex` for this instance. Only an id T3 accepts is named (the ids come from
    agentbox's settings.json); any other raises ui.Unprintable. An instance other than T3's default one is picked by number (`--choose`);
    the line around the command names it."""
    from .t3settings import valid_instance_id
    from .ui import Unprintable
    if not valid_instance_id(instance_id):
        raise Unprintable(instance_id)
    if instance_id == "codex":
        return "crewbox login codex"
    return "crewbox login codex --choose"


# --- the sign-in ---------------------------------------------------------------------------

def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def registration_parts(host: str, instance_id: str) -> tuple:
    """The name for a first registration as pieces, or plain `crewbox` (one piece) when nothing safe is left of
    either part. The instance id is agentbox's (an agent can add an instance), so a checked one stays a Checked
    piece, agentbox's in the sign-in link (`Attempt.link`); the host's name is the machine's, crewbox's own."""
    host = re.sub(r"[^A-Za-z0-9-]", "", (host or "").split(".")[0])
    instance = re.sub(r"[^A-Za-z0-9_-]", "", raw_text(instance_id) or "")
    room = NAME_LIMIT - len(f"{APP_NAME} (, {instance})")
    # An id over SHORT characters would go below in the link and break it, so it falls back as one that
    # doesn't fit does.
    if not host or not instance or room < 1 or len(instance) > SHORT:
        return (APP_NAME,)
    return (f"{APP_NAME} ({host[:room]}, ", Checked(instance) if isinstance(instance_id, Checked) else instance, ")")


def registration_name(host: str, instance_id: str) -> str:
    """The name for a first registration, as the plain text OpenAI is sent."""
    return "".join(raw_text(piece) for piece in registration_parts(host, instance_id))


@dataclass
class Attempt:
    host_id: str
    client_id: str | None  # the issued client ID when signing in again; None registers
    state: str
    nonce: str
    verifier: str
    name: str | tuple = APP_NAME  # agent_name_hint, sent only when registering: text, or its pieces

    @property
    def link(self) -> str:
        """The sign-in link as a line crewbox prints (`ui.say_link`). The host id and a saved client
        ID come from the helper's files, agentbox's, and the name holds the instance id, agentbox's too: each stays a
        value of agentbox's in the link (the host id framed as crewbox's own `urn:uuid:` and the rest; an issued
        client ID as OpenAI's `oaiapp_` and the rest), so none of it starts a row or counts as crewbox's word."""
        # The name right after the client, before the host id, as T3 0.1.15 sends them
        # (CodexChatGptAuth.ts). With the two values of agentbox's side by side, `say_link` shows the link whole at
        # every width from about 70 columns up; in the old order it said "too narrow" at some widths above that.
        params = [("client_id", framed(self.client_id, CLIENT_PREFIX) if self.client_id else DYNAMIC_CLIENT)]
        if not self.client_id:
            params.append(("agent_name_hint", self.name if isinstance(self.name, tuple) else (self.name,)))
        params += [
            ("ext_agent_host_id", framed(self.host_id, "urn:uuid:")),
            ("response_type", "code"),
            ("redirect_uri", REDIRECT_URI),
            ("scope", planhelper.SCOPES),
            ("resource", planhelper.RESOURCE),
            ("state", self.state),
            ("nonce", self.nonce),
            ("code_challenge_method", "S256"),
            ("code_challenge", _b64url(hashlib.sha256(self.verifier.encode("ascii")).digest())),
        ]
        return link(planhelper.AUTH_BASE.rstrip("/") + planhelper.AUTHORIZE_PATH, params, quote_via=urllib.parse.quote)

    @property
    def url(self) -> str:
        """The sign-in link itself."""
        return plain(self.link)


def begin(host: str, client_id: str | None, name: str | tuple = APP_NAME) -> Attempt:
    return Attempt(host_id=host, client_id=client_id, state=_b64url(secrets.token_bytes(32)),
                   nonce=_b64url(secrets.token_bytes(32)), verifier=_b64url(secrets.token_bytes(48)), name=name)


NOT_THE_ADDRESS = ("That isn't the address the browser ended on: it starts with "
                   f"{REDIRECT_URI}?code= . Nothing was stored.")


def callback_params(pasted: str) -> dict[str, str]:
    """The query of the pasted address. Spaces and line breaks (a wrapped copy) are taken out.

    Never quotes what was pasted: it holds the sign-in code.
    """
    text = "".join((pasted or "").split())
    if not text:
        raise CrewboxError("No address given. Nothing was stored.")
    query = text.split("?", 1)[1] if "?" in text else text
    query = query.split("#", 1)[0]
    try:
        params = {k: v[0] for k, v in urllib.parse.parse_qs(query, strict_parsing=False).items()}
    except ValueError:
        params = {}
    if "state" not in params or ("code" not in params and "error" not in params):
        raise CrewboxError(NOT_THE_ADDRESS)
    return params


def _word(value) -> str:
    return value if isinstance(value, str) and planhelper._WORD.match(value) else "?"


def check_callback(attempt: Attempt, params: dict[str, str]) -> str:
    """The client ID to exchange the code with, once the pasted address passes every check."""
    if not secrets.compare_digest(params.get("state", ""), attempt.state):
        raise CrewboxError("That address is from another sign-in (its state doesn't match the link crewbox printed "
                           "this time). Open the link from this run, then paste where it ends. Nothing was stored.")
    if "error" in params:
        raise CrewboxError(f"ChatGPT didn't sign in: it answered error={_word(params['error'])}. Nothing was stored.")
    if "iss" in params and params["iss"] != planhelper.ISSUER:
        raise CrewboxError("That address names another sign-in server than auth.openai.com. Nothing was stored.")
    returned = params.get("client_id")
    if attempt.client_id:
        if returned and returned != attempt.client_id:
            raise CrewboxError("ChatGPT answered with a client ID other than the one saved for this instance. "
                               "Nothing was stored.")
        client_id = attempt.client_id
    else:
        if not returned or returned == DYNAMIC_CLIENT or not planhelper._WORD.match(returned):
            raise CrewboxError("ChatGPT's answer has no client ID for crewbox, so the registration didn't finish. "
                               "Nothing was stored.")
        client_id = returned
    granted = planhelper.scope_list(params.get("scope"))
    if granted and planhelper.PLAN_SCOPE not in granted:
        raise CrewboxError(f"ChatGPT didn't grant {planhelper.PLAN_SCOPE} (granted: {', '.join(granted)}), so the "
                           "token can't use the plan. Nothing was stored.")
    if not params.get("code"):
        raise CrewboxError(NOT_THE_ADDRESS)
    return client_id


def exchange(attempt: Attempt, client_id: str, code: str) -> dict:
    status, tokens, failure = planhelper.token_request(planhelper.AUTH_BASE, {
        "grant_type": "authorization_code",
        "client_id": raw_text(client_id),  # sent to OpenAI (a saved one is agentbox's, a Checked)
        "code": code,
        "code_verifier": attempt.verifier,
        "redirect_uri": REDIRECT_URI,
        "resource": planhelper.RESOURCE,
    })
    if tokens is None:
        raise CrewboxError(f"OpenAI didn't take the sign-in code ({theirs(failure)}). A code works once, and only with the "
                           "link from the same run; run this again. Nothing was stored.")
    return tokens


def check_tokens(attempt: Attempt, client_id: str, tokens: dict, now: float | None = None) -> tuple[str, list[str]]:
    """(the account's subject, granted scopes). Raises CrewboxError if a check fails."""
    now = time.time() if now is None else now
    claims = planhelper.jwt_payload(tokens.get("id_token") or "")
    if claims is None:
        raise CrewboxError("OpenAI's answer had no ID token to check.")
    aud = claims.get("aud")
    problems = []
    if claims.get("iss") != planhelper.ISSUER:
        problems.append("its issuer isn't auth.openai.com")
    if not (aud == client_id or (isinstance(aud, list) and client_id in aud)):
        problems.append("it is for another client")
    if not (isinstance(claims.get("nonce"), str) and secrets.compare_digest(claims["nonce"], attempt.nonce)):
        problems.append("its nonce isn't this sign-in's")
    if not (isinstance(claims.get("exp"), (int, float)) and claims["exp"] > now - 60):
        problems.append("it has expired")
    if problems:
        raise CrewboxError(f"The ID token failed its check: {'; '.join(problems)}.")
    granted = planhelper.scope_list(tokens.get("scope"))
    access = planhelper.jwt_payload(tokens.get("access_token") or "")
    if access is None:
        raise CrewboxError("The access token isn't a JWT, so crewbox can't read its scope from its claims.")
    claimed = planhelper.scope_list(access.get("scope") or access.get("scp"))
    if planhelper.PLAN_SCOPE not in claimed or (granted and planhelper.PLAN_SCOPE not in granted):
        raise CrewboxError(f"{planhelper.PLAN_SCOPE} isn't in the token's claims (it has: "
                           f"{theirs(', '.join(claimed) or 'no scope')}), so the token can't use the plan.")

    if not isinstance(tokens.get("refresh_token"), str) or not tokens["refresh_token"]:
        raise CrewboxError("OpenAI's answer had no refresh token, so the token couldn't be renewed.")
    sub = claims.get("sub") if isinstance(claims.get("sub"), str) else None
    return sub, sorted(set(granted) | set(claimed))


def build_record(attempt: Attempt, instance_id: str, client_id: str, tokens: dict, sub: str | None,
                 now: float | None = None) -> dict:
    at = time.time() if now is None else now
    base = {"version": 1, "instance": instance_id, "issuer": planhelper.ISSUER, "client_id": client_id,
            "ext_agent_host_id": attempt.host_id, "subject": sub, "signed_in_at": at, "refreshed_at": None,
            "refresh_count": 0, "last_error": None}
    return planhelper.apply_tokens(base, tokens, at)


def revoke_unstored(client_id: str, tokens: dict) -> str:
    """Revoke a sign-in that won't be stored, so nothing is left live. Returns what happened, in words."""
    refresh = tokens.get("refresh_token")
    if not isinstance(refresh, str) or not refresh:
        return "it had no refresh token to revoke"
    status, failure = planhelper.revoke_token({"refresh_token": refresh, "client_id": raw_text(client_id)},
                                              planhelper.AUTH_BASE)  # sent to OpenAI (raw, not its display form)
    if status == 200:
        return "crewbox revoked it (OpenAI's revocation endpoint answered 200)"
    return f"crewbox couldn't revoke it ({theirs(failure)})"
