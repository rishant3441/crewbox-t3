"""crewbox's ChatGPT plan-token helper: keeps a Codex instance's plan token and renews it.

Standard library only, with no crewbox imports, because it runs in three ways:
- Codex runs a copy of it, `~agentbox/.config/crewbox/chatgpt-plan/helper.py token ...`, as the
  provider's auth command (`[model_providers.crewbox_chatgpt_plan.auth]`). Codex
  reruns it every `refresh_interval_ms` and after a 401, and reads the access token from stdout.
- crewbox runs this file's own source as agentbox (`python3 -I -c <source> ...`) to store, report
  on, renew and revoke a record. It never runs the copy in agentbox's home, which agents can change.
- crewbox imports it, for the endpoints and the HTTP code the sign-in shares with renewal.

The flows are OpenAI's guide to ChatGPT plan usage for open-source apps
(developers.openai.com/siwc/token-sharing-open-source, read 2026-12-10):
access tokens last an hour, a refresh returns a replacement refresh token with a fresh 30-day
lifetime, refreshes for one session must be serialized, and revocation takes the refresh token.

One record per instance and account: `<store>/<instance id>.json`, mode 600, in a folder only
agentbox can open. A record holds the issued client ID, this host's ID, the tokens, the granted
scopes and times. Nothing here prints, logs or puts in an argument list a token: the `token`
command writes the access token to a pipe and nowhere else, every other command prints JSON
facts (scopes, times, statuses, error codes), and error messages from OpenAI are never shown,
only their `error` code. The log holds times, statuses and field names.

Commands (each takes --store DIR; --auth-base and --api-base exist for tests):
  token   --instance ID          the access token on stdout (a pipe only), renewed first when due
  store   --instance ID          save a new record read from stdin
  status  [--instance ID]        facts about one record, or every record, as JSON
  renew   --instance ID          renew if due, or if the renewal lifetime ends within --within-days;
                                 --force renews now; --check then tries the access token once with
                                 `GET /v1/models`. Prints the record's facts
  probe   --instance ID          renew if due, then one tool-less Responses call on --model with
                                 the access token, as Codex's turn would make (`crewbox check`)
  revoke  --instance ID          revoke with the refresh token, try the access token until OpenAI
                                 refuses it (up to 30 s), and delete the record
  host-id                        this host's ext_agent_host_id (urn:uuid:), made once
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import errno
import fcntl
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

AUTH_BASE = "https://auth.openai.com"
API_BASE = "https://api.openai.com/v1"
ISSUER = "https://auth.openai.com"
AUTHORIZE_PATH = "/api/accounts/authorize"
TOKEN_PATH = "/api/accounts/oauth/token"
REVOKE_PATH = "/api/accounts/oauth/revoke"
RESOURCE = "https://api.openai.com/v1"
PLAN_SCOPE = "chatgpt.tokens.use.direct"
SCOPES = "openid profile email offline_access resource.invoke " + PLAN_SCOPE

RENEWAL_LIFETIME = 30 * 24 * 3600  # a refresh token's life, renewed by each refresh (the guide)
REFRESH_BEFORE = 600  # renew with less than this left, when OpenAI gives no earliest_refresh_at
MIN_LEFT = 120  # always renew with less than this left; never hand out a token this close to expiry
HTTP_TIMEOUT = 20
LOCK_WAIT = 40  # Codex waits 60 s for the command (timeout_ms in config.toml)
LOG_LIMIT = 256 * 1024
REVOKE_WAIT = 30  # seconds to wait for OpenAI to refuse a revoked token: "within seconds", not at once
REVOKE_POLL = 2

_INSTANCE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
_WORD = re.compile(r"[A-Za-z0-9_.:-]{1,80}")  # with fullmatch: `$` would let a trailing newline pass


def store_dir(agent_home: str) -> str:
    return os.path.join(agent_home, ".config", "crewbox", "chatgpt-plan")


def record_path(store: str, instance: str) -> str:
    if not _INSTANCE.match(instance or ""):
        raise ValueError("not an instance id")
    return os.path.join(store, instance + ".json")


def lock_path(store: str, instance: str) -> str:
    return record_path(store, instance)[:-5] + ".lock"


def now() -> float:
    return time.time()


def utc(ts) -> str:
    if not isinstance(ts, (int, float)):
        return "unknown"
    return dt.datetime.fromtimestamp(int(ts), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value):
    """Seconds since the epoch from a number or an ISO 8601 time; None if neither."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.timestamp()
    return None


def jwt_payload(token: str):
    """A JWT's claims, unverified; None if it isn't one. Only claims are ever read from it."""
    parts = (token or "").split(".")
    if len(parts) != 3:
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def scope_list(value) -> list:
    if isinstance(value, str):
        return sorted(set(value.split()))
    if isinstance(value, list):
        return sorted({str(v) for v in value})
    return []


# --- HTTP, with no redirect followed (a redirect would carry the token elsewhere) ----------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def http(method: str, url: str, *, form=None, body=None, bearer=None, stream=False):
    """(status, response or body bytes). Raises OSError (URLError) when there is no answer."""
    headers = {"User-Agent": "crewbox", "Accept": "*/*"}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode("ascii")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if bearer is not None:
        headers["Authorization"] = "Bearer " + bearer
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        response = _OPENER.open(request, timeout=HTTP_TIMEOUT)
    except urllib.error.HTTPError as error:
        try:
            raw = error.read(1 << 16)
        except OSError:
            raw = b""
        return error.code, raw
    if stream:
        return response.status, response
    with response:
        return response.status, response.read(1 << 20)


def error_code(raw: bytes) -> str:
    """OpenAI's machine-readable error code; never its message, which can quote credentials."""
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return ""
    if not isinstance(data, dict):
        return ""
    error = data.get("error")
    words = []
    if isinstance(error, dict):
        words = [error.get("code"), error.get("type")]
    elif isinstance(error, str):
        words = [error]
    return ", ".join(dict.fromkeys(w for w in words if isinstance(w, str) and _WORD.fullmatch(w)))


def describe_failure(status, raw: bytes) -> str:
    code = error_code(raw)
    return f"HTTP {status}" + (f", {code}" if code else "")


def unreachable(error: BaseException, url: str) -> str:
    return f"could not reach {urllib.parse.urlsplit(url).hostname} ({type(error).__name__})"


# --- token responses ------------------------------------------------------------------------

def apply_tokens(record: dict, tokens: dict, at: float) -> dict:
    """The record with a token response's values in it (a sign-in or a refresh)."""
    new = dict(record)
    access = tokens.get("access_token")
    if isinstance(access, str) and access:
        new["access_token"] = access
    refresh = tokens.get("refresh_token")
    if isinstance(refresh, str) and refresh and refresh != record.get("refresh_token"):
        new["refresh_token"] = refresh
        new["refresh_issued_at"] = at  # each replacement gets a fresh 30 days (the guide)
    scopes = scope_list(tokens.get("scope"))
    if scopes:
        new["scopes"] = scopes
    claims = jwt_payload(new.get("access_token") or "") or {}
    if isinstance(claims.get("exp"), (int, float)):
        new["expires_at"] = float(claims["exp"])
    elif isinstance(tokens.get("expires_in"), (int, float)):
        new["expires_at"] = at + float(tokens["expires_in"])
    earliest = parse_time(tokens.get("earliest_refresh_at"))
    new["earliest_refresh_at"] = earliest if earliest and earliest <= new.get("expires_at", earliest) else None
    return new


def token_request(auth_base: str, form: dict):
    """(status, token response or None, failure). One POST to the token endpoint."""
    url = auth_base.rstrip("/") + TOKEN_PATH
    try:
        status, raw = http("POST", url, form=form)
    except OSError as error:
        return None, None, unreachable(error, url)
    if status != 200:
        return status, None, describe_failure(status, raw)
    try:
        tokens = json.loads(raw)
    except (ValueError, TypeError):
        return status, None, "HTTP 200 with a body that isn't JSON"
    if not isinstance(tokens, dict) or not isinstance(tokens.get("access_token"), str):
        return status, None, "HTTP 200 without an access token"
    return status, tokens, ""


def refresh(record: dict, auth_base: str):
    """(new record or None, status, failure, response field names). One refresh grant."""
    status, tokens, failure = token_request(auth_base, {
        "grant_type": "refresh_token",
        "client_id": record["client_id"],
        "refresh_token": record["refresh_token"],
        "resource": RESOURCE,
    })
    if tokens is None:
        return None, status, failure, []
    at = now()
    new = apply_tokens(record, tokens, at)
    new["refreshed_at"] = at
    new["refresh_count"] = int(record.get("refresh_count") or 0) + 1
    new["last_error"] = None
    return new, status, "", sorted(tokens)


def revoke_token(record: dict, auth_base: str):
    """(status or None, failure). The revocation endpoint with the refresh token."""
    url = auth_base.rstrip("/") + REVOKE_PATH
    try:
        status, raw = http("POST", url, form={"token": record["refresh_token"],
                                               "token_type_hint": "refresh_token",
                                               "client_id": record["client_id"]})
    except OSError as error:
        return None, unreachable(error, url)
    return status, ("" if status == 200 else describe_failure(status, raw))


def models_status(access_token: str, api_base: str):
    """(status or None, error code). `GET /v1/models` with the access token; nothing is read but the code."""
    url = api_base.rstrip("/") + "/models"
    try:
        status, raw = http("GET", url, bearer=access_token)
    except OSError as error:
        return None, unreachable(error, url)
    return status, ("" if status == 200 else error_code(raw))


TEST_INSTRUCTIONS = "Reply with ok."
TEST_MESSAGE = "Reply with ok. Do not call tools."


def test_call(access_token: str, api_base: str, model: str) -> dict:
    """One Responses request with no tools: {"ok", "detail", "code", "events"}.

    Passes only on `response.completed` with text and no output item other than a
    message or reasoning. The text itself is never kept.
    """
    url = api_base.rstrip("/") + "/responses"
    body = {"model": model, "instructions": TEST_INSTRUCTIONS,
            "input": [{"role": "user", "content": TEST_MESSAGE}], "store": False, "stream": True}
    try:
        status, response = http("POST", url, body=body, bearer=access_token, stream=True)
    except OSError as error:
        return {"ok": False, "detail": unreachable(error, url), "code": "", "events": []}
    if status != 200:
        raw = response if isinstance(response, bytes) else b""
        return {"ok": False, "detail": describe_failure(status, raw), "code": error_code(raw), "events": []}
    events, text, code, items = [], 0, "", []
    try:
        with response:
            for line in response:
                line = line.decode("utf-8", "replace").strip()
                if not line.startswith("data:"):
                    continue
                payload = line[5:].strip()
                if payload == "[DONE]":
                    break
                try:
                    event = json.loads(payload)
                except json.JSONDecodeError:
                    continue
                kind = event.get("type") if isinstance(event.get("type"), str) else "?"
                if kind not in events:
                    events.append(kind)
                if kind == "response.output_text.delta" and isinstance(event.get("delta"), str):
                    text += len(event["delta"])
                if kind == "response.output_item.added":
                    item = event.get("item") if isinstance(event.get("item"), dict) else {}
                    items.append(str(item.get("type")))
                if kind in ("error", "response.failed"):
                    err = (event.get("response") or {}).get("error") if kind == "response.failed" else event
                    err = err.get("error", err) if isinstance(err, dict) else {}
                    found = err.get("code") if isinstance(err, dict) else None
                    code = found if isinstance(found, str) and _WORD.fullmatch(found) else (code or "failed")
    except OSError as error:
        return {"ok": False, "detail": f"the answer stopped ({type(error).__name__})", "code": "", "events": events}
    others = [i for i in items if i not in ("message", "reasoning")]
    if others:
        return {"ok": False, "detail": f"the answer had {', '.join(others)} items, not only a message",
                "code": "", "events": events}
    if code or "response.completed" not in events or not text:
        detail = f"the answer failed ({code})" if code else "the answer did not complete with text"
        return {"ok": False, "detail": detail, "code": code, "events": events}
    return {"ok": True, "detail": f"{model} answered with text", "code": "", "events": events}


# --- the store --------------------------------------------------------------------------------

def private_dir(path: str) -> None:
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)


def write_private(path: str, data: bytes) -> None:
    """Atomic write, mode 600, in the target's own folder."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


class Locked:
    """One instance's lock: concurrent turns don't both refresh (refresh tokens rotate)."""

    def __init__(self, store: str, instance: str):
        self.path = lock_path(store, instance)
        self.store = store

    def __enter__(self):
        private_dir(self.store)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        deadline = time.monotonic() + LOCK_WAIT
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError as error:
                if error.errno not in (errno.EAGAIN, errno.EACCES) or time.monotonic() > deadline:
                    os.close(self.fd)
                    raise TimeoutError("another renewal held the lock too long") from None
                time.sleep(0.2)

    def __exit__(self, *exc):
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        os.close(self.fd)


def load(store: str, instance: str):
    try:
        with open(record_path(store, instance), encoding="utf-8") as f:
            record = json.load(f)
    except FileNotFoundError:
        return None
    return record if isinstance(record, dict) else None


def save(store: str, instance: str, record: dict) -> None:
    private_dir(store)
    write_private(record_path(store, instance), json.dumps(record, indent=1).encode("utf-8"))


def log(store: str, line: str) -> None:
    """Times, statuses and field names only."""
    path = os.path.join(store, "helper.log")
    try:
        if os.path.exists(path) and os.path.getsize(path) > LOG_LIMIT:
            with open(path, encoding="utf-8", errors="replace") as f:
                kept = f.readlines()[-500:]
            write_private(path, "".join(kept).encode("utf-8"))
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(f"{utc(now())} pid={os.getpid()} ppid={os.getppid()} {line}\n")
    except OSError:
        pass


def due(record: dict, at: float) -> bool:
    """Whether the access token should be renewed before it is handed out."""
    expires = record.get("expires_at")
    if not isinstance(expires, (int, float)):
        return True
    left = expires - at
    if left <= MIN_LEFT:
        return True
    earliest = record.get("earliest_refresh_at")
    if isinstance(earliest, (int, float)):
        return at >= earliest
    return left <= REFRESH_BEFORE


def renewal_ends_at(record: dict):
    issued = record.get("refresh_issued_at")
    return issued + RENEWAL_LIFETIME if isinstance(issued, (int, float)) else None


def facts(store: str, instance: str, record) -> dict:
    """What crewbox may know about a record: never token text."""
    if record is None:
        return {"instance": instance, "present": False}
    claims = jwt_payload(record.get("access_token") or "")
    claim_scopes = scope_list(claims.get("scope") or claims.get("scp")) if claims else None
    scopes = scope_list(record.get("scopes"))
    try:
        mode = oct(os.stat(record_path(store, instance)).st_mode & 0o777)[2:]
    except OSError:
        mode = None
    client_id = record.get("client_id") if isinstance(record.get("client_id"), str) else None
    return {
        "instance": instance,
        "present": True,
        "mode": mode,
        "scopes": scopes,
        "claim_scopes": claim_scopes,
        "plan_scope": PLAN_SCOPE in scopes and claim_scopes is not None and PLAN_SCOPE in claim_scopes,
        "client_id": client_id,
        "has_refresh_token": bool(record.get("refresh_token")),
        "access_expires_at": record.get("expires_at"),
        "signed_in_at": record.get("signed_in_at"),
        "refreshed_at": record.get("refreshed_at"),
        "refresh_count": record.get("refresh_count") or 0,
        "renewal_ends_at": renewal_ends_at(record),
        "last_error": record.get("last_error"),
    }


def sign_in_hint(instance: str) -> str:
    """The command that signs this instance in again. No instance's name in it (an agent may have chosen it):
    `--choose` lists them by number."""
    if instance == "codex":
        return "crewbox login codex --new-token"
    return "crewbox login codex --choose --new-token"


def renew_record(store: str, instance: str, record: dict, auth_base: str, why: str):
    """(record, failure). Refresh and save; on failure the record keeps its tokens and notes the error."""
    new, status, failure, fields = refresh(record, auth_base)
    if new is None:
        record = dict(record, last_error=failure)
        save(store, instance, record)
        log(store, f"{instance} renew ({why}): failed, {failure}")
        return record, failure
    save(store, instance, new)
    replaced = new.get("refresh_token") != record.get("refresh_token")
    log(store, f"{instance} renew ({why}): HTTP {status}; fields {','.join(fields)}; refresh token replaced "
               f"{'yes' if replaced else 'no'}; access token expires {utc(new.get('expires_at'))}; renewal "
               f"lifetime ends {utc(renewal_ends_at(new))}")
    return new, ""


# --- commands -------------------------------------------------------------------------------

def say_json(data: dict) -> None:
    sys.stdout.write(json.dumps(data, sort_keys=True) + "\n")


def cmd_token(args) -> int:
    if os.isatty(1):
        sys.stderr.write("crewbox's plan-token helper writes the token only to a pipe (Codex reads it).\n")
        return 2
    try:
        with Locked(args.store, args.instance):
            record = load(args.store, args.instance)
            if record is None:
                sys.stderr.write(f"crewbox: no ChatGPT plan token is stored for {args.instance}. "
                                 f"Sign in on the host: {sign_in_hint(args.instance).replace(' --new-token', '')}\n")
                return 1
            if due(record, now()):
                record, failure = renew_record(args.store, args.instance, record, args.auth_base, "due")
                left = (record.get("expires_at") or 0) - now()
                if failure and left <= MIN_LEFT:
                    sys.stderr.write(
                        f"crewbox: the ChatGPT plan token for {args.instance} has expired and could not be renewed "
                        f"({failure}). If it was removed under ChatGPT's Login connections, or wasn't used for 30 "
                        f"days, sign in again on the host: {sign_in_hint(args.instance)}\n")
                    return 1
            else:
                log(args.store, f"{args.instance} token: not due; access token expires {utc(record.get('expires_at'))}")
            token = record.get("access_token")
            if not isinstance(token, str) or not token:
                sys.stderr.write(f"crewbox: the record for {args.instance} holds no access token; "
                                 f"{sign_in_hint(args.instance)}\n")
                return 1
            sys.stdout.write(token + "\n")
            sys.stdout.flush()
            return 0
    except TimeoutError:
        sys.stderr.write(f"crewbox: another renewal of {args.instance}'s plan token took too long; try again.\n")
        return 1


def cmd_store(args) -> int:
    record = json.loads(sys.stdin.read())
    for key in ("access_token", "refresh_token", "client_id"):
        if not isinstance(record.get(key), str) or not record[key]:
            sys.stderr.write(f"the record has no {key}\n")
            return 2
    with Locked(args.store, args.instance):
        save(args.store, args.instance, record)
    log(args.store, f"{args.instance} stored: signed in {utc(record.get('signed_in_at'))}; access token expires "
                    f"{utc(record.get('expires_at'))}")
    say_json(facts(args.store, args.instance, record))
    return 0


def cmd_status(args) -> int:
    if args.instance:
        say_json(facts(args.store, args.instance, load(args.store, args.instance)))
        return 0
    records = {}
    try:
        names = sorted(os.listdir(args.store))
    except FileNotFoundError:
        names = []
    for name in names:
        instance = name[:-5]
        if name.endswith(".json") and _INSTANCE.match(instance):
            records[instance] = facts(args.store, instance, load(args.store, instance))
    say_json({"records": records})
    return 0


def cmd_renew(args) -> int:
    try:
        with Locked(args.store, args.instance):
            record = load(args.store, args.instance)
            if record is None:
                say_json(facts(args.store, args.instance, None))
                return 0
            at = now()
            ends = renewal_ends_at(record)
            soon = ends is None or ends - at <= args.within_days * 86400
            failure, renewed = "", False
            if args.force or soon or due(record, at):
                why = "forced" if args.force else ("lifetime" if soon else "due")
                record, failure = renew_record(args.store, args.instance, record, args.auth_base, why)
                renewed = not failure
            out = facts(args.store, args.instance, record)
            out.update(renewed=renewed, renew_error=failure or None)
            if args.check and not failure:
                # Whether OpenAI still takes it: Remove access ends a token at once,
                # and renewing early only to find out would go against the guide's earliest_refresh_at.
                status, code = models_status(record.get("access_token") or "", args.api_base)
                out.update(check_status=status, check_code=code or None)
            say_json(out)
            return 0
    except TimeoutError:
        say_json({"instance": args.instance, "present": True, "renewed": False,
                  "renew_error": "another renewal held the lock too long"})
        return 0


def cmd_probe(args) -> int:
    """Renew the token if due, as Codex's call would, then one tool-less model call with it (crewbox check).

    Facts plus `call_ok`, `call_detail` and `call_code`; never token text. The call runs
    outside the lock, so Codex's own turns aren't held up by it.
    """
    try:
        with Locked(args.store, args.instance):
            record = load(args.store, args.instance)
            if record is None:
                say_json(facts(args.store, args.instance, None))
                return 0
            failure, renewed = "", False
            if due(record, now()):
                record, failure = renew_record(args.store, args.instance, record, args.auth_base, "due")
                renewed = not failure
            out = facts(args.store, args.instance, record)
    except TimeoutError:
        say_json({"instance": args.instance, "present": True, "renewed": False,
                  "renew_error": "another renewal held the lock too long", "call_ok": False, "call_code": None,
                  "call_detail": "not made: another renewal held the lock too long"})
        return 0
    out.update(renewed=renewed, renew_error=failure or None)
    if failure and (record.get("expires_at") or 0) - now() <= MIN_LEFT:
        out.update(call_ok=False, call_code=None,
                   call_detail=f"not made: the access token has expired and renewing it failed ({failure})")
    else:
        result = test_call(record.get("access_token") or "", args.api_base, args.model)
        out.update(call_ok=result["ok"], call_code=result["code"] or None, call_detail=result["detail"])
    log(args.store, f"{args.instance} probe: {'answered' if out['call_ok'] else 'no answer'} ({out['call_detail']})")
    say_json(out)
    return 0


def cmd_key_probe(args) -> int:
    """One tool-less model call with an OpenAI API key kept in T3's secret store.

    Run as agentbox, which alone can read the file; the key goes from the file to the
    request and nowhere else. Prints `present`, `call_ok`, `call_code`, `call_detail`.
    """
    try:
        with open(args.secret_file, encoding="utf-8") as f:
            key = "".join(f.read().split())
    except (FileNotFoundError, UnicodeDecodeError):
        key = ""
    if not key:
        say_json({"instance": args.instance, "present": False, "call_ok": False, "call_code": None,
                  "call_detail": "not made: no key in T3's secret store"})
        return 0
    result = test_call(key, args.api_base, args.model)
    out = {"instance": args.instance, "present": True, "call_ok": result["ok"], "call_code": result["code"] or None,
           "call_detail": result["detail"]}
    log(args.store, f"{args.instance} key probe: {'answered' if out['call_ok'] else 'no answer'} ({out['call_detail']})")
    say_json(out)
    return 0


def revoke_record(store: str, instance: str, auth_base: str, api_base: str) -> dict:
    """Revoke, check the access token is refused, delete the record if the revocation answered 200. Under the lock."""
    out = {"instance": instance, "present": False, "deleted": False}
    record = load(store, instance)
    if record is None:
        return out
    out["present"] = True
    revocable = bool(record.get("refresh_token") and record.get("client_id"))
    if revocable:
        status, failure = revoke_token(record, auth_base)
    else:
        status, failure = None, "no refresh token to revoke with"
    out.update(revoke_status=status, revoke_error=failure or None)
    # The endpoint answers an empty 200 even for a token it no longer knows (the guide), so the
    # access token is tried until OpenAI refuses it with token_revoked. That takes a
    # few seconds: an early logout tried once, in the same second, and got a 200.
    started = time.monotonic()
    checks = 0
    while True:
        check_status, check_code = models_status(record.get("access_token") or "", api_base)
        checks += 1
        if status != 200 or check_status != 200 or time.monotonic() - started >= REVOKE_WAIT:
            break
        time.sleep(REVOKE_POLL)
    out.update(check_status=check_status, check_code=check_code or None, checks=checks,
               checked_for_s=round(time.monotonic() - started))
    if check_code == "token_revoked":
        out["confirmed"] = True
    elif check_status == 200:
        out["confirmed"] = False
    else:
        out["confirmed"] = None  # expired, or no answer: OpenAI didn't say
    # Without a 200 from the revocation endpoint the token may still work, so the record
    # stays: `check` then fails it, and running the command again tries again. A record with
    # nothing to revoke with goes: no retry could revoke it, and its access token ends within the hour.
    if status == 200 or not revocable:
        os.unlink(record_path(store, instance))
        out["deleted"] = True
    log(store, f"{instance} revoked: revocation {status}; access token afterwards {check_status} "
               f"{check_code or ''} (check {checks}, after {out['checked_for_s']} s); "
               f"record {'deleted' if out['deleted'] else 'kept, to try again'}")
    return out


def cmd_revoke(args) -> int:
    try:
        with Locked(args.store, args.instance):
            out = revoke_record(args.store, args.instance, args.auth_base, args.api_base)
    except TimeoutError:  # a renewal is stuck: revoke and delete all the same
        out = revoke_record(args.store, args.instance, args.auth_base, args.api_base)
    try:
        os.unlink(lock_path(args.store, args.instance))
    except OSError:
        pass
    say_json(out)
    return 0


def cmd_host_id(args) -> int:
    private_dir(args.store)
    path = os.path.join(args.store, "host_id")
    try:
        with open(path, encoding="ascii") as f:
            value = f.read().strip()
    except (FileNotFoundError, UnicodeDecodeError):
        value = ""
    created = False
    if not re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", value):
        value = f"urn:uuid:{uuid.uuid4()}"
        write_private(path, value.encode("ascii") + b"\n")
        created = True
    say_json({"host_id": value, "created": created})
    return 0


COMMANDS = {"token": cmd_token, "store": cmd_store, "status": cmd_status, "renew": cmd_renew,
            "probe": cmd_probe, "key-probe": cmd_key_probe, "revoke": cmd_revoke, "host-id": cmd_host_id}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="helper.py", description="crewbox's ChatGPT plan-token helper")
    parser.add_argument("command", choices=sorted(COMMANDS))
    parser.add_argument("--store", required=True)
    parser.add_argument("--instance")
    parser.add_argument("--auth-base", default=AUTH_BASE)
    parser.add_argument("--api-base", default=API_BASE)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--within-days", type=float, default=7)
    parser.add_argument("--model", default="gpt-6-luna")
    parser.add_argument("--secret-file")
    args = parser.parse_args(argv)
    if args.command == "key-probe" and not args.secret_file:
        parser.error("--secret-file is needed")
    if args.command not in ("status", "host-id") and not args.instance:
        parser.error("--instance is needed")
    if args.instance is not None and not _INSTANCE.match(args.instance):
        parser.error("not an instance id")
    if not _WORD.fullmatch(args.model):
        parser.error("not a model name")
    return COMMANDS[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
