"""An OpenAI API key for Codex on a host: its shape, and one check before it is stored.

The check is one tool-less model call with the key: a Responses request on the
cheapest model, with no tools, which must complete with text and no item other than a
message (`planhelper.test_call`, the plan token's test call). `GET /v1/models` alone no
longer passes: it runs no model, so a key that can list models but not call
one passed it. The call runs in crewbox's own process, so the key never reaches an
argument list, and it never follows a redirect, so the key goes to api.openai.com and
nowhere else. A failure is shown as the HTTP status and OpenAI's error code and type;
the error's message is never shown, since it can quote part of the key.
"""

from __future__ import annotations

import re

from . import planhelper

API_BASE = "https://api.openai.com/v1"
RESPONSES_URL = API_BASE + "/responses"
KEY_PREFIX = "sk-"
# OpenAI's keys are one word of letters, digits, `-` and `_` (sk-proj-…, sk-svcacct-…).
_KEY = re.compile(r"[A-Za-z0-9_-]{20,}")


def clean(text: str) -> str:
    """A pasted key with every space and line break taken out (a real key has none)."""
    return "".join(text.split())


def valid_shape(key: str) -> bool:
    return bool(_KEY.fullmatch(key or ""))


def check_key(key: str, model: str, api_base: str = API_BASE) -> tuple[bool, str]:
    """(passed, what happened). One tool-less model call with the key; only a reply with text passes."""
    if not valid_shape(key):
        return False, "not a key: it is too short, or has characters a key can't have"
    result = planhelper.test_call(key, api_base, model)
    if result["ok"]:
        return True, f"OpenAI answered one tool-less call with the key ({result['detail']})"
    return False, f"the call with the key failed: {result['detail']}"
