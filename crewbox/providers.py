"""Claude Code and Codex for agentbox: sign-in state, sign-in, cheapest model.

Sign-in state comes from two places, and either one is enough to count an
instance as signed in:

- what is on disk, checked by crewbox itself: a credentials file in the
  instance's config folder (`.credentials.json`, Codex's `auth.json`), a
  sign-in variable on the instance (a Claude token from `claude setup-token`,
  an API key), in settings.json or in T3's secret store, or a Codex instance's
  ChatGPT plan-token record in crewbox's store (`planhelper.py`). crewbox only checks
  that these exist, and never opens a credentials file.
- the CLI's own status command, run with the instance's own variables, the way
  T3 checks Claude (`claude auth status --json`, `apps/server/src/provider/ClaudeAuth.ts`).

The CLIs live in agentbox's ~/.local/bin, which agents can change, so their
answer can add a sign-in but never hide one that is on disk. Only the yes/no
answer is kept: the status output also holds the account's email, never printed.
"""

from __future__ import annotations

import json
import os
import re

from . import planhelper
from .ui import checked, is_text, joined, path_join, raw_data, shown, their_json
from .agentbox import Agentbox
from .t3settings import (CLAUDE_DRIVER, CLAUDE_SIGN_IN_VARS, CODEX_DRIVER, CODEX_SIGN_IN_VARS, Instance,
                         env_secret_path, plain_value, secret_entry)

# Used when T3's model manifest cannot be read. Test threads use the cheapest
# model (CLAUDE.md); these are the cheapest current ones as of T3 0.1.15.
FALLBACK_MODELS = {CLAUDE_DRIVER: "claude-haiku-5-5", CODEX_DRIVER: "gpt-6-luna"}
# A model slug crewbox prints and passes to T3: one word, matched whole (`$` alone matches before a newline).
_MODEL_SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,79}")
CHEAP_FAMILIES = {CLAUDE_DRIVER: ("haiku",), CODEX_DRIVER: ("luna", "mini", "nano")}

CREDENTIAL_FILES = {CLAUDE_DRIVER: ".credentials.json", CODEX_DRIVER: "auth.json"}
SIGN_IN_VARS = {CLAUDE_DRIVER: CLAUDE_SIGN_IN_VARS, CODEX_DRIVER: CODEX_SIGN_IN_VARS}
# A Codex instance signed in with a ChatGPT plan token: its record in crewbox's store.
PLAN_EVIDENCE = "a ChatGPT plan token in crewbox's store"

# Run as agentbox: `claude auth status --json` with variables given on stdin, plus
# values read here from T3's secret store, so no secret ever leaves agentbox's own
# processes or appears in an argument list. Prints only {"rc", "loggedIn", "authMethod"}.
CLAUDE_AUTH_STATUS = r"""
import json, os, subprocess, sys
request = json.load(sys.stdin)
env = dict(os.environ)
env.update(request["env"])
for name, path in request["secrets"].items():
    try:
        with open(path, "rb") as f:
            value = f.read().decode("utf-8", "replace").strip()
    except OSError:
        continue
    if value:
        env[name] = value
try:
    result = subprocess.run(["claude", "auth", "status", "--json"], env=env, cwd=request["cwd"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=60)
except Exception as e:
    print(json.dumps({"error": type(e).__name__}))
    sys.exit(0)
out = {"rc": result.returncode}
try:
    data = json.loads(result.stdout)
    out["loggedIn"] = bool(data.get("loggedIn"))
    method = data.get("authMethod")
    out["authMethod"] = method if isinstance(method, str) else None
except Exception:
    pass
print(json.dumps(out))
"""


def claude_auth_status(agent: Agentbox, env: dict[str, str], secrets: dict[str, str] | None = None) -> dict:
    """{"loggedIn", "authMethod"} from `claude auth status`, or {} if it gave no answer.

    `env` and the contents of the files named in `secrets` go to Claude Code as
    variables. Both travel on stdin, never in an argument list.
    """
    request = {"env": {"PATH": agent.path, **env}, "secrets": secrets or {}, "cwd": agent.home}
    # It runs `claude`, which agents can write: under agentbox's manager, as agents run.
    # The variables (agentbox's settings) go to agentbox's own helper as their raw text, never to the screen.
    result = agent.python(CLAUDE_AUTH_STATUS, input=json.dumps(raw_data(request)), timeout=120, managed=True)
    try:
        data = their_json(result.stdout)
    except (ValueError, TypeError):
        return {}
    return data if isinstance(data, dict) and "loggedIn" in data else {}


def instance_env(agent: Agentbox, instance: Instance) -> tuple[dict[str, str], dict[str, str]]:
    """(plain variables, {name: secret file}) that T3 gives this instance's CLI."""
    plain = {e["name"]: e["value"] for e in instance.environment
             if is_text(e.get("name")) and is_text(e.get("value"))
             and not (e.get("sensitive") and e.get("valueRedacted"))}
    secrets = {e["name"]: env_secret_path(agent.home, instance.id, e["name"]) for e in instance.environment
               if is_text(e.get("name")) and e.get("sensitive") and e.get("valueRedacted")}
    plain.update(instance.cli_env())
    return plain, secrets


def sign_in_evidence(agent: Agentbox, instance: Instance) -> list[str]:
    """What on disk signs this instance in: a credentials file, or a sign-in variable. Empty if nothing."""
    if instance.driver not in CREDENTIAL_FILES:
        return []
    credentials = path_join(instance.home, CREDENTIAL_FILES[instance.driver])
    secrets = {var: env_secret_path(agent.home, instance.id, var)
               for var in SIGN_IN_VARS[instance.driver] if secret_entry(instance, var)}
    plan = (planhelper.record_path(planhelper.store_dir(agent.home), instance.id)
            if instance.driver == CODEX_DRIVER else None)
    found = agent.stat(credentials, *secrets.values(), *([plan] if plan else []))
    reasons = []
    if found.get(credentials) is not None:
        reasons.append(f"{shown(credentials)} exists")  # in agentbox's settings
    if plan and found.get(plan) is not None:
        reasons.append(PLAN_EVIDENCE)
    for var in SIGN_IN_VARS[instance.driver]:
        if plain_value(instance, var):
            reasons.append(f"{var} is set in settings.json")
        elif var in secrets and (found.get(secrets[var]) or {}).get("size"):
            reasons.append(f"{var} is in T3's secret store")
    return reasons


def cli_signed_in(agent: Agentbox, instance: Instance) -> bool | None:
    """The CLI's own answer: True or False; None if it is missing or did not answer."""
    if instance.driver == CLAUDE_DRIVER:
        plain, secrets = instance_env(agent, instance)
        status = claude_auth_status(agent, plain, secrets)
        return status.get("loggedIn") if status else None
    result = agent.run(["codex", "login", "status"], env=instance.cli_env(), timeout=60)
    text = joined("\n", (result.stdout, result.stderr))
    if result.returncode == 0 and "Logged in" in text:
        return True
    if "Not logged in" in text:
        return False
    return None


# `codex login status` lines (Codex 0.175.0: `run_login_status` and
# `workload_identity_status`, `cli/src/login.rs:576-671`), and whether that kind of
# sign-in puts a ChatGPT-backed token on the host (`AuthMode::uses_codex_backend`,
# `protocol/src/auth.rs:53-63`: ChatGPT, access tokens and personal access tokens
# do; API keys and Bedrock don't). Read from the CLI, never from auth.json.
CODEX_SIGN_IN_KINDS = (
    ("Logged in using ChatGPT", "a ChatGPT sign-in", True),
    ("Logged in using personal access token", "a ChatGPT personal access token", True),
    ("Logged in using access token", "a ChatGPT access token", True),
    ("API key configured", "an OpenAI API key", False),
    ("Logged in using Amazon Bedrock", "an Amazon Bedrock sign-in", False),
    ("Not logged in", "not signed in", False),
)


def judge_codex_status(text) -> tuple[str | None, bool]:
    """(what `codex login status` said, whether it is ChatGPT-backed); (None, False) if nothing known. The labels
    are crewbox's own: nothing of agentbox's text comes out."""
    lines = [line.strip() for line in text.splitlines()]
    if any(line.startswith("Logged in using workload identity") for line in lines):
        # An API service account is not ChatGPT; anything else is taken to be.
        if any(line.startswith("API service account ID") for line in lines):
            return "an OpenAI API workload identity", False
        return "a ChatGPT workload identity", True
    for prefix, label, chatgpt in CODEX_SIGN_IN_KINDS:
        if any(line.startswith(prefix) for line in lines):
            return label, chatgpt
    return None, False


def codex_sign_in_kind(agent: Agentbox, instance: Instance) -> tuple[str | None, bool]:
    """`codex login status` for the instance's own folder, judged by judge_codex_status."""
    result = agent.run(["codex", "login", "status"], env=instance.cli_env(), timeout=60, no_stdin=True)
    return judge_codex_status(joined("\n", (result.stdout, result.stderr)))


def codex_folder_sign_in_kind(agent: Agentbox, folder: str) -> tuple[str | None, bool]:
    """`codex login status` for a Codex folder that no instance uses."""
    result = agent.run(["codex", "login", "status"], env={"CODEX_HOME": folder}, timeout=60, no_stdin=True)
    return judge_codex_status(joined("\n", (result.stdout, result.stderr)))


def signed_in(agent: Agentbox, instance: Instance) -> bool | None:
    """True if anything on disk or the CLI says so; False if neither does; None if the CLI did not answer."""
    if sign_in_evidence(agent, instance):
        return True
    return cli_signed_in(agent, instance)


def model_manifest(agent: Agentbox) -> dict | None:
    """T3's cached model manifest, or None when there is none or it can't be read."""
    text = agent.read_file(os.path.join(agent.home, ".t3", "userdata", "model-manifest.json"))
    try:
        data = their_json(text) if text else None
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def cheapest_model(agent: Agentbox, driver: str) -> str:
    """The cheapest current model of a driver, from T3's model manifest."""
    try:
        current = (model_manifest(agent) or {})["manifest"]["currentModels"][driver]
    except (KeyError, TypeError):
        return FALLBACK_MODELS[driver]
    for family in CHEAP_FAMILIES[driver]:
        for slug in current:
            # The manifest is agentbox's to write: a slug is printed and passed to T3 only if it is one word of
            # the characters model names use; `shown` leaves such a word as it is.
            word = checked(slug, _MODEL_SLUG)
            if word and family in word:
                return word
    return FALLBACK_MODELS[driver]

