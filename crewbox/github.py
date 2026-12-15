"""GitHub: repo names, and which repos a token can see.

Tokens never go in argv, logs or output. Where a token is read from agentbox's
files, the code that uses it runs as agentbox (see VISIBLE_REPOS_AS_AGENT) and
only repo names come back.
"""

from __future__ import annotations

import inspect
import json
import re
import urllib.error

from . import ghcheck
from .ui import CrewboxError, shown, their_json, theirs

_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
PLACEHOLDERS = {"owner/repo", "owner/name", "user/repo"}


def parse_repo(spec: str) -> tuple[str, str]:
    """`owner/name`, `github.com/owner/name` or an https/ssh GitHub URL -> (owner, name)."""
    text = spec.strip()
    if text.lower().replace("<", "").replace(">", "") in PLACEHOLDERS:
        raise CrewboxError(f"{spec!r} is the README's placeholder: put the GitHub repo the group works on "
                           "in its place, for example alex/crewbox-test.")
    text = re.sub(r"^(https?://|ssh://git@|git@)", "", text)
    text = re.sub(r"^github\.com[:/]", "", text)
    text = re.sub(r"\.git$", "", text.rstrip("/"))
    parts = text.split("/")
    if len(parts) != 2 or not _NAME.match(parts[0]) or not _REPO.match(parts[1]) or parts[1] in (".", ".."):
        raise CrewboxError(f"{spec!r} is not a GitHub repo. Use owner/name, for example alex/crewbox-test.")
    return parts[0], parts[1]


def clone_url(owner: str, name: str) -> str:
    return f"https://github.com/{owner}/{name}.git"


def token_filename(owner: str, name: str) -> str:
    return f"{owner}__{name}.token"


def repo_from_token_filename(filename: str) -> str | None:
    if not filename.endswith(".token") or "__" not in filename:
        return None
    owner, _, name = filename[: -len(".token")].partition("__")
    return owner + "/" + name  # a Theirs when the file name is agentbox's


# Run as agentbox by `crewbox check`: reads one stored token and prints only repo names.
# Prints the report, or {"error": <what went wrong>} with no exception text, which
# could quote the token.
VISIBLE_REPOS_AS_AGENT = inspect.getsource(ghcheck) + r'''
import sys
try:
    with open(sys.argv[1]) as f:
        token = f.read().strip()
except OSError as e:
    print(json.dumps({"error": "could not read the token file (" + type(e).__name__ + ")"}))
    sys.exit(0)
if not valid_token(token):
    print(json.dumps({"error": "the token file does not hold a GitHub token"}))
    sys.exit(0)
try:
    print(json.dumps(visible_repos(token, sys.argv[2])))
except Exception as e:
    print(json.dumps({"error": "could not ask GitHub (" + type(e).__name__ + ")"}))
'''


def visible_repos(token: str, repo: str) -> dict:
    """The same check in this process, for a token the member has just typed."""
    if not ghcheck.valid_token(token):
        raise CrewboxError("That is not a GitHub token: it has spaces or other characters a token can't have. "
                           "Nothing was stored.")
    try:
        return ghcheck.visible_repos(token, repo)
    except urllib.error.URLError as exc:
        raise CrewboxError(f"Could not reach GitHub: {theirs(exc.reason)}") from exc


def judge(report: dict, repo: str) -> tuple[bool, str]:
    """(ok, reason) for a visible-repos report.

    The token must be fine-grained and able to push to `repo`. It fails if it can
    read a private or internal repo other than `repo`, or push to any other repo.
    Read-only access to public repos is ignored, because every fine-grained token
    has it; the count is reported.
    """
    # The report comes from a helper run as agentbox, and the repo from a file name in its folder.
    name = shown(repo)
    if report.get("error"):
        return False, shown(report["error"])
    if not report.get("fineGrained"):
        return False, "it is not a fine-grained token (those start with github_pat_)"
    if report.get("listStatus") == 401 or report["repo"]["status"] == 401:
        return False, "GitHub refused the token (expired or revoked?)"
    if report["repo"]["status"] != 200:
        if report["repo"]["status"] == 404:
            return False, (f"{name} doesn't exist, or the token can't see it (HTTP 404): check the name, and that "
                           "the token's repository access includes it")
        return False, f"the token cannot see {name} (HTTP {shown(report['repo']['status'])})"
    keys = report.get("keysStatus")
    if keys == 200:
        return False, ("the token can read the account's SSH keys: remove its \"Git SSH keys\" account permission "
                       "(with it, a token can add a key that reaches every repo of the account)")
    if keys not in (403, 404):
        return False, f"could not check the token's account permissions (GET /user/keys: HTTP {shown(keys)})"
    if report.get("listStatus") != 200:
        return False, f"could not list the token's repos (HTTP {shown(report.get('listStatus'))})"
    own_push = report["repo"]["pushStatus"]
    if own_push != 200:
        return False, (f"the token cannot push to {name} (push check: HTTP {shown(own_push)}); "
                       "give it Contents: Read and write")
    others = [r for r in report["visible"] if r["name"].lower() != repo.lower()]
    bad = []
    for other in others:
        reasons = []
        if other["visibility"] != "public":
            reasons.append(f"reads this {shown(other['visibility'])} repo")
        if other["pushStatus"] == 200:
            reasons.append("can push")
        elif other["pushStatus"] is None:
            reasons.append("GitHub did not answer the push check")
        if reasons:
            bad.append(f"{shown(other['name'])} ({', '.join(reasons)})")
    ignored = len(others) - len(bad)
    note = f"; ignored read-only access to {ignored} public repo(s)" if ignored else ""
    if bad:
        listed = "; ".join(bad[:5]) + (f"; and {len(bad) - 5} more" if len(bad) > 5 else "")
        return False, f"the token reaches {len(bad)} other repo(s): {listed}{note}"
    return True, f"is fine-grained, can push to {name}, and reaches no other repo{note}"


def parse_report(stdout) -> dict:
    """The helper's report: it runs as agentbox, so every string in it is agentbox's."""
    try:
        return their_json(stdout)
    except ValueError as exc:
        raise CrewboxError("Could not read the GitHub check's result.") from exc
