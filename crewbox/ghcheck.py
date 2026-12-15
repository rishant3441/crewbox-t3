"""Which repos a GitHub token can see.

This module is self-contained (standard library only, no crewbox imports)
because `crewbox check` also runs its source as agentbox, so a stored token
is read and used only inside agentbox's own process.
"""

import base64
import json
import re
import urllib.error
import urllib.request

LIST_URL = (
    "https://api.github.com/user/repos?per_page=100&visibility=all"
    "&affiliation=owner,collaborator,organization_member"
)


def _get(url, token):
    request = urllib.request.Request(url, headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "crewbox",
    })
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.load(response), response.headers.get("Link", "")
    except urllib.error.HTTPError as error:
        return error.code, None, ""


def _next_link(link):
    for part in link.split(","):
        if 'rel="next"' in part:
            return part.split(";")[0].strip().strip("<>")
    return None


FINE_GRAINED_PREFIX = "github_pat_"
# Every GitHub token is one word of letters, digits and `_`. Anything else is refused
# before it is used, so it never reaches a header or an error message.
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_]{20,255}")
# An account permission a repo-scoped token must not have: "Git SSH keys" lets it
# add a key that reaches every repo the account can. Read-only probe.
KEYS_URL = "https://api.github.com/user/keys"


def valid_token(token):
    return bool(TOKEN_PATTERN.fullmatch(token or ""))


def _visibility(item):
    return item.get("visibility") or ("private" if item.get("private") else "public")


def push_status(token, full_name):
    """HTTP status of the first request `git push` makes. Nothing is pushed.

    200: the token may push. 401/403/404: it may not. None: GitHub did not answer.
    GitHub's per-repo `permissions` field cannot be used for this: for a
    fine-grained token it reports the account's rights, not the token's.
    """
    url = "https://github.com/" + full_name + ".git/info/refs?service=git-receive-pack"
    credentials = base64.b64encode(("x-access-token:" + token).encode()).decode()
    request = urllib.request.Request(url, headers={
        "Authorization": "Basic " + credentials,
        "User-Agent": "git/2 crewbox",
    })
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code
    except (urllib.error.URLError, OSError):
        return None


def visible_repos(token, repo):
    """What a token reaches, for check's GitHub row.

    {"fineGrained", "listStatus",
     "visible": [{"name", "visibility", "pushStatus"}],
     "repo": {"status", "fullName", "pushStatus"}}
    """
    found, url, status = {}, LIST_URL, 200
    while url:
        status, body, link = _get(url, token)
        if status != 200:
            break
        for item in body:
            if isinstance(item, dict) and item.get("full_name"):
                found[item["full_name"]] = _visibility(item)
        url = _next_link(link)
    repo_status, repo_body, _ = _get("https://api.github.com/repos/" + repo, token)
    full_name = (repo_body or {}).get("full_name") or repo
    keys_status = _get(KEYS_URL, token)[0]
    return {
        "fineGrained": token.startswith(FINE_GRAINED_PREFIX),
        "listStatus": status,
        "keysStatus": keys_status,
        "visible": [
            {"name": name, "visibility": found[name],
             "pushStatus": None if name.lower() == full_name.lower() else push_status(token, name)}
            for name in sorted(found)
        ],
        "repo": {
            "status": repo_status,
            "fullName": full_name,
            "pushStatus": push_status(token, full_name) if repo_status == 200 else None,
        },
    }
