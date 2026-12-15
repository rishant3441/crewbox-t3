"""`crewbox project add <repo>`: the group's GitHub project, cloned for agentbox and added to T3.

The member types a fine-grained token that can reach only this one repo. crewbox
reads it without echo (never as an argument), checks with GitHub that it sees no
other repo, and keeps it in two places, both readable by agentbox only:

- `~agentbox/.config/crewbox/github/<owner>__<name>.token` (mode 600), which git
  uses for this one clone through a repo-local credential helper;
- `GH_TOKEN` in `~agentbox/.t3/service.env` (mode 600), which T3 reads for its
  GitHub features (pull requests, checks).
"""

from __future__ import annotations

import os
import shlex

from . import apply, github, t3settings
from .agentbox import Agentbox
from .restart import Gate
from .ui import CrewboxError, ask_pasted_secret, changed, done, heading, note, passed, plan, say, shown, theirs, warn

HELPER_NAME = "git-credential-crewbox"
# A git credential helper that hands git one stored token. git runs it as
# `<helper> <token file> get`; it answers only `get` and prints nothing else.
HELPER = """#!/bin/sh
# crewbox: give git the token stored for this one repo. Set per clone by `crewbox project add`.
[ "$2" = get ] || exit 0
printf 'username=x-access-token\\npassword=%s\\n' "$(cat "$1")"
"""
CLONE_TIMEOUT = 900


class Paths:
    def __init__(self, agent: Agentbox, owner: str, name: str):
        self.config = agent.path_in_home(".config", "crewbox")
        self.tokens = os.path.join(self.config, "github")
        self.token = os.path.join(self.tokens, github.token_filename(owner, name))
        self.helper = os.path.join(self.config, HELPER_NAME)
        self.projects = agent.path_in_home("projects")
        self.clone = os.path.join(self.projects, name)

    @property
    def helper_config(self) -> str:
        return f"!{shlex.quote(self.helper)} {shlex.quote(self.token)}"


def check_token(token: str, repo: str) -> None:
    report = github.visible_repos(token, repo)
    ok, reason = github.judge(report, repo)
    if not ok:
        raise CrewboxError(
            f"Not stored: {reason}. Make a fine-grained token with access to {repo} only "
            "(Repository access: Only select repositories), then run this again."
        )
    passed(f"GitHub: the token {reason}")


def store_token(agent: Agentbox, paths: Paths, repo: str, new_token: bool) -> bool:
    """Make sure a checked token is stored. Returns True if a new one was stored."""
    exists = agent.stat(paths.token)[paths.token]
    if exists and not new_token:
        result = agent.python(github.VISIBLE_REPOS_AS_AGENT, [paths.token, repo], timeout=120)
        if result.returncode != 0:
            # Its error text is never printed: it comes from code holding the token.
            raise CrewboxError(f"Could not ask GitHub about the stored token (exit {result.returncode}).")
        ok, reason = github.judge(github.parse_report(result.stdout), repo)
        if not ok:
            raise CrewboxError(f"The stored token for {repo} fails: {reason}. Replace it with --new-token.")
        if exists["mode"] != 0o600:
            plan(f"make {paths.token} mode 600")
            agent.run(["chmod", "600", paths.token])
        done(f"a token for {repo} is stored ({paths.token}, mode 600) and {reason}")
        return False
    # Stars, not the characters; a token has no spaces or line breaks, so any are dropped.
    token = "".join(ask_pasted_secret(f"GitHub token for {repo} (shown as *):").split())
    if not token:
        raise CrewboxError("No token given.")
    say("        Asking GitHub what the token reaches (one push check per repo it lists; nothing is pushed)...")
    check_token(token, repo)
    plan(f"store the token in {paths.token}, readable by {agent.user} only")
    agent.makedirs(paths.tokens)
    agent.write_file(paths.token, token + "\n", mode=0o600)
    changed(f"stored the token for {repo}")
    return True


def ensure_helper(agent: Agentbox, paths: Paths) -> None:
    current = agent.read_file(paths.helper)
    mode = (agent.stat(paths.helper)[paths.helper] or {}).get("mode")
    if current == HELPER and mode == 0o700:
        done(f"git credential helper {paths.helper}")
        return
    plan(f"write git credential helper {paths.helper}")
    agent.write_file(paths.helper, HELPER, mode=0o700)
    changed("wrote the git credential helper")


def _git(agent: Agentbox, *args: str, timeout: float = 120):
    # Under agentbox's manager: a clone's hooks and config are agents' to write, and git runs them.
    return agent.run(["git", *args], env={"GIT_TERMINAL_PROMPT": "0"}, timeout=timeout, managed=True)


def ensure_clone(agent: Agentbox, paths: Paths, owner: str, name: str) -> None:
    url = github.clone_url(owner, name)
    key = "credential.https://github.com.helper"
    if agent.stat(paths.clone)[paths.clone] is None:
        plan(f"clone {url} into {paths.clone}")
        agent.makedirs(paths.projects)
        # The empty value first clears any helper set elsewhere, so git uses only this repo's token.
        result = agent.run(
            ["git", "clone", "-c", f"{key}=", "-c", f"{key}={paths.helper_config}",
             "-c", "credential.https://github.com.username=x-access-token", url, paths.clone],
            env={"GIT_TERMINAL_PROMPT": "0"}, timeout=CLONE_TIMEOUT, managed=True,
        )
        if result.returncode != 0:
            raise CrewboxError(f"git clone failed: {theirs(result.stderr.strip()[-500:])}")
        changed(f"cloned {owner}/{name}")
    origin = _git(agent, "-C", paths.clone, "remote", "get-url", "origin").stdout.strip()
    if origin.rstrip("/").removesuffix(".git").lower() != url.removesuffix(".git").lower():
        raise CrewboxError(f"{paths.clone} exists but its origin is {shown(origin or 'not set')}, not {url}. "
                           "crewbox leaves it alone.")
    helpers = _git(agent, "-C", paths.clone, "config", "--local", "--get-all", key).stdout.split("\n")
    if helpers and helpers[-1] == "":
        helpers.pop()
    if helpers == ["", paths.helper_config]:
        done(f"{paths.clone} is a clone of {owner}/{name} that uses only its own token")
        return
    plan(f"set {paths.clone}'s git credentials to this repo's token only")
    _git(agent, "-C", paths.clone, "config", "--local", "--unset-all", key)
    _git(agent, "-C", paths.clone, "config", "--local", "--add", key, "")
    _git(agent, "-C", paths.clone, "config", "--local", "--add", key, paths.helper_config)
    _git(agent, "-C", paths.clone, "config", "--local", "credential.https://github.com.username", "x-access-token")
    changed("set the clone's git credentials")


_COMPARE_TOKEN = r"""
import os, sys
token_path, env_path = sys.argv[1], sys.argv[2]
current = None
try:
    for line in open(env_path):
        line = line.strip()
        if line.startswith("export "):
            line = line[7:].strip()
        if line.startswith("GH_TOKEN="):
            current = line.split("=", 1)[1].strip().strip("\"'")
except FileNotFoundError:
    pass
if not current:
    print("none")
elif open(token_path).read().strip() == current:
    print("same")
else:
    folder = os.path.dirname(token_path)
    others = [n for n in sorted(os.listdir(folder)) if n.endswith(".token")
              and os.path.join(folder, n) != token_path and open(os.path.join(folder, n)).read().strip() == current]
    print("other:" + others[0] if others else "unknown")
"""


def ensure_t3_token(agent: Agentbox, paths: Paths, repo: str, gate: Gate) -> bool:
    """GH_TOKEN in service.env for T3's GitHub features. Returns True if service.env changed."""
    env_path = t3settings.service_env_path(agent.home)
    state = agent.python(_COMPARE_TOKEN, [paths.token, env_path]).stdout.strip()
    if state.startswith("other:"):
        other = shown(github.repo_from_token_filename(state[6:]) or state[6:])  # a file name in agentbox's folder
        warn(f"T3 already uses the token for {other} (GH_TOKEN in {env_path}). T3 takes one GitHub token "
             f"per host, so it stays; T3's pull-request features will not reach {repo}.")
        return False
    if state == "unknown":
        plan(f"replace the GH_TOKEN in {env_path}: it is not a token crewbox stored")
    token = (agent.read_file(paths.token) or "").strip()
    return apply.service_env(agent, {"GH_TOKEN": token}, label=f"GH_TOKEN (the token for {repo})", gate=gate)


def ensure_t3_project(agent: Agentbox, paths: Paths, name: str) -> None:
    listed = agent.t3("thread", "list", "--project", paths.clone, "--json", timeout=60)
    if listed.returncode == 0:
        done(f"T3 has the project {paths.clone}")
        return
    plan(f"add {paths.clone} to T3 as project {name!r}")
    added = agent.t3("project", "add", paths.clone, "--title", name, timeout=60)
    if added.returncode != 0:
        raise CrewboxError(f"`t3 project add` failed: {theirs(added.stderr or added.stdout)}")
    # On success, crewbox's own words only; `t3`'s output isn't shown.
    changed(f"added {name} to T3")



def main(args) -> int:
    owner, name = github.parse_repo(args.repo)
    repo = f"{owner}/{name}"
    agent = Agentbox.lookup()
    agent.require()
    paths = Paths(agent, owner, name)
    heading(f"Project {repo} for {agent.user}")
    store_token(agent, paths, repo, args.new_token)
    ensure_helper(agent, paths)
    ensure_clone(agent, paths, owner, name)
    gate = Gate(agent, args.restart_now)
    env_changed = ensure_t3_token(agent, paths, repo, gate)
    if env_changed:
        gate.restart("T3 reads GH_TOKEN when it starts")
    ensure_t3_project(agent, paths, name)
    note(f"friends see it in T3 as {name!r}; agents work in {paths.clone}")
    say()
    return apply.run_check(agent, args.skip_check)
