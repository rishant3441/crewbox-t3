"""`crewbox logout <name>`: remove a friend's account from this host.

It removes every instance `crewbox login claude|codex --as <name>` made for that
name (Claude, Codex or both) from T3's settings, and deletes each one's config
folder, `~agentbox/.claude-<name>` or `~agentbox/.codex-<name>`, and its values
in T3's secret store (a Claude token). It asks first (`--yes` answers for you),
refuses T3's default instances (this host's own accounts), and restarts T3 under
the restart rule.

Deleting a folder only removes the sign-in from this host; a copy an agent took
still works, and signing out doesn't revoke it. So a sign-in
kept in a file is signed out first with the CLI's own command (`claude auth
logout`, `codex logout`) for that folder, and the friend is told where to revoke
what was there from their account (`revoke.py`): a Claude token, an
OpenAI API key, or a ChatGPT sign-in, for which OpenAI has no revoke page.

A ChatGPT plan token is revoked by crewbox itself: its helper calls OpenAI's
revocation endpoint with the refresh token, tries the access token until OpenAI
refuses it (`token_revoked`; up to 30 s), and deletes the record. The friend
is still told the way to be sure, ChatGPT's Remove access, and that the Usage
page's switch doesn't revoke.
"""

from __future__ import annotations

import copy
import os
import shlex

from . import apply, chatgptplan, providers, revoke, t3settings
from .agentbox import Agentbox
from .restart import Gate
from .ui import (CrewboxError, Theirs, ask, changed, checked, confirm, done, heading, is_interactive, listed, normpath,
                 path_join, plan, say, shown, theirs, warn)

FOLDER_PREFIX = {t3settings.CLAUDE_DRIVER: ".claude-", t3settings.CODEX_DRIVER: ".codex-"}
DEFAULT_WORDS = {"claude", "codex", "claudeagent"}
LOGOUT_ARGV = {t3settings.CLAUDE_DRIVER: ["claude", "auth", "logout"], t3settings.CODEX_DRIVER: ["codex", "logout"]}

# Run as agentbox: delete one instance's values in T3's secret store: only files
# provider-env-<b64url(instance id)>-<b64url(variable name)>.bin directly inside the
# secrets folder. `-` is also a base64url letter, so the rest of the name must decode
# to a variable name, or another instance's id that starts the same way could match.
_DELETE_SECRETS = r"""
import base64, binascii, os, re, stat, sys
folder, prefix = sys.argv[1], sys.argv[2]
if not prefix.startswith("provider-env-") or not prefix.endswith("-") or "/" in prefix:
    print("refused"); sys.exit(2)

def variable(rest):
    try:
        name = base64.urlsafe_b64decode(rest + "=" * (-len(rest) % 4)).decode("ascii")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return name if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) else None

try:
    names = os.listdir(folder)
except FileNotFoundError:
    names = []
deleted = 0
for name in sorted(names):
    path = os.path.join(folder, name)
    if (name.startswith(prefix) and name.endswith(".bin") and variable(name[len(prefix):-4])
            and stat.S_ISREG(os.lstat(path).st_mode)):
        os.unlink(path)
        deleted += 1
print(deleted)
"""

# Run as agentbox: delete one config folder, only if it is a real folder named
# .claude-<x> or .codex-<x> directly inside agentbox's home.
_DELETE_FOLDER = r"""
import os, shutil, stat, sys, time
home, path = sys.argv[1], sys.argv[2]
name = os.path.basename(path)
if os.path.dirname(path) != home or not (name.startswith(".claude-") or name.startswith(".codex-")):
    print("refused: not a .claude-<name> or .codex-<name> folder in " + home)
    sys.exit(2)
try:
    st = os.lstat(path)
except FileNotFoundError:
    print("absent")
    sys.exit(0)
if not stat.S_ISDIR(st.st_mode):
    print("refused: not a folder (a link or a file)")
    sys.exit(2)


def gone(function, name, error):
    # A file that vanished meanwhile is deleted already: a Codex T3 still ran removes its
    # SQLite `-wal` file when it stops.
    error = error[1] if isinstance(error, tuple) else error
    if not isinstance(error, FileNotFoundError):
        raise error


for attempt in range(3):
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=gone)
    else:
        shutil.rmtree(path, onerror=gone)
    if not os.path.lexists(path):
        print("deleted")
        sys.exit(0)
    time.sleep(1)  # something wrote into it again; try once more
print("still there after three tries: something is writing into it")
sys.exit(1)
"""


def find_targets(settings: dict, agent_home: str, name: str) -> list[t3settings.Instance]:
    """The instances `logout <name>` removes; raises CrewboxError for anything it refuses.

    `name` is the name given to `login --as`, or an instance id. An empty list means
    there is nothing by that name (already removed, or never added).
    """
    text = name.strip()
    if not text:
        raise CrewboxError("Name the friend whose account to remove, as given to `crewbox login --as`.")
    instances = t3settings.list_instances(settings, agent_home)
    if text.lower() in DEFAULT_WORDS or text in t3settings.DEFAULT_INSTANCES:
        raise CrewboxError(
            f"{text!r} is this host's own account (T3's default instance), which `crewbox logout` never "
            "removes. It removes only friends' accounts added with `crewbox login --as <name>`."
        )
    wanted = {text}
    for driver in (t3settings.CLAUDE_DRIVER, t3settings.CODEX_DRIVER):
        try:
            wanted.add(t3settings.instance_id_for(driver, text))
        except CrewboxError:
            pass
    targets = [i for i in instances if i.id in wanted and not i.implicit and i.driver in FOLDER_PREFIX]
    staying = [i for i in instances if i not in targets]
    for instance in targets:
        if instance.id in t3settings.DEFAULT_INSTANCES:
            raise CrewboxError(f"T3 instance {instance.label} is this host's own account (T3's default instance); "
                               "`crewbox logout` never removes it.")
        expected_dir = os.path.normpath(agent_home)
        folder = normpath(Theirs(instance.home))  # agentbox's settings: compared, never shown raw
        base = folder.basename()
        prefix = FOLDER_PREFIX[instance.driver]
        if (not instance.custom_home or folder.dirname() != expected_dir
                or not base.startswith(prefix) or base == prefix):
            raise CrewboxError(
                f"T3 instance {instance.label} keeps its sign-in in {shown(instance.home)}, not in a {prefix}<name> "
                f"folder in {agent_home}, so crewbox did not make it and will not delete that folder. Nothing was "
                "removed. Remove the instance in T3's settings instead."
            )
        shared = [i.label for i in staying if normpath(i.home) == folder]
        if shared:
            raise CrewboxError(f"The folder {shown(instance.home)} is also the config folder of {listed(shared)}, so "
                               "crewbox will not delete it. Nothing was removed.")
    return targets


def remove_instances(settings: dict, instance_ids: list[str]) -> tuple[dict, list[str]]:
    """settings.json without those instances; every other key is kept."""
    new = copy.deepcopy(settings)
    instances = new.get("providerInstances") or {}
    changes = []
    for instance_id in instance_ids:
        if instance_id in instances:
            del instances[instance_id]
            changes.append(f"remove instance {instance_id}")
    return new, changes


def leftover_folders(agent_home: str, name: str) -> list[str]:
    """The folders `login --as <name>` would have made, for a name with no instance left."""
    folders = []
    for driver, prefix in FOLDER_PREFIX.items():
        try:
            slug = t3settings.instance_id_for(driver, name)[len(driver) + 1:]
        except CrewboxError:
            continue
        folders.append(path_join(agent_home, prefix + slug))  # A Checked when `name` is one (`--choose`)
    return folders


def delete_folder(agent: Agentbox, folder: str) -> None:
    result = agent.python(_DELETE_FOLDER, [os.path.normpath(agent.home), folder])
    outcome = (result.stdout or "").strip()
    where = shown(folder)  # an instance's folder, from T3's settings
    if result.returncode != 0:
        raise CrewboxError(f"Could not delete {where}: {theirs(outcome or result.stderr)}")
    if outcome == "absent":
        done(f"the folder {where} is gone")  # crewbox's own words before agentbox's path
    else:
        changed(f"deleted {where}")


def sign_out(agent: Agentbox, instance: t3settings.Instance) -> bool:
    """The CLI's own sign-out for this instance's folder, if a sign-in file is there. False if one stays."""
    credentials = path_join(instance.home, providers.CREDENTIAL_FILES[instance.driver])
    if agent.stat(credentials)[credentials] is None:
        return True
    argv = LOGOUT_ARGV[instance.driver]
    try:
        result = agent.run(argv, env=instance.cli_env(), timeout=120, no_stdin=True)
        code = result.returncode
    except CrewboxError:
        code = None
    if agent.stat(credentials)[credentials] is None:
        changed(f"signed {instance.label} out (`{shlex.join(argv)}`)")
        return True
    warn(f"`{shlex.join(argv)}` for {instance.label} " + ("did not finish" if code is None else f"exited {code}") +
         "; the sign-in is deleted from this host with its folder, but was not signed out")
    return False


def delete_secrets(agent: Agentbox, instance: t3settings.Instance) -> None:
    prefix = t3settings.env_secret_prefix(instance.id)
    result = agent.python(_DELETE_SECRETS, [t3settings.secrets_dir(agent.home), prefix])
    if result.returncode != 0:
        raise CrewboxError(f"Could not delete {instance.label}'s values in T3's secret store.")
    count = int(checked((result.stdout or "0").strip(), r"[0-9]{1,9}") or 0)  # the helper's count, digits only
    if count:
        changed(f"deleted {count} value(s) of {instance.label} from T3's secret store")


def revoke_steps(agent: Agentbox, instance: t3settings.Instance) -> list[str]:
    """Where the friend revokes what this instance held. Read before anything is removed."""
    if instance.driver == t3settings.CLAUDE_DRIVER:
        return [f"Claude: {revoke.claude_token('the token (or sign-in) made for this host')}"]
    steps = []
    if (t3settings.secret_entry(instance, t3settings.CODEX_KEY_VAR)
            or t3settings.plain_value(instance, t3settings.CODEX_KEY_VAR)):
        steps.append(f"OpenAI API key: {revoke.openai_key()}")
    auth = path_join(instance.home, providers.CREDENTIAL_FILES[instance.driver])
    if agent.stat(auth)[auth] is not None:
        said, chatgpt = providers.codex_sign_in_kind(agent, instance)
        if said == "an OpenAI API key" and not chatgpt:
            steps.append(f"OpenAI API key (in auth.json): {revoke.openai_key('that key')}")
        else:
            steps.append(f"ChatGPT sign-in: {revoke.chatgpt()}")
    return steps


def plan_records(agent: Agentbox, instance_ids: list[str]) -> list[str]:
    """Which of these Codex instance ids have a plan token in crewbox's store."""
    ids = [i for i in instance_ids if i == t3settings.CODEX_DRIVER or i.startswith(f"{t3settings.CODEX_DRIVER}_")]
    if not ids:
        return []
    records = chatgptplan.all_status(agent)
    return [i for i in ids if (records.get(i) or {}).get("present")]


def revoke_plan(agent: Agentbox, instance_id: str) -> str:
    """Revoke and delete one plan token; the line that tells the friend what happened and how to be sure.

    Without a 200 from the revocation endpoint the record stays: `check` fails it
    as a token whose instance is gone, and this command, run again, tries again.
    """
    result = chatgptplan.helper(agent, "revoke", instance_id)
    # The id is agentbox's to write, so the command that tries again finds the account itself.
    what = revoke.chatgpt_plan_revoked(result, "crewbox logout --choose")
    # crewbox's own words first; the id, agentbox's (an agent may have written it), inside them.
    changed(f"the ChatGPT plan token of instance {instance_id}: {what}")
    return f"ChatGPT plan token: {what}. {revoke.chatgpt_plan()}"


def choosable(agent: Agentbox, settings: dict) -> list:
    """The names of friends' accounts this command removes: each friend's instance's, and each
    ChatGPT plan token's whose instance T3 no longer has. Each is agentbox's to write (an instance id): a Checked,
    shown as agentbox's, never put in a command."""
    names = []
    for instance in t3settings.list_instances(settings, agent.home):
        if instance.implicit or instance.driver not in FOLDER_PREFIX or instance.id in t3settings.DEFAULT_INSTANCES:
            continue
        if instance.id.startswith(f"{instance.driver}_"):
            names.append(instance.id[len(instance.driver) + 1:])
    # Only a name `logout <name>` reaches (an id `--as` makes for it), so the pick can be removed.
    names = [name for name in names if t3settings.made_slug(name)]
    known = {i.id for i in t3settings.list_instances(settings, agent.home)}
    try:
        records = chatgptplan.all_status(agent)
    except CrewboxError:
        records = {}
    for instance_id, facts in records.items():
        if (facts or {}).get("present") and instance_id not in known \
                and instance_id.startswith(f"{t3settings.CODEX_DRIVER}_"):
            if t3settings.made_slug(instance_id[len(t3settings.CODEX_DRIVER) + 1:]):
                names.append(instance_id[len(t3settings.CODEX_DRIVER) + 1:])
    out = []
    for name in names:
        if name.lower() not in DEFAULT_WORDS and name not in out:  # a Checked compares as plain text
            out.append(name)
    return out


def choose(agent: Agentbox, settings: dict):
    """Which friend's account `crewbox logout --choose` removes, picked by its number, so no command crewbox
    prints holds a name from agentbox's data (the rule: crewbox never prints a command that contains anything an
    agent chose)."""
    if not is_interactive():
        raise CrewboxError("`crewbox logout --choose` asks which account to remove, so it needs a terminal.")
    names = choosable(agent, settings)
    if not names:
        raise CrewboxError("There is no friend's account on this host to remove. Nothing was changed.")
    say("Friends' accounts on this host:")
    for number, name in enumerate(names, start=1):
        say(f"  {number}  the account named {name}")
    while True:
        answer = ask("Which one? Enter its number:")
        if answer.isdecimal() and answer.isascii() and 1 <= int(answer) <= len(names):
            return names[int(answer) - 1]
        say(f"  Enter a number from 1 to {len(names)}.")


def main(args) -> int:
    agent = Agentbox.lookup()
    agent.require()
    if getattr(args, "choose", False) is True:
        if args.name:
            raise CrewboxError("Give a name or --choose, not both. Nothing was changed.")
        name = choose(agent, t3settings.load(agent)).strip()
    elif not (args.name or "").strip():
        raise CrewboxError("Name the friend's account to remove (`crewbox logout <name>`), or let crewbox list them "
                           "by number: `crewbox logout --choose`.")
    else:
        name = args.name.strip()
    heading(f"Remove {name}'s account from {agent.user}")
    settings = t3settings.load(agent)
    targets = find_targets(settings, agent.home, name)
    if not targets:
        candidates = leftover_folders(agent.home, name)
        found = agent.stat(*candidates) if candidates else {}
        leftovers = [path for path in candidates if found.get(path) is not None]  # crewbox's own paths
        try:
            orphans = plan_records(agent, [t3settings.instance_id_for(t3settings.CODEX_DRIVER, name)])
        except CrewboxError:
            orphans = []
        if not leftovers and not orphans:
            named = [i.label for i in t3settings.list_instances(settings, agent.home)
                     if i.id not in t3settings.DEFAULT_INSTANCES]
            done(f"there is no account named {name!r} on this host")
            if named:
                say(f"        Friends' accounts here: {', '.join(named)}")
            return 0
        for folder in leftovers:
            plan(f"delete {folder}, left from an earlier removal (T3 no longer lists it)")
        for instance_id in orphans:
            plan(f"revoke {shown(instance_id)}'s ChatGPT plan token, left from an earlier removal, and delete it")
        if not confirm(f"Remove {len(leftovers) + len(orphans)} leftover(s)?", args.yes):
            raise CrewboxError("Nothing was removed.")
        for folder in leftovers:
            delete_folder(agent, folder)
        lines = [revoke_plan(agent, instance_id) for instance_id in orphans]
        for line in lines:
            say(f"  - {line}")
        return 0

    plans = plan_records(agent, [i.id for i in targets])
    for instance in targets:
        if instance.id in plans:
            plan(f"revoke {instance.label}'s ChatGPT plan token with OpenAI, and delete it from "
                 f"{chatgptplan.store(agent)}")
        plan(f"sign {instance.label} out, if a sign-in file is in {shown(instance.home)}")
        plan(f"remove {instance.label} from T3, with its values in T3's secret store")
        plan(f"delete {shown(instance.home)}, and the sign-in in it")
    say("        Threads that used it stay in T3, but cannot run on it any more.")
    if not confirm(f"Remove {name}'s account(s) from this host?", args.yes):
        raise CrewboxError("Nothing was removed.")
    gate = Gate(agent, args.restart_now)
    ids = [i.id for i in targets]
    steps = [step for instance in targets for step in revoke_steps(agent, instance)]

    def remove(current):
        return remove_instances(current, ids)

    gate.clear("T3 forgets the removed instance only when it restarts")
    for instance in targets:
        if instance.id in plans:
            steps.append(revoke_plan(agent, instance.id))
        sign_out(agent, instance)
    settings_changed = apply.settings(agent, remove, f"no instance named {name}", gate)
    try:
        for instance in targets:
            delete_secrets(agent, instance)
    finally:
        # Even when a deletion fails: else T3 keeps the removed instance until something restarts it.
        if settings_changed:
            gate.restart("T3 forgets the removed instance only when it restarts")
    # After the restart: until then T3 may still run the instance's CLI in its folder.
    for instance in targets:
        delete_folder(agent, normpath(instance.home))
    say()
    say(f"Removed from this host. {revoke.NOT_REVOKED}: what was signed in still works wherever a copy is, and an")
    say(f"agent could have copied it before now. So {name} should also revoke it from their account:")
    for step in steps or ["Nothing was signed in, so there is nothing to revoke."]:
        say(f"  - {step}")
    return 0
