"""Steps several commands share: apply crewbox's settings, wait for T3, run the check.

Each step reads what is there, prints what it will change before changing it,
and reports "already done" when nothing needs to change. A step whose change
needs T3 to restart takes the command's restart gate (`restart.Gate`) and asks
it before writing anything, so a member who stops there leaves nothing half done.
"""

from __future__ import annotations

import json
import os

from . import t3settings
from .agentbox import Agentbox, managed_command
from .codexconfig import (PLAN_PROVIDER_ID, PROVIDER_ID, UnsupportedConfig, set_apps_false, set_key_provider,
                          set_plan_provider)
from .ui import CrewboxError, changed, done, note, path_join, plan, raw_text, shown, their_json, theirs, warn


def t3_status(agent: Agentbox) -> dict | None:
    """`t3 status --json`, or None when T3 is not installed or did not answer."""
    if not agent.has_command("t3"):
        return None
    result = agent.t3("status", "--json", timeout=60)
    try:
        return their_json(result.stdout)  # agentbox's `t3`
    except ValueError:
        return None


# Waits, as agentbox, until T3's server has recorded itself in server-runtime.json and
# answers there. Until then T3's CLI cannot reach it and refuses to change anything.
_WAIT_FOR_SERVER = r"""
import json, os, sys, time, urllib.request
path, deadline = sys.argv[1], time.monotonic() + float(sys.argv[2])
while time.monotonic() < deadline:
    try:
        with open(path) as f:
            state = json.load(f)
        os.kill(int(state["pid"]), 0)
        url = state["origin"].rstrip("/") + "/.well-known/t3/environment"
        with urllib.request.urlopen(url, timeout=5) as response:
            if response.status == 200:
                sys.exit(0)
    except Exception:
        pass
    time.sleep(1)
sys.exit(1)
"""
READY_TIMEOUT = 120


def wait_for_t3(agent: Agentbox) -> None:
    path = agent.path_in_home(".t3", "userdata", "server-runtime.json")
    result = agent.python(_WAIT_FOR_SERVER, [path, str(READY_TIMEOUT)], timeout=READY_TIMEOUT + 30)
    if result.returncode != 0:
        raise CrewboxError(f"T3's server did not come up within {READY_TIMEOUT} s. See `"
                           + managed_command(agent.user, agent.uid, agent.home, "/usr/bin/systemctl",
                                             ["--user", "status", "--no-pager", "t3code.service"]) + "`.")


def t3_service_active(agent: Agentbox) -> bool:
    result = agent.run(["systemctl", "--user", "is-active", "t3code.service"], timeout=30)
    return result.returncode == 0


def service_env(agent: Agentbox, entries: dict[str, str], *, label: str | None = None, gate=None) -> bool:
    """Set entries in ~/.t3/service.env (mode 600). Returns True if the file's content changed.

    `label` is what to print instead of the values (used for secrets). T3 reads the
    file only when it starts, so a content change asks `gate` first; the file is
    read again after that, since the gate may have waited for agent turns.
    """
    path = t3settings.service_env_path(agent.home)

    def compute() -> tuple[str, str, int | None]:
        current_text = t3settings.load_service_env(agent)
        mode = (agent.stat(path)[path] or {}).get("mode")
        return current_text, t3settings.upsert_service_env(current_text, entries), mode

    current_text, new_text, mode = compute()
    setting = shown(label or ", ".join(f"{k}={v}" for k, v in entries.items()))
    if new_text == current_text and mode == 0o600:
        done(f"{path} has {setting}")
        return False
    if new_text != current_text:
        plan(f"set {setting} in {path}")
    if mode not in (None, 0o600):
        plan(f"make {path} readable by {agent.user} only (mode {shown(format(mode, 'o'))} -> 600)")
    if gate is not None and new_text != current_text:
        gate.clear("T3 reads service.env only when it starts")
        current_text, new_text, mode = compute()
    t3settings.save_service_env(agent, new_text)
    changed(f"{path} updated")
    return new_text != current_text


def settings(agent: Agentbox, transform=None, what: str = "crewbox's settings", gate=None) -> bool:
    """Apply crewbox's settings.json changes (plus `transform`, if given). Returns True if it changed.

    The change needs a restart, so it asks `gate` before writing. The gate may wait
    for agent turns to finish, and someone may change a setting in T3 meanwhile, so
    the file is read and merged again after the gate, never written from the copy
    read before it.
    """
    path = t3settings.settings_path(agent.home)

    def compute() -> tuple[dict, list[str]]:
        current = t3settings.load(agent)
        new, changes = (transform(current) if transform else (current, []))
        new, crewbox_changes = t3settings.ensure_crewbox_settings(new)
        return new, changes + crewbox_changes

    new, changes = compute()
    if not changes:
        done(f"{path} has {shown(what)}")
        return False
    for change in changes:
        plan(f"settings.json: {shown(change)}")
    if gate is not None:
        gate.clear("T3 reads provider instances from settings.json when it starts")
        new, changes = compute()
        if not changes:
            done(f"{path} has {shown(what)} (changed by someone else meanwhile)")
            return False
    backup = t3settings.save(agent, new)
    changed(f"{path} updated" + (f" (backup: {shown(backup)})" if backup else ""))
    return True


def codex_configs(agent: Agentbox) -> None:
    """`[features] apps = false` in every Codex instance's config.toml."""
    for instance in t3settings.list_instances(t3settings.load(agent), agent.home):
        if instance.driver != t3settings.CODEX_DRIVER:
            continue
        if instance.managed:
            # crewbox's own words first. The label is agentbox's (an agent can add the instance):
            # inside crewbox's sentence it shows as it is, never as the start of crewbox's line.
            warn(f"T3 instance {instance.label} is a T3-managed Codex runtime; crewbox cannot turn its apps off. "
                 "`crewbox check` will fail it.")
            continue
        codex_config(agent, instance.home)
    from . import chatgptplan

    if chatgptplan.all_status(agent):
        chatgptplan.install_helper(agent)  # a newer crewbox's helper, where Codex runs it


def codex_config(agent: Agentbox, home: str) -> bool:
    path = path_join(home, "config.toml")
    where = shown(path)  # in agentbox's settings: its text
    text = raw_text(agent.read_file(path))  # config.toml, parsed and written back, never shown
    try:
        new_text, change = set_apps_false(text or "")
    except UnsupportedConfig as exc:
        raise CrewboxError(f"Codex's config {where}: {theirs(exc)}. Change it to a [features] table with apps = false "
                           "by hand.") from exc
    # crewbox's own words before the path, which is agentbox's (from its settings.json).
    if not change:
        done(f"Codex's config {where} has [features] apps = false")
        return False
    plan(f"set [features] apps = false in {where}")
    agent.makedirs(home)
    backup = agent.write_file(path, new_text, mode=0o600, backup=text is not None)
    changed(f"updated Codex's config {where}" + (f" (backup: {shown(backup)})" if backup else ""))
    return True


def codex_key_provider(agent: Agentbox, home: str) -> bool:
    """Route a Codex instance to crewbox's provider, which reads OPENAI_API_KEY. True if it changed."""
    path = path_join(home, "config.toml")
    where = shown(path)  # in agentbox's settings: its text
    text = raw_text(agent.read_file(path))  # config.toml, parsed and written back, never shown
    try:
        new_text, change = set_key_provider(text or "")
    except UnsupportedConfig as exc:
        raise CrewboxError(f"Codex's config {where}: {theirs(exc)}. The key is stored, but Codex won't use it until "
                           "this is fixed.") from exc
    if not change:
        done(f"Codex's config {where} routes Codex to the API-key provider {PROVIDER_ID}")
        return False
    plan(f"in Codex's config {where}: model_provider = \"{PROVIDER_ID}\", which reads the key from OPENAI_API_KEY "
         "(Codex's app-server reads no key from its environment otherwise)")
    agent.makedirs(home)
    backup = agent.write_file(path, new_text, mode=0o600, backup=text is not None)
    changed(f"updated Codex's config {where}" + (f" (backup: {shown(backup)})" if backup else ""))
    return True


def codex_plan_provider(agent: Agentbox, home: str, command: str, args: list[str], cwd: str) -> bool:
    """Route a Codex instance to crewbox's plan provider, whose token comes from the helper. True if it changed."""
    path = path_join(home, "config.toml")
    where = shown(path)  # in agentbox's settings: its text
    text = raw_text(agent.read_file(path))  # config.toml, parsed and written back, never shown
    try:
        new_text, change = set_plan_provider(text or "", command, args, cwd)
    except UnsupportedConfig as exc:
        raise CrewboxError(f"Codex's config {where}: {theirs(exc)}. The plan token is stored, but Codex won't use it "
                           "until this is fixed.") from exc
    if not change:
        done(f"Codex's config {where} gets Codex's token from crewbox's helper ({PLAN_PROVIDER_ID})")
        return False
    plan(f"in Codex's config {where}: model_provider = \"{PLAN_PROVIDER_ID}\", whose token comes from crewbox's helper "
         "(renewed when due, with no T3 restart)")
    agent.makedirs(home)
    backup = agent.write_file(path, new_text, mode=0o600, backup=text is not None)
    changed(f"updated Codex's config {where}" + (f" (backup: {shown(backup)})" if backup else ""))
    return True


def run_check(agent: Agentbox, skip: bool) -> int:
    if skip:
        note("skipped `crewbox check` (--skip-check); run it before letting friends in")
        return 0
    from .check import Check

    return Check(agent).run()
