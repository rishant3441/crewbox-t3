"""Read and write T3's settings.json and service.env for agentbox.

Pure functions (merge, instance list, service.env edit) are kept apart from the
few that touch files, so they can be unit tested. T3's own schemas are in
`packages/contracts/src/settings.ts` and `providerInstance.ts` of T3 Code.
"""

from __future__ import annotations

import base64
import copy
import json
import os
import re
from dataclasses import dataclass, field

from .agentbox import Agentbox
from .ui import Checked, CrewboxError, Theirs, checked, is_text, listed, matches, raw_data, shown, their_json, theirs

CLAUDE_DRIVER = "claudeAgent"
CODEX_DRIVER = "codex"

# Every Claude instance gets both: the first drops the claude.ai connectors,
# the second Claude Code's built-in claude-artifacts server.
CLAUDE_ENV = (
    ("ENABLE_CLAUDEAI_MCP_SERVERS", "false"),
    ("CLAUDE_CODE_DISABLE_ARTIFACT", "1"),
)

# Claude accounts on hosts sign in with a `claude setup-token` token, kept as
# this sensitive instance variable in T3's secret store, never in settings.json.
TOKEN_VAR = "CLAUDE_CODE_OAUTH_TOKEN"
# Instance variables that sign Claude Code in without a credentials file.
CLAUDE_SIGN_IN_VARS = (TOKEN_VAR, "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
# Claude on hosts signs in only with a setup-token token: these fail `check` anywhere,
# on any instance, in T3's secret store or in service.env.
FORBIDDEN_CLAUDE_VARS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
# Codex accounts on hosts sign in only with an OpenAI API key, kept as this
# sensitive instance variable in T3's secret store and read by crewbox's provider
# in config.toml (codexconfig.PROVIDER_ID).
CODEX_KEY_VAR = "OPENAI_API_KEY"
CODEX_SIGN_IN_VARS = (CODEX_KEY_VAR, "CODEX_API_KEY")

# T3 enables these two default instances when settings.json does not mention them.
DEFAULT_INSTANCES = {CLAUDE_DRIVER: CLAUDE_DRIVER, CODEX_DRIVER: CODEX_DRIVER}
# Drivers whose instances T3 leaves off unless turned on (DEFAULT_DISABLED_PROVIDER_DRIVERS
# in packages/contracts/src/settings.ts, T3 0.1.15). Grok instances never run.
DEFAULT_DISABLED_DRIVERS = frozenset({"cursor", "fx", "kiro", "muse", "pi", "opencode", "antigravity"})
NEVER_ENABLED_DRIVERS = frozenset({"grok"})

SERVICE_ENV_DEFAULTS = {"DO_NOT_TRACK": "1"}


def manifest_drivers(cache: dict) -> set[str]:
    """The drivers T3's model manifest has models for (`~/.t3/userdata/model-manifest.json`).

    T3 has no command that lists its drivers; the manifest is keyed by them.
    """
    manifest = cache.get("manifest") if isinstance(cache.get("manifest"), dict) else cache
    found: set[str] = set()
    for key in ("currentModels", "providers"):
        table = manifest.get(key) if isinstance(manifest, dict) else None
        if isinstance(table, dict):
            found |= {k for k in table if valid_instance_id(k)}
    return found


def unlisted_drivers(settings: dict, cache: dict) -> list[str]:
    """Drivers T3 knows that crewbox would miss.

    T3 gives every built-in driver a default instance named after it, on unless its
    driver is on DEFAULT_DISABLED_DRIVERS (T3 0.1.15's list), and `list_instances` sees
    one only when settings.json names it. A driver T3 added later would run unseen.
    """
    raw = settings.get("providerInstances")
    named = set(raw) if isinstance(raw, dict) else set()
    return sorted(manifest_drivers(cache) - named - set(DEFAULT_INSTANCES) - DEFAULT_DISABLED_DRIVERS
                  - NEVER_ENABLED_DRIVERS)


def unlisted_drivers_warning(drivers: list[str]) -> str:
    return (f"T3 knows driver(s) {listed(map(shown, drivers))}, which crewbox's list of drivers T3 leaves off (from T3 "
            "0.1.15) doesn't name and settings.json doesn't mention: T3 may run a default instance of each, "
            "and `crewbox check` can't test what it reaches. Turn each off in T3's settings (Providers); "
            "`check` then lists it")

# T3's own pattern for an instance id (packages/contracts/src/providerInstance.ts, at most 64 characters). Matched
# whole (fullmatch): `$` alone also matches before a final newline.
_INSTANCE_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,63}")
# T3's project and environment ids (UUIDs). Checked to this shape, one of agentbox's is still agentbox's.
T3_ID = r"[A-Za-z0-9_-]{1,128}"
# T3's thread ids are not all UUIDs: `t3 thread start` gives `mcp:<uuid>`, and T3 also makes `thread:subagent:<hex>`
# and percent-encoded delegated-task ids (apps/server/src/mcp/threadAccess.ts, provider-core IdAllocator.ts). No space
# and no backtick; checked, one is still agentbox's. Its log's name goes through thread_log_segment.
T3_THREAD_ID = r"[A-Za-z0-9_:%.-]{1,256}"


def valid_instance_id(instance_id) -> bool:
    """An id T3 accepts. Ids from agentbox's settings.json that aren't are never listed or printed."""
    return matches(_INSTANCE_ID, instance_id)


def checked_id(instance_id) -> str | None:
    """An instance id from agentbox's settings.json once it matches T3's pattern whole (ASCII letters, digits, `_`
    and `-`, at most 64), else None. It comes back a `ui.Checked`: plain text for crewbox's code,
    but agentbox's on the screen, never a word of crewbox's (an agent chooses it)."""
    return checked(instance_id, _INSTANCE_ID)


def invalid_instance_ids(settings: dict) -> list[str]:
    """providerInstances keys T3 wouldn't accept: only something that edits settings.json by hand writes them."""
    raw = settings.get("providerInstances")
    return sorted(k for k in raw if not valid_instance_id(k)) if isinstance(raw, dict) else []


def settings_path(agent_home: str) -> str:
    return os.path.join(agent_home, ".t3", "userdata", "settings.json")


def service_env_path(agent_home: str) -> str:
    return os.path.join(agent_home, ".t3", "service.env")


# --- T3's secret store --------------------------------------------------------------
# T3 keeps each sensitive value as the raw bytes of `<userdata>/secrets/<name>.bin`
# (mode 600, folder 700; apps/server/src/auth/ServerSecretStore.ts). A sensitive
# instance variable is stored under `provider-env-<b64url(instance id)>-<b64url(name)>`
# (settingsSecrets.ts), and settings.json holds only
# {"name", "value": "", "sensitive": true, "valueRedacted": true}. T3 reads the value
# from the store whenever it loads settings.json, which it watches.


def b64url(text: str) -> str:
    """Node's Buffer.toString("base64url"): URL-safe alphabet, no padding."""
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")


def secrets_dir(agent_home: str) -> str:
    return os.path.join(agent_home, ".t3", "userdata", "secrets")


def env_secret_prefix(instance_id: str) -> str:
    return f"provider-env-{b64url(instance_id)}-"


def env_secret_path(agent_home: str, instance_id: str, variable) -> str:
    """The file T3 keeps a variable's value in; the variable's name may be agentbox's (a Theirs): base64 of its raw
    text, so the path is crewbox's own ASCII."""
    raw = variable.raw if isinstance(variable, Theirs) else variable
    return os.path.join(secrets_dir(agent_home), f"{env_secret_prefix(instance_id)}{b64url(raw)}.bin")


# A GitHub token or app sign-in saved in T3's Settings → Source control & issues:
# `source-control-<b64url("github")>-<b64url(field)>[-<b64url(host)>]` for the
# fields `tokens` and `signIns` (apps/server/src/sourceControl/sourceControlHostSecrets.ts).
GITHUB_SETTINGS_SECRET_PREFIX = f"source-control-{b64url('github')}-"


# --- instances --------------------------------------------------------------------


@dataclass
class Instance:
    id: str
    driver: str
    display_name: str | None
    enabled: bool
    home: str  # the config folder: CLAUDE_CONFIG_DIR or CODEX_HOME
    implicit: bool = False  # a default instance settings.json does not mention
    managed: bool = False  # a Codex instance whose runtime T3 manages itself
    custom_home: bool = False  # T3 sets CLAUDE_CONFIG_DIR / CODEX_HOME for it
    config: dict = field(default_factory=dict)
    environment: list = field(default_factory=list)  # settings.json's entries, values as stored there
    project_enabled: tuple = ()  # projects whose settings turn it on, though it is off machine-wide

    @property
    def label(self) -> str:
        # The id and display name are agentbox's to write (an agent can add an instance to settings.json). The id is
        # checked against T3's own pattern where it is read (`checked_id`), and comes back a Checked: plain text, but
        # agentbox's on the screen, never a word of crewbox's (an early version counted it as one, so an id an
        # agent chose opened setup's WARN line and kept the display name after it inline). The display name is a
        # Theirs. A line puts crewbox's own words before a label ("T3 instance ..."),
        # so both stay inside crewbox's sentence; a line that didn't would show both below.
        return f"{self.id} ({shown(self.display_name)})" if self.display_name else f"{self.id}"

    def cli_env(self) -> dict[str, str]:
        """The variable that points the provider's own CLI at this instance's config folder."""
        if not self.custom_home:
            return {}
        return {"CLAUDE_CONFIG_DIR" if self.driver == CLAUDE_DRIVER else "CODEX_HOME": self.home}


def _expand(path, agent_home: str) -> Theirs:
    """A config folder: agentbox's text, from its settings.json or crewbox's default."""
    path = Theirs(path)
    if path == "~":
        return Theirs(agent_home)
    if path.startswith("~/"):
        return Theirs(agent_home).joinpath(path[2:])
    return path.normpath()


def _env_value(instance: dict, name: str):
    for entry in instance.get("environment") or []:
        if isinstance(entry, dict) and entry.get("name") == name and is_text(entry.get("value")):
            return entry["value"].strip() or None
    return None


def _enabled(instance: dict) -> bool:
    """T3's resolveProviderInstanceEnabled (packages/contracts/src/settings.ts, T3 0.1.15)."""
    driver = instance.get("driver")
    if driver in NEVER_ENABLED_DRIVERS:
        return False
    config = instance.get("config") if isinstance(instance.get("config"), dict) else {}
    config_enabled = config.get("enabled") if isinstance(config.get("enabled"), bool) else None
    if instance.get("enabled") is False or config_enabled is False:
        return False
    if isinstance(instance.get("enabled"), bool):
        return instance["enabled"]
    if config_enabled is not None:
        return config_enabled
    return driver not in DEFAULT_DISABLED_DRIVERS


def _project_enabled(settings: dict) -> dict[str, list[str]]:
    """Instance id -> the projects whose own settings turn it on (T3 runs it there, whatever it is machine-wide)."""
    found: dict[str, list[str]] = {}
    overrides = settings.get("projectSettingsOverrides")
    for project_id, override in (overrides.items() if isinstance(overrides, dict) else []):
        instances = override.get("providerInstances") if isinstance(override, dict) else None
        for instance_id, entry in (instances.items() if isinstance(instances, dict) else []):
            if isinstance(entry, dict) and entry.get("enabled") is True:
                found.setdefault(instance_id, []).append(project_id)
    return found


def list_instances(settings: dict, agent_home: str) -> list[Instance]:
    """Every provider instance settings.json names, plus T3's two default instances when it doesn't.

    Instances of drivers other than Claude and Codex are listed too, with no config
    folder, so `crewbox check` can fail what it cannot check. So is a
    default instance of another driver that only a project's settings turn on.
    """
    raw = settings.get("providerInstances")
    raw = raw if isinstance(raw, dict) else {}
    by_project = _project_enabled(settings)
    found: list[Instance] = []
    for key, instance in raw.items():
        instance_id = checked_id(key)
        if not isinstance(instance, dict) or instance_id is None:
            continue  # an id T3 refuses: `check` names it (invalid_instance_ids), nothing prints it in a command
        driver = instance.get("driver") if is_text(instance.get("driver")) and instance.get("driver") else "?"
        config = instance.get("config") if isinstance(instance.get("config"), dict) else {}
        environment = [e for e in instance.get("environment") or [] if isinstance(e, dict)]
        enabled = _enabled(instance)
        projects = tuple(by_project.get(instance_id, ())) if not enabled else ()
        if driver not in (CLAUDE_DRIVER, CODEX_DRIVER):
            found.append(Instance(id=instance_id, driver=driver, display_name=instance.get("displayName"),
                                  enabled=enabled, home="", config=config, environment=environment,
                                  project_enabled=projects))
            continue
        home_path = Theirs(config.get("homePath") or "").strip()
        variable = "CLAUDE_CONFIG_DIR" if driver == CLAUDE_DRIVER else "CODEX_HOME"
        custom = home_path or _env_value(instance, variable)
        home = custom or ("~/.claude" if driver == CLAUDE_DRIVER else "~/.codex")
        found.append(
            Instance(
                id=instance_id,
                driver=driver,
                display_name=instance.get("displayName"),
                enabled=enabled,
                home=_expand(home, agent_home),
                managed=driver == CODEX_DRIVER and config.get("setupMode") == "managed",
                custom_home=bool(custom),
                config=config,
                environment=environment,
                project_enabled=projects,
            )
        )
    for instance_id, driver in DEFAULT_INSTANCES.items():
        if instance_id not in raw:
            home = "~/.claude" if driver == CLAUDE_DRIVER else "~/.codex"
            found.append(
                Instance(
                    id=instance_id,
                    driver=driver,
                    display_name=None,
                    enabled=True,
                    home=_expand(home, agent_home),
                    implicit=True,
                )
            )
    for key, projects in by_project.items():
        instance_id = checked_id(key)
        if key not in raw and key not in DEFAULT_INSTANCES and instance_id is not None:
            # Another driver's default instance (its id is the driver's name), on for some projects.
            found.append(Instance(id=instance_id, driver=instance_id, display_name=None, enabled=False,
                                  home="", implicit=True, project_enabled=tuple(projects)))
    return found


def secret_entry(instance: Instance, variable: str) -> bool:
    """Whether settings.json keeps `variable` for this instance as a sensitive, stored value."""
    return any(e.get("name") == variable and e.get("sensitive") is True and e.get("valueRedacted") is True
               for e in instance.environment)


def plain_value(instance: Instance, variable: str) -> str | None:
    """A non-empty value written into settings.json itself for `variable`, if any."""
    for entry in instance.environment:
        if entry.get("name") == variable and is_text(entry.get("value")) and entry["value"].strip():
            return entry["value"]
    return None


def ensure_secret_env(settings: dict, instance_id: str, variable: str) -> tuple[dict, list[str]]:
    """Make `variable` a sensitive variable of the instance whose value T3 keeps in its secret store.

    Any other entry with that name (a plain value, say) is replaced; every other key is kept.
    """
    new = copy.deepcopy(settings)
    instances = new.get("providerInstances")
    if not isinstance(instances, dict) or not isinstance(instances.get(instance_id), dict):
        raise CrewboxError(f"settings.json has no instance {shown(instance_id)}.")
    instance = instances[instance_id]
    environment = instance.get("environment")
    if not isinstance(environment, list):
        environment = instance["environment"] = []
    wanted = {"name": variable, "value": "", "sensitive": True, "valueRedacted": True}
    matches = [e for e in environment if isinstance(e, dict) and e.get("name") == variable]
    if matches == [wanted]:
        return new, []
    environment[:] = [e for e in environment if not (isinstance(e, dict) and e.get("name") == variable)]
    environment.append(wanted)
    return new, [f"{instance_id}: keep {variable} in T3's secret store (a sensitive variable)"]


def remove_env(settings: dict, instance_id: str, variable: str) -> tuple[dict, list[str]]:
    """The instance without any entry for `variable`; every other key is kept."""
    new = copy.deepcopy(settings)
    instance = (new.get("providerInstances") or {}).get(instance_id)
    environment = instance.get("environment") if isinstance(instance, dict) else None
    if not isinstance(environment, list):
        return new, []
    kept = [e for e in environment if not (isinstance(e, dict) and e.get("name") == variable)]
    if len(kept) == len(environment):
        return new, []
    environment[:] = kept
    return new, [f"{instance_id}: remove {variable}"]


def claude_env_problems(settings: dict, instance_id: str) -> list[str]:
    """What is missing from a Claude instance's variables; empty when both are set as plain values."""
    instance = (settings.get("providerInstances") or {}).get(instance_id)
    if not isinstance(instance, dict):
        return [f"{name} is not set" for name, _ in CLAUDE_ENV]
    problems = []
    entries = [e for e in instance.get("environment") or [] if isinstance(e, dict)]
    for name, value in CLAUDE_ENV:
        matches = [e for e in entries if e.get("name") == name]
        if not matches:
            problems.append(f"{name} is not set")
        elif any(e.get("sensitive") or e.get("value") != value for e in matches):
            problems.append(f"{name} is not the plain value {value!r}")
    return problems


def _ensure_claude_env(instance: dict) -> list[str]:
    changes = []
    environment = instance.get("environment")
    if not isinstance(environment, list):
        environment = []
        instance["environment"] = environment
    for name, value in CLAUDE_ENV:
        matches = [e for e in environment if isinstance(e, dict) and e.get("name") == name]
        if not matches:
            environment.append({"name": name, "value": value, "sensitive": False})
            changes.append(f"set {name}={value}")
            continue
        for entry in matches:
            if entry.get("value") != value or entry.get("sensitive") or "valueRedacted" in entry or "secret" in entry:
                entry.clear()
                entry.update({"name": name, "value": value, "sensitive": False})
                changes.append(f"made {name}={value} a plain value")
    return changes


def ensure_crewbox_settings(settings: dict) -> tuple[dict, list[str]]:
    """Merge crewbox's settings into T3's; every other key is kept as it was."""
    new = copy.deepcopy(settings)
    changes: list[str] = []
    if new.get("linkedEnvironmentsEnabled") is not True:
        new["linkedEnvironmentsEnabled"] = True
        changes.append("turn on linked environments (linkedEnvironmentsEnabled)")
    instances = new.get("providerInstances")
    if not isinstance(instances, dict):
        instances = {}
        new["providerInstances"] = instances
    if CLAUDE_DRIVER not in instances:
        instances[CLAUDE_DRIVER] = {"driver": CLAUDE_DRIVER}
    for instance_id, instance in instances.items():
        if isinstance(instance, dict) and instance.get("driver") == CLAUDE_DRIVER:
            for change in _ensure_claude_env(instance):
                changes.append(f"{instance_id}: {change}")
    return new, changes


def _slug(name) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str.lower(str.strip(name))).strip("_")[:48]


def made_slug(slug) -> bool:
    """Whether an instance id's part after `<driver>_` is one `instance_id_for` makes for a name,
    so `--as` and `logout` reach it by that name (a Checked is compared as plain text, never shown)."""
    return isinstance(slug, str) and bool(slug) and _slug(slug) == slug


def instance_id_for(driver: str, name: str | None) -> str:
    """T3's own naming: the driver for the default, `<driver>_<slug>` for a named one."""
    if not name:
        return driver
    slug = _slug(name)
    if not slug:
        raise CrewboxError(f"--as {name!r} needs at least one letter or digit.")
    instance_id = f"{driver}_{slug}"
    if not valid_instance_id(instance_id):
        raise CrewboxError(f"--as {name!r} does not make a valid T3 instance id.")
    # A name `logout --choose` took from agentbox's data makes an id (and a folder) that is still agentbox's.
    return Checked(instance_id) if isinstance(name, Checked) else instance_id


def ensure_named_instance(settings: dict, driver: str, instance_id: str, display_name: str,
                          home: str) -> tuple[dict, list[str]]:
    """Add or correct a named instance with its own config folder."""
    new = copy.deepcopy(settings)
    instances = new.setdefault("providerInstances", {})
    instance = instances.get(instance_id)
    changes: list[str] = []
    if instance is None:
        instance = {"driver": driver, "displayName": display_name, "enabled": True}
        instance["config"] = {"homePath": home} if driver == CLAUDE_DRIVER else {
            "setupMode": "existing", "homePath": home}
        instances[instance_id] = instance
        changes.append(f"add {driver} instance {instance_id} ({display_name}) using {home}")
    else:
        if instance.get("driver") != driver:
            raise CrewboxError(
                f"T3 already has an instance {instance_id} for {instance.get('driver')}, not {driver}."
            )
        config = instance.setdefault("config", {})
        if config.get("homePath") != home:
            raise CrewboxError(
                f"Instance {instance_id} already exists with config folder {config.get('homePath')!r}, "
                f"not {home}. crewbox leaves it alone; pick another --as name."
            )
        if instance.get("enabled") is False or config.get("enabled") is False:
            raise CrewboxError(f"Instance {instance_id} exists but is turned off in T3. Turn it on there first.")
    if driver == CLAUDE_DRIVER:
        for change in _ensure_claude_env(instance):
            changes.append(f"{instance_id}: {change}")
    return new, changes


# --- service.env ------------------------------------------------------------------

_SERVICE_ENV_KEY = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")


def _raw_file(text) -> str:
    """service.env's text (agentbox's), raw: to parse it or write it back, never for the screen."""
    return text.raw if isinstance(text, Theirs) else (text or "")


def parse_service_env(text) -> dict:
    """service.env's settings: the names (a strict pattern) as crewbox's text, each value agentbox's."""
    values: dict = {}
    for line in _raw_file(text).splitlines():
        match = _SERVICE_ENV_KEY.match(line)
        if not match:
            continue
        value = line[match.end():].strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[match.group(1)] = Theirs(value)
    return values


def remove_service_env(text: str, names) -> str:
    """service.env without any line that sets one of `names`; every other line is kept."""
    kept = []
    for line in _raw_file(text).split("\n"):
        match = _SERVICE_ENV_KEY.match(line)
        if match and match.group(1) in names:
            continue
        kept.append(line)
    return "\n".join(kept)


def env_entry_names(instance: Instance, names) -> list[str]:
    """Which of `names` the instance has an entry for in settings.json, plain or sensitive."""
    return [n for n in names if any(e.get("name") == n for e in instance.environment)]


def upsert_service_env(text: str, entries: dict[str, str]) -> str:
    """Set entries in service.env and keep every other line, as T3's own upsertServiceEnv does."""
    written: set[str] = set()
    lines: list[str] = []
    for line in _raw_file(text).split("\n"):
        match = _SERVICE_ENV_KEY.match(line)
        key = match.group(1) if match else None
        if key is None or key not in entries:
            lines.append(line)
            continue
        if key in written:
            continue
        written.add(key)
        lines.append(f"{key}={_raw_file(entries[key])}")
    while lines and lines[-1] == "":
        lines.pop()
    for key, value in entries.items():
        if key not in written:
            lines.append(f"{key}={_raw_file(value)}")
    return "\n".join(lines) + "\n" if lines else ""


# --- files ------------------------------------------------------------------------


def dumps(settings: dict) -> str:
    """settings.json's text, to write it back: its raw text (`raw_data`), never for the screen."""
    return json.dumps(raw_data(settings), indent=2, ensure_ascii=False) + "\n"


def load(agent: Agentbox) -> dict:
    """T3's settings.json as a dict; {} when T3 has not written one yet."""
    text = agent.read_file(settings_path(agent.home))
    if text is None or not text.strip():
        return {}
    try:
        settings = their_json(text)  # Every string in it is agentbox's text
    except ValueError as exc:
        raise CrewboxError(
            f"{settings_path(agent.home)} is not plain JSON ({theirs(exc)}); crewbox will not rewrite it. "
            "Fix or simplify it by hand, then run this again."
        ) from exc
    if not isinstance(settings, dict):
        raise CrewboxError(f"{settings_path(agent.home)} does not hold a JSON object.")
    return settings


def save(agent: Agentbox, settings: dict) -> str | None:
    """Write settings.json after backing up the current file. Returns the backup path."""
    return agent.write_file(settings_path(agent.home), dumps(settings), mode=0o600, backup=True)


def load_service_env(agent: Agentbox):
    """service.env's text, agentbox's (a Theirs), or "" when there is none."""
    return agent.read_file(service_env_path(agent.home)) or ""


def save_service_env(agent: Agentbox, text) -> None:
    agent.write_file(service_env_path(agent.home), _raw_file(text), mode=0o600)


def restart_t3(agent: Agentbox) -> str:
    result = agent.t3("service", "restart", timeout=180)
    if result.returncode != 0:
        raise CrewboxError(f"`t3 service restart` failed: {theirs(result.stderr or result.stdout)}")
    return result.stdout.strip()
