"""`sudo crewbox server setup`: make this host the group's server (SPEC.md, Commands).

The only crewbox command that runs as root, apart from `ports apply`. Its root steps
("server setup"):
create agentbox, set both home folders to 700, enable lingering, confirm agentbox is
in no privileged group, then the agentbox firewall (`firewall`),
tailscaled's socket closed to agentbox, other accounts' processes
hidden from it (`hidepid`), no cron or at jobs for it (`jobs`),
and its services' limits (`limits`). Each says what it will change first,
and a second run reports each as already done. Everything after that runs as
agentbox through `sudo -u agentbox`. `crewbox changes` lists every one of them.

An `agentbox` that already exists is checked before anything trusts it:
a uid in the range for people, its own home and primary group, and no password.
"""

from __future__ import annotations

import grp
import os
import pwd
import stat
import subprocess
import time

from . import (AGENT_USER, apply, firewall, hidepid, hostinfo, jobs, launcher, limits, ports, providers, sshd,
               t3settings)
from .agentbox import Agentbox, system_program
from .restart import Gate
from .ui import CrewboxError, changed, confirm, done, heading, is_interactive, note, plan, say, shown, theirs, warn

INSTALLERS = (
    # (name, command, installer, variables): the vendors' own installers, as they were first tested.
    ("T3 Code", "t3", "curl -fsSL https://t3.codes/install.sh | sh", {}),
    ("Claude Code", "claude", "curl -fsSL https://claude.ai/install.sh | bash", {}),
    # Without it, the installer stops at "Start Codex now? [y/N]".
    ("Codex", "codex", "curl -fsSL https://chatgpt.com/codex/install.sh | sh", {"CODEX_NON_INTERACTIVE": "1"}),
)
# The uids useradd gives people (UID_MIN in /etc/login.defs); 65534 is `nobody`.
UID_MIN = 1000
NOBODY_UID = 65534
INSTALL_TIMEOUT = 900
LINGER_DIR = "/var/lib/systemd/linger"


def _root(cmd: list[str]) -> None:
    say(f"  run   {' '.join(cmd)}")
    result = subprocess.run([system_program(cmd[0]), *cmd[1:]])
    if result.returncode != 0:
        raise CrewboxError(f"`{' '.join(cmd)}` failed (exit {result.returncode}).")


# --- the four root steps -------------------------------------------------------------


def password_status(user: str) -> str:
    """The second field of `passwd -S`: L (locked), NP (empty) or P (usable). Never reads /etc/shadow itself."""
    result = subprocess.run([system_program("passwd"), "-S", user], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True)
    fields = result.stdout.split()
    return fields[1] if result.returncode == 0 and len(fields) > 1 else "?"


def existing_account_problems(entry: pwd.struct_passwd, group_name: str, home_uid: int | None,
                              password: str) -> list[tuple[str, str]]:
    """(what is wrong, the owner's fix) for an agentbox crewbox did not create."""
    problems = []
    if entry.pw_uid < UID_MIN or entry.pw_uid == NOBODY_UID:
        problems.append((f"its uid {entry.pw_uid} is not in the range for people (from {UID_MIN}, not {NOBODY_UID})",
                         f"sudo userdel -r {AGENT_USER}   # after checking nothing in it is needed; setup recreates it"))
    if home_uid is None:
        problems.append((f"its home {entry.pw_dir} doesn't exist", f"sudo mkhomedir_helper {AGENT_USER}"))
    elif home_uid != entry.pw_uid:
        problems.append((f"its home {entry.pw_dir} belongs to uid {home_uid}, not to it",
                         f"sudo userdel {AGENT_USER}   # and pick another home; setup recreates it"))
    if group_name != AGENT_USER:
        problems.append((f"its primary group is {group_name}, not its own group {AGENT_USER}",
                         f"sudo groupadd -f {AGENT_USER} && sudo usermod -g {AGENT_USER} {AGENT_USER}"))
    if password != "L":
        what = {"P": "it has a password", "NP": "it has an empty password"}.get(password, "its password state is unknown")
        problems.append((f"{what} (`passwd -S`: {password})", f"sudo passwd -l {AGENT_USER}"))
    return problems


def create_agentbox() -> bool:
    """Create agentbox, or check the one that exists. Returns True if this run created it."""
    try:
        entry = pwd.getpwnam(AGENT_USER)
    except KeyError:
        entry = None
    if entry is not None:
        try:
            group_name = grp.getgrgid(entry.pw_gid).gr_name
        except KeyError:
            group_name = str(entry.pw_gid)
        try:
            home_uid = os.stat(entry.pw_dir).st_uid
        except OSError:
            home_uid = None
        problems = existing_account_problems(entry, group_name, home_uid, password_status(AGENT_USER))
        if problems:
            raise CrewboxError(
                f"The account {AGENT_USER} exists, but crewbox can't use it as it is: "
                + "; ".join(what for what, _ in problems)
                + ". Nothing was changed. Fix it with these commands, then run setup again:",
                lines=[fix for _, fix in problems],
            )
        done(f"account {AGENT_USER} exists (uid {entry.pw_uid}, its own group, no password)")
        return False
    plan(f"create the account {AGENT_USER}, with its own group and home folder, and no password")
    _root(["useradd", "--create-home", "--shell", "/bin/bash", "--user-group", AGENT_USER])
    changed(f"created {AGENT_USER}")
    return True


def _lock_home(home: str, owner: str, ask: bool, assume_yes: bool) -> None:
    mode = stat.S_IMODE(os.stat(home).st_mode)
    if mode & 0o077 == 0:
        done(f"{home} is private to {owner} (mode {mode:o})")
        return
    plan(f"make {home} private to {owner} (mode {mode:o} -> 700), so {AGENT_USER} cannot look inside")
    if ask and not confirm(f"Lock the home folder {home}?", assume_yes):
        warn(f"left {home} as it is; `crewbox check` will fail its home-folder rows until it is 700")
        return
    _root(["chmod", "700", home])
    changed(f"{home} is now 700")


def lock_homes(member: hostinfo.Account, assume_yes: bool, created: bool = True) -> None:
    agent_home = pwd.getpwnam(AGENT_USER).pw_dir
    # A home crewbox didn't create in this run may hold someone's files: ask first.
    _lock_home(agent_home, AGENT_USER, ask=not created, assume_yes=assume_yes)
    # The member's own account: ask first (unless --yes).
    _lock_home(member.home, member.name, ask=True, assume_yes=assume_yes)
    others = [a for a in hostinfo.human_accounts() if a.uid != member.uid
              and stat.S_IMODE(os.stat(a.home).st_mode) & 0o077]
    for account in others:
        note(f"{account.home} ({account.name}) is not private; crewbox leaves other people's folders "
             f"to them, and `crewbox check` will fail it until it is 700")


def enable_linger() -> None:
    if os.path.exists(os.path.join(LINGER_DIR, AGENT_USER)):
        done(f"{AGENT_USER}'s services keep running after logout (lingering is on)")
        return
    plan(f"keep {AGENT_USER}'s services running with nobody logged in (lingering)")
    _root(["loginctl", "enable-linger", AGENT_USER])
    changed("lingering is on")


def confirm_no_privileged_group() -> None:
    primary, extra = hostinfo.groups_of(AGENT_USER)
    if not extra:
        done(f"{AGENT_USER} is only in its own group ({primary})")
        return
    privileged = [g for g in extra if g in hostinfo.PRIVILEGED_GROUPS]
    raise CrewboxError(
        f"{AGENT_USER} is also in {', '.join(extra)}"
        + (f" (privileged: {', '.join(privileged)})" if privileged else "")
        + ". crewbox does not change group membership for you. If that is not on purpose, run these, "
        f"then run `{launcher.sudo('server setup')}` again:",
        lines=[f"sudo gpasswd -d {AGENT_USER} {g}" for g in extra],
    )


def manager_status(agent: Agentbox) -> str | None:
    """agentbox's running user manager's /proc/<pid>/status (root reads it), or None if it isn't running."""
    main = subprocess.run([system_program("systemctl"), "show", "-p", "MainPID", "--value",
                            f"user@{agent.uid}.service"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    pid = main.stdout.strip()
    if not pid.isdigit() or pid == "0":
        return None
    try:
        with open(f"/proc/{pid}/status") as f:
            return f.read()
    except OSError:
        return None


def setup_limits(agent: Agentbox, wsl: bool) -> bool:
    """The services drop-in. True if agentbox's user manager must restart to run with it: the drop-in
    changed, or the manager running now started before it (a restart refused or stopped on an earlier run)."""
    changed_ = limits.setup(agent.uid, wsl, system=lambda argv: subprocess.run(
        [system_program(argv[0]), *argv[1:]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    missing = limits.running_without(manager_status(agent), wsl)
    if missing and not changed_:
        note(f"{AGENT_USER}'s services run without {' and '.join(missing)}: they started before the drop-in")
    return changed_ or bool(missing)


def restart_services(agent: Agentbox, gate: Gate) -> None:
    """Restart agentbox's user manager, so everything it starts gets the new limits. T3 restarts with it,
    under the restart rule."""
    gate.clear(f"{AGENT_USER}'s services restart with their new limits", changed_already=True)
    plan(f"restart {AGENT_USER}'s services (its user manager: T3 and every agent) so they run with the new limits")
    _root(["systemctl", "restart", f"user@{agent.uid}.service"])
    wait_for_user_manager(agent)
    if (apply.t3_status(agent) or {}).get("service", {}).get("installed"):
        apply.wait_for_t3(agent)
    changed(f"{AGENT_USER}'s services restarted with their new limits")


def ensure_user_manager(agent: Agentbox) -> None:
    """agentbox's user manager, running, at the end of the root steps. Lingering starts it; but it refuses to
    start while the firewall (or a laptop's lock) isn't in place, so after a failed boot it is down until
    the steps above have put them back. Then setup starts it, once."""
    unit = f"user@{agent.uid}.service"
    systemctl = system_program("systemctl")
    state = subprocess.run([systemctl, "is-active", unit], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           text=True).stdout.strip()
    if state not in ("active", "activating", "reloading"):
        plan(f"start {AGENT_USER}'s user manager (it is {state or 'not running'}): the firewall"
             + (" and the lock are" if hostinfo.is_wsl() else " is") + " in place now")
        result = subprocess.run([systemctl, "start", unit], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True)
        if result.returncode != 0:
            records = limits.read_gate_records(rootfile_read)
            why = "; ".join(f"{what}: {rec.get('why')}" for what, rec in records.items() if rec and not rec.get("ok"))
            raise CrewboxError(f"{AGENT_USER}'s user manager didn't start" + (f" ({why})" if why else "")
                               + f". `journalctl -b -u {unit}` says why; T3 and every agent stay down until it does.")
        changed(f"{AGENT_USER}'s user manager started")
    wait_for_user_manager(agent)


def rootfile_read(path: str) -> str | None:
    from . import rootfile
    return rootfile.read(path)


def wait_for_user_manager(agent: Agentbox) -> None:
    bus = os.path.join(agent.runtime_dir, "bus")
    for _ in range(30):
        if os.path.exists(bus):
            return
        time.sleep(0.5)
    raise CrewboxError(f"{AGENT_USER}'s systemd did not start ({bus} is missing). "
                       f"Check `loginctl show-user {AGENT_USER}`.")


# --- steps as agentbox ---------------------------------------------------------------


def install_tools(agent: Agentbox) -> None:
    for name, command, installer, variables in INSTALLERS:
        if agent.has_command(command):
            version = agent.run([command, "--version"], timeout=60).stdout.strip().splitlines()
            done(f"{name} is installed for {agent.user}" + (f" ({shown(version[0])})" if version else ""))
            continue
        plan(f"install {name} for {agent.user}: {installer}")
        # The installers put the tool in agentbox's ~/.local/bin, so they run with agentbox's PATH.
        result = agent.run(["bash", "-o", "pipefail", "-c", installer], env=variables, capture=False,
                           timeout=INSTALL_TIMEOUT, tool_path=True)
        if result.returncode != 0 or not agent.has_command(command):
            raise CrewboxError(f"Installing {name} failed (exit {result.returncode}).")
        changed(f"installed {name}")


def remote_access(agent: Agentbox, gate: Gate) -> bool:
    """Install T3's background service and turn on T3 Connect. Returns True if `t3 up` ran."""
    status = apply.t3_status(agent) or {}
    service = status.get("service") or {}
    connect = status.get("connect")
    if connect is None and status:
        warn("this T3 build has no T3 Connect; friends can only reach it over LAN or Tailscale")
    connect_on = bool(connect and connect.get("enabled"))
    if service.get("installed") and connect_on:
        done(f"T3 runs as {agent.user}'s background service (t3@{shown(service.get('installedVersion'))}) "

             "with T3 Connect on")
        if not apply.t3_service_active(agent):
            plan("start T3's service (it is installed but not running)")
            gate.restart("it was stopped")  # nothing runs in a stopped service, so no question
        return False
    # --yes: T3 asks nothing (crewbox asked about the restart already, through the gate); nothing typed reaches it.
    command = ["t3", "up", "--connect", "--headless", "--yes"]
    plan(f"install T3's background service and turn on T3 Connect: `{' '.join(command)}` as {agent.user}")
    if not is_interactive():
        raise CrewboxError(
            "T3 Connect needs you to sign in to your T3 account, which needs a terminal. "
            f"Run `{launcher.sudo('server setup')}` from a terminal (over SSH, use `ssh -t`)."
        )
    if service.get("installed"):
        # `t3 up` restarts a running service to turn Connect on (apps/server/src/cli/up.ts).
        gate.clear("turning on T3 Connect restarts it")
    say("        T3 prints a link and a code (its lines start with `t3 |`): open the link on any device, sign in")
    say("        to your T3 account, and enter the code. Nothing opens a browser on this host.")
    # On a pseudo-terminal crewbox owns, its lines relayed as T3's own.
    result = agent.run(command, capture=False, timeout=1800, pty=True)
    if result.returncode != 0:
        # `t3 up` also fails when only its reachability check does: a new Connect
        # address takes a while to resolve. That is no reason to stop.
        after = apply.t3_status(agent) or {}
        if (after.get("service") or {}).get("installed") and (after.get("connect") or {}).get("enabled"):
            warn("T3's service is installed and T3 Connect is on, but its new address isn't reachable yet. "
                 "That usually clears within 30 minutes; `crewbox pair` offers to wait for it.")
            apply.wait_for_t3(agent)
            changed("T3's service is installed and T3 Connect is on (address not reachable yet)")
            return True
        raise CrewboxError(f"`{' '.join(command)}` failed (exit {result.returncode}).")
    apply.wait_for_t3(agent)
    changed("T3's service is installed and T3 Connect is on")
    return True


# Run as agentbox: whether any project token is stored.
_HAS_PROJECT = r"""
import os, sys
try:
    print(any(n.endswith(".token") for n in os.listdir(sys.argv[1])))
except OSError:
    print(False)
"""


def next_steps(agent: Agentbox) -> list[tuple[str, str]]:
    """What is left to do, as (command, why); steps already done are left out."""
    steps = []
    instances = {i.id: i for i in t3settings.list_instances(t3settings.load(agent), agent.home)}
    claude = instances.get(t3settings.CLAUDE_DRIVER)
    if claude is not None and claude.enabled:
        evidence = providers.sign_in_evidence(agent, claude)
        if not evidence:
            steps.append(("crewbox login claude", "sign agentbox in to your Claude account, with a token"))
        elif not any(t3settings.TOKEN_VAR in e for e in evidence):
            steps.append(("crewbox login claude", "switch agentbox's Claude sign-in to a token"))
    # Codex stays installed but unused until a member chooses to sign it in, with a ChatGPT plan
    # token or an OpenAI API key; it is a choice, so "Next" doesn't lead to
    # `crewbox login codex` (a design choice).
    folder = agent.path_in_home(".config", "crewbox", "github")
    if agent.python(_HAS_PROJECT, [folder]).stdout.strip() != "True":
        steps.append(("crewbox project add <owner>/<repo>", "add the group's project: put its GitHub repo in"))
    steps.append(("crewbox pair", "a link and QR code for each friend's device"))
    return steps


def main(args) -> int:
    if os.geteuid() != 0:
        raise CrewboxError(
            f"`crewbox server setup` creates an account, so it runs with sudo: `{launcher.sudo('server setup')}`."
        )
    member = hostinfo.member_account()
    heading("Root steps (the only ones crewbox runs as root)")
    created = create_agentbox()
    lock_homes(member, args.yes, created)
    confirm_no_privileged_group()
    agent = Agentbox.lookup()
    ports.migrate(member)  # The host's ports list is root's, in /etc/crewbox
    firewall.setup(agent.uid)
    firewall.close_tailscaled(agent.uid)
    hidepid.setup(agent.user)
    jobs.setup(agent.user)
    sshd.setup(agent.user)
    services_changed = setup_limits(agent, wsl=False)
    # Lingering starts agentbox's user manager: only now, so its first start goes through the firewall's
    # check and has the drop-in's limits.
    enable_linger()
    ensure_user_manager(agent)  # after the firewall: it refuses to start without it

    heading(f"As {agent.user}")
    install_tools(agent)
    gate = Gate(agent, args.restart_now)
    env_changed = apply.service_env(agent, {"DO_NOT_TRACK": "1"}, gate=gate)
    settings_changed = apply.settings(agent, gate=gate)
    apply.codex_configs(agent)
    started = remote_access(agent, gate)
    if services_changed:
        restart_services(agent, gate)  # T3 restarts with them
    elif (env_changed or settings_changed) and not started:
        gate.restart("service.env or settings.json changed")

    heading("Next")
    steps = next_steps(agent)
    width = max(len(command) for command, _ in steps)
    for command, why in steps:
        say(f"  {command.ljust(width)}  {why}")
    if len(steps) > 1:
        say("  Until these are done, the check below fails the rows they fix; that is expected.")
    return apply.run_check(agent, args.skip_check)
