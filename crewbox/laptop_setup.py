"""`crewbox laptop setup`: make a member's own WSL distro a host for the group's agents.

Agents run as agentbox inside the member's existing distro, with a server's protections
(`server setup`'s root steps, the firewall's WSL variant) plus WSL's own (`wsl`): Windows drives
private to the member, interop closed to agentbox, WSLg off, vsock and 32-bit system
calls closed to agentbox's services (`limits`), and the member's choice about keep-awake in
their Windows `.wslconfig`. `crewbox changes` lists every change; `crewbox laptop uninstall`
takes them off.

Root steps run as root, like `server setup`'s: through `sudo`, or from PowerShell with
`wsl -u root` (for a member without sudo), which names the member with `--member`. Run without
root, it prints both commands. Most of WSL's changes take a WSL restart, which stops everything
running in WSL; crewbox never restarts it, it says when one is needed.

T3 Connect is turned on only once `crewbox check` passes (`--connect` runs the check first).
"""

from __future__ import annotations

import os
import pwd

from . import AGENT_USER, apply, firewall, hidepid, hostinfo, jobs, launcher, ports, sshd, wsl
from .agentbox import Agentbox
from .restart import Gate
from .server_setup import (confirm_no_privileged_group, create_agentbox, enable_linger, install_tools, lock_homes,
                           ensure_user_manager, next_steps, remote_access, restart_services, setup_limits)
from .ui import CrewboxError, changed, done, heading, plan, say, shown, warn

# agentbox's T3 port on a laptop: WSL forwards a Linux localhost port to Windows' localhost,
# where the T3 desktop app takes 3773 and up.
T3_PORT = "3873"


def distro_name() -> str:
    return os.environ.get("WSL_DISTRO_NAME") or "Ubuntu"


def root_commands(member: str | None, args_text: str = "laptop setup") -> list[str]:
    """The two ways to run the root steps: sudo, or PowerShell's `wsl -u root` for a member without sudo."""
    launcher_path = launcher.path()
    shown = f" --member {member}" if member else " --member <your Linux user name>"
    return [launcher.sudo(args_text),
            f"wsl -d {distro_name()} -u root -- {launcher_path} {args_text}{shown}   (in PowerShell)"]


def passed_flags(args) -> str:
    """The flags this run was given, for the root command it prints."""
    flags = [f"--{name.replace('_', '-')} {value}" for name in ("keep_awake",)
             if (value := getattr(args, name, None))]
    flags += [f"--{name.replace('_', '-')}" for name in ("connect", "yes", "restart_now", "skip_check")
              if getattr(args, name, False)]
    return "".join(" " + f for f in flags)


def laptop_member(name: str | None) -> hostinfo.Account:
    """The member: behind sudo, named with --member (from `wsl -u root`), or WSL's default user."""
    if os.geteuid() == 0 and not os.environ.get("SUDO_USER"):
        name = name or wsl.ini_get(wsl._read(wsl.WSL_CONF) or "", "user", "default")
        if not name:
            raise CrewboxError("Run as root without sudo, crewbox can't tell whose laptop this is: add "
                               "`--member <your Linux user name>`.")
        try:
            pw = pwd.getpwnam(name)
        except KeyError as exc:
            raise CrewboxError(f"There is no account {name!r} here.") from exc
        if pw.pw_uid == 0 or pw.pw_name == AGENT_USER:
            raise CrewboxError(f"--member names your own account, not {pw.pw_name}.")
        return hostinfo.Account(pw.pw_name, pw.pw_uid, pw.pw_dir)
    member = hostinfo.member_account()
    if name and name != member.name:
        raise CrewboxError(f"--member {name} doesn't match the account behind sudo ({member.name}).")
    return member


def preflight(profile: str | None) -> None:
    """Stop before changing anything if this WSL isn't one crewbox was measured on."""
    if not hostinfo.is_wsl():
        raise CrewboxError("`crewbox laptop setup` is for WSL. On a Linux host, use `crewbox server setup`.")
    try:
        with open("/proc/1/comm") as f:
            init = f.read().strip()
    except OSError:
        init = "?"
    if init != "systemd":
        raise CrewboxError(f"systemd isn't running in this distro (PID 1 is {init}); crewbox's services need it. Add "
                           f"`[boot]` `systemd=true` to {wsl.WSL_CONF}, restart WSL (`wsl --shutdown`), and run this "
                           "again.")
    text = wsl.read_wslconfig(os.path.join(profile, wsl.WSLCONFIG))[0] if profile else None
    live = wsl.live_networking_mode()
    mode = live or wsl.networking_mode(text)
    if mode != "nat":
        raise CrewboxError(f"WSL's networking mode is {mode}. crewbox was measured only with NAT, the default: in "
                           "mirrored mode Windows' own localhost services answer inside WSL. Remove `networkingMode` "
                           "from your .wslconfig, restart WSL, and run this again. Nothing was changed.")
    if live and wsl.networking_mode(text) != "nat":
        raise CrewboxError(f"WSL runs with NAT now, but your .wslconfig sets networkingMode = "
                           f"{wsl.networking_mode(text)}, which WSL uses from its next start. crewbox was measured "
                           "only with NAT: remove the line, then run this again. Nothing was changed.")
    done(f"WSL distro {distro_name()}, systemd running, NAT networking"
         + (" (wslinfo)" if live else " (.wslconfig; wslinfo didn't say)"))


def note_windows_addresses() -> None:
    """A Windows address outside the ranges the firewall refuses is a way to Windows' own services."""
    addresses = wsl.windows_addresses()
    exposed = wsl.outside_refused(addresses or [])
    if exposed:
        warn(f"{len(exposed)} of Windows' IPv4 addresses are outside the ranges the firewall refuses (this PC has an "
             "address of its own on the internet). The firewall refuses this network's public address to agents; "
             "`crewbox check` tries each of Windows' addresses as agentbox")


def ensure_service(agent: Agentbox) -> None:
    """T3's background service as agentbox, without T3 Connect (that waits for a passing check)."""
    status = apply.t3_status(agent) or {}
    service = status.get("service") or {}
    if service.get("installed"):
        done(f"T3 runs as {agent.user}'s background service (t3@{shown(service.get('installedVersion'))})")

        if not apply.t3_service_active(agent):
            plan("start T3's service (it is installed but not running)")
            agent.run(["systemctl", "--user", "start", "t3code.service"], timeout=60)
        return
    plan(f"install T3's background service as {agent.user} (`t3 service install`; T3 Connect waits for a passing "
         "`crewbox check`)")
    result = agent.run(["t3", "service", "install"], capture=False, timeout=600, no_stdin=True)
    if result.returncode != 0:
        raise CrewboxError(f"`t3 service install` failed (exit {result.returncode}).")
    apply.wait_for_t3(agent)
    changed("T3's background service is installed")


def connect(agent: Agentbox, args) -> int:
    """`--connect`: T3 Connect, only once `crewbox check` passes."""
    heading("crewbox check first: T3 Connect waits for it to pass")
    code = apply.run_check(agent, False)
    if code != 0:
        say()
        say("T3 Connect stays off until `crewbox check` passes. Fix the failed rows, then run this again.")
        return code
    heading("T3 Connect")
    remote_access(agent, Gate(agent, args.restart_now))
    return 0


def main(args) -> int:
    if os.geteuid() != 0:
        try:
            name = hostinfo.member_account().name
        except CrewboxError:
            name = None
        raise CrewboxError("`crewbox laptop setup` creates an account and changes system files, so it runs as root. "
                           "Run one of:", lines=root_commands(name, "laptop setup" + passed_flags(args)))
    member = laptop_member(args.member)
    profile = wsl.windows_profile()
    heading("This WSL")
    preflight(profile)
    agent_exists = True
    try:
        pwd.getpwnam(AGENT_USER)
    except KeyError:
        agent_exists = False
    if args.connect:
        if not agent_exists:
            raise CrewboxError("Run `crewbox laptop setup` first; --connect comes after it.")
        return connect(Agentbox.lookup(), args)

    heading("Root steps (the only ones crewbox runs as root)")
    created = create_agentbox()
    lock_homes(member, args.yes, created)
    confirm_no_privileged_group()
    agent = Agentbox.lookup()
    gid = pwd.getpwnam(member.name).pw_gid
    restart = wsl.setup_automount(member.uid, gid, args.yes)
    wsl.setup_lock(gid, agent.uid)
    restart = wsl.setup_wslconfig(profile, args.keep_awake, args.yes) or restart
    ports.migrate(member)
    firewall.setup(agent.uid, wsl=True)
    firewall.close_tailscaled(agent.uid)
    restart = hidepid.setup_wsl(member.name, agent.user) or restart
    jobs.setup(agent.user)
    sshd.setup(agent.user)
    services_changed = setup_limits(agent, wsl=True)
    # Lingering starts agentbox's user manager: only now, so its first start goes through the firewall's
    # and the lock's checks and has the drop-in's limits.
    enable_linger()
    ensure_user_manager(agent)  # after the firewall and the lock: it refuses to start without them
    note_windows_addresses()

    heading(f"As {agent.user}")
    install_tools(agent)
    gate = Gate(agent, args.restart_now)
    env_changed = apply.service_env(agent, {"DO_NOT_TRACK": "1", "T3CODE_PORT": T3_PORT, "T3CODE_LAN": "false"},
                                    gate=gate)
    settings_changed = apply.settings(agent, gate=gate)
    apply.codex_configs(agent)
    ensure_service(agent)
    if services_changed:
        restart_services(agent, gate)  # T3 restarts with them
    elif (env_changed or settings_changed) and not restart:
        gate.restart("service.env or settings.json changed")

    if restart:
        heading("Restart WSL")
        say("  Some changes take effect only when WSL starts again. Restarting stops everything running in WSL,")
        say("  every distro and window (a training run too), so pick the moment. In PowerShell:")
        say("      wsl --shutdown")
        say(f"  then open {distro_name()} again and run `crewbox check`.")
    heading("Next")
    steps = [(c, why) for c, why in next_steps(agent) if c != "crewbox pair"]
    if restart:
        steps.insert(0, ("wsl --shutdown   (PowerShell)", "restart WSL, then `crewbox check`"))
    else:
        steps.insert(0, ("crewbox check", "prove agentbox can't reach your files, Windows or your other services"))
    steps.append((root_commands(member.name, "laptop setup --connect")[0],
                  "turn on T3 Connect, once `crewbox check` passes"))
    steps.append(("crewbox pair", "a link and QR code for each friend's device, after T3 Connect is on"))
    width = max(len(command) for command, _ in steps)
    for command, why in steps:
        say(f"  {command.ljust(width)}  {why}")
    if restart:
        warn("`crewbox check` would fail rows that wait for the restart, so setup doesn't run it now")
        return 0
    return apply.run_check(agent, args.skip_check)
