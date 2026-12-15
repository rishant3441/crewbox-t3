"""The agentbox firewall and tailscaled's socket.

An nftables table, `inet crewbox`, judges only packets `agentbox` sends (`meta skuid`), so
every other account's traffic is untouched:

- Other machines on the host's networks are refused: private, link-local, CGNAT and
  Tailscale (`100.64.0.0/10`) addresses, multicast and broadcast, and every IPv6 address
  that isn't the host's own (the LAN's global IPv6 prefix is someone's network too).
- The host's own addresses (loopback, LAN, Tailscale, IPv6) answer only on DNS at
  `127.0.0.53:53`, on ports marked "agents may reach", and on `agentbox`'s own
  listeners, T3 among them. Anything else, port 22 included, is refused.
- The internet stays open.

`agentbox`'s own listeners take random ports (an agent's dev server, T3 Connect's
`cloudflared`), so they're told apart on the way in: a packet the output hook lets through
to the host is marked, and the input hook accepts it only when the socket it reaches is in
`agentbox`'s cgroup (`socket cgroupv2`, matched to `user.slice/user-<uid>.slice`). nft
resolves that path when the rule loads, and the slice doesn't exist at boot, so the rule is
loaded by a second unit each time `agentbox`'s user manager starts.

A refusal is an ICMP error, which `connect()` reports at once as EHOSTUNREACH, so `check`
can tell the firewall from a closed port (ECONNREFUSED). IPv6 TCP is refused with a reset
instead: an ICMPv6 error only reaches `connect()` at its next retry, a second later.

crewbox loads it with its own units, not `nftables.service`, whose `/etc/nftables.conf`
starts with `flush ruleset` and would wipe Tailscale's rules if it were ever restarted.

Nothing the rules are made from comes from a file `agentbox` can write: the uid, the ports list in `/etc/crewbox` (root's), and crewbox's own templates. T3's
port isn't in the rules at all: T3 runs as `agentbox`, so the own-listener rule covers it.
Until that rule loads after a boot, T3 Connect waits a few seconds, which is accepted.

tailscaled dials for whoever asks on its socket (`tailscale nc`), as root, around any uid
firewall. An ACL entry on the socket's folder denies `agentbox` only.

On a WSL laptop the kernel has neither `socket` nor IPv6 `fib`, so
the same table is built another way, and loaded by the one unit:

- The host's own addresses are the packets routed through `lo` (`meta oifname`), which is
  where Linux sends every local address, IPv4 and IPv6 (measured with `ip route get`).
- An agentbox listener is told apart by its answer: a TCP connection agentbox starts to the
  host is marked, and the listener's reply (SYN-ACK) leaves through the output hook with its
  socket's owner. A reply from anyone but agentbox is dropped and its address and port go in a
  set for a minute, so the client's retransmitted SYN, a second later, is refused like any
  other (EHOSTUNREACH). No data reaches the other listener: TCP Fast Open's server side is off
  (`check` fails if it is turned on). UDP to the host is refused but for DNS.
- DNS: the resolvers a WSL distro uses (systemd-resolved's stub, WSL's DNS tunnel at
  10.255.255.254, Tailscale's 100.100.100.100), on port 53 only. On the laptop Tailscale
  writes /etc/resolv.conf itself, so agents ask 100.100.100.100 directly.

On both tiers:

- Loopback addresses (127.0.0.0/8, ::1) are refused when a packet would leave through any
  device but `lo`: an agent can bind a socket to the network card (SO_BINDTODEVICE) and send
  a SYN for 127.0.0.1 to the router or the Windows host.
- This network's public IPv4 address is refused to agentbox: a service the network publishes
  there may trust its own network. Agents can't test services the host's
  network publishes. The address changes, so a root timer (`crewbox-firewall-refresh.timer`)
  looks it up every five minutes (Cloudflare's `cdn-cgi/trace`, by IP over HTTPS) and keeps
  the set `public4` current; the last address found is kept in a root file and put back
  whenever the rules load. Every minute the same timer loads the rules again if the table is
  gone (another WSL distro shares this network namespace, and its root can flush it).
- The firewall unit runs before `sysinit.target`, so nothing of agentbox's (cron, at, its user
  manager) runs before the table is loaded.
"""

from __future__ import annotations

import ipaddress
import json
import os
import pwd
import re
import stat
import struct
import subprocess

from . import AGENT_USER, config, hostinfo, rootfile
from .agentbox import SYSTEM_PATH, _root_owned, system_program
from .ui import CrewboxError, changed, done, plan, shown, theirs, warn

ROW = "Firewall"
RULES_DIR = "/etc/crewbox"
RULES = os.path.join(RULES_DIR, "firewall.nft")
OWN_RULES = os.path.join(RULES_DIR, "firewall-own.nft")
UNIT_DIR = "/etc/systemd/system"
UNIT = "crewbox-firewall.service"
OWN_UNIT = "crewbox-firewall-own.service"
# A root timer keeps the public-address set current and the table loaded.
REFRESH_SCRIPT = os.path.join(RULES_DIR, "firewall-refresh.py")
REFRESH_UNIT = "crewbox-firewall-refresh.service"
REFRESH_TIMER = "crewbox-firewall-refresh.timer"
PUBLIC_STATE = os.path.join(RULES_DIR, "public-address.json")
PUBLIC_SET = "public4"
# Where the network's public IPv4 address is looked up: Cloudflare's trace page, by IP so DNS isn't
# needed, over HTTPS with the certificate checked. Every five minutes (the timer runs every minute).
PUBLIC_SOURCES = ("https://1.1.1.1/cdn-cgi/trace", "https://1.0.0.1/cdn-cgi/trace")
LOOKUP_SECONDS = 290
TABLE = "inet crewbox"
CGROUP_ROOT = "/sys/fs/cgroup"
OWN_MARK = 0x01000000  # outside Tailscale's 0x00ff0000
# WSL: agentbox's own listener answered this connection; also outside Tailscale's bits.
ANSWERED_MARK = 0x02000000
DNS_STUB = "127.0.0.53"
T3_DEFAULT_PORT = 3773  # check's positive control only; never in the rules
OFF_HOST_V4 = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
               "224.0.0.0/4", "240.0.0.0/4")
# Refused when a packet for them would leave through a device other than lo.
LOOPBACK_V4, LOOPBACK_V6 = "127.0.0.0/8", "::1"
# Where tailscaled keeps its socket: the snap's folder, then the package's.
TAILSCALE_SOCKETS = ("/var/snap/tailscale/common/socket/tailscaled.sock", "/run/tailscale/tailscaled.sock",
                     "/var/run/tailscale/tailscaled.sock")
TAILSCALE_ADDRESS = ("100.100.100.100", 53)  # Tailscale's own service address, in 100.64.0.0/10
GATEWAY_PORTS = (80, 443, 53)
# WSL: the resolvers agents may ask, on port 53 only: systemd-resolved's stub, WSL's DNS
# tunnel, Tailscale's (it writes /etc/resolv.conf itself on WSL).
WSL_DNS4 = ("127.0.0.53", "10.255.255.254", "100.100.100.100")
WSL_DNS6 = ("fd7a:115c:a1e0::53",)
WSL_TAILSCALE_TARGET = ("100.100.100.100", 80)  # its port 53 is open to agents on WSL, so check tries 80
NOT_OWN_SECONDS = 60
TCP_FASTOPEN = "/proc/sys/net/ipv4/tcp_fastopen"
# What connect() says when the firewall refuses (EPERM: a datagram dropped on the way out).
REFUSED = frozenset({"EHOSTUNREACH", "ENETUNREACH", "EACCES", "EPERM"})
PROBE_TIMEOUT = 4.0


def dns_resolvers(on_wsl: bool) -> tuple[str, ...]:
    """The addresses the firewall lets agents ask on port 53: the stub, and on WSL its other resolvers."""
    return WSL_DNS4 + WSL_DNS6 if on_wsl else (DNS_STUB,)


def apply_command() -> str:
    from . import launcher
    return launcher.sudo("ports apply")


def _setup_sudo() -> str:
    from . import launcher
    return launcher.setup_sudo()


# --- the rules ---------------------------------------------------------------------------


def on_wsl(wsl: bool | None = None) -> bool:
    """The WSL variant of the rules, unless the caller says which."""
    return hostinfo.is_wsl() if wsl is None else wsl


def unit_names(wsl: bool | None = None) -> tuple[str, ...]:
    """The units that load the firewall: on WSL there's no own-listener rule to load later."""
    return (UNIT,) if on_wsl(wsl) else (UNIT, OWN_UNIT)


def render(uid: int, reach: list[int], wsl: bool = False) -> str:
    """/etc/crewbox/firewall.nft: the whole table, replaced in one transaction when loaded."""
    if wsl:
        return render_wsl(uid, reach)
    ports = sorted(set(reach))
    elements = f"\n\t\telements = {{ {', '.join(str(p) for p in ports)} }}" if ports else ""
    off_host = ", ".join(OFF_HOST_V4)
    return f"""#!/usr/sbin/nft -f
# crewbox: the agentbox firewall. Written by `crewbox server setup` and
# `crewbox ports apply`; changes here are overwritten. It judges only packets agentbox (uid {uid})
# sends. Undo: nft delete table {TABLE}

table {TABLE}
delete table {TABLE}

table {TABLE} {{
	# TCP ports on this host marked "agents may reach" (`sudo crewbox ports approve <port> reach <note>`),
	# on any of its addresses.
	set reach_tcp {{
		type inet_service{elements}
	}}

	# This network's public IPv4 address, kept current by {REFRESH_TIMER}.
	set {PUBLIC_SET} {{
		type ipv4_addr
	}}

	# Only packets nft can tie to an agentbox socket are judged. A packet the kernel sends itself
	# (IPv6 neighbor discovery, IGMP and MLD reports, ICMP errors) has no owner to read, so
	# `meta skuid` doesn't match it and it passes. A negated test ("not uid {uid}: return") would have
	# sent it on to the agentbox rules, and did break the host's IPv6.
	chain output {{
		type filter hook output priority filter; policy accept;
		meta skuid {uid} jump agentbox_out
	}}

	chain agentbox_out {{
		ip daddr @{PUBLIC_SET} goto refuse
		ct state established,related accept
		ip daddr {LOOPBACK_V4} meta oifname != "lo" goto refuse
		ip6 daddr {LOOPBACK_V6} meta oifname != "lo" goto refuse
		fib daddr type local jump to_host
		ip daddr {{ {off_host} }} goto refuse
		fib daddr type {{ broadcast, multicast }} goto refuse
		meta nfproto ipv6 goto refuse
	}}

	chain to_host {{
		ip daddr {DNS_STUB} meta l4proto {{ tcp, udp }} th dport 53 accept
		tcp dport @reach_tcp accept
		ct mark set ct mark or {OWN_MARK:#010x} accept
	}}

	chain input {{
		type filter hook input priority filter; policy accept;
		ct state new ct mark & {OWN_MARK:#010x} == {OWN_MARK:#010x} jump from_agentbox
	}}

	chain from_agentbox {{
		jump agentbox_own
		goto refuse
	}}

	# IPv4: an ICMP error, which connect() reports at once (EHOSTUNREACH). IPv6 TCP: a reset,
	# because an ICMPv6 error only reaches connect() at its next retry, a second later.
	chain refuse {{
		meta nfproto ipv6 meta l4proto tcp reject with tcp reset
		reject with icmpx admin-prohibited
	}}

	# agentbox's own sockets, T3's among them: filled by {OWN_UNIT} once its user slice exists.
	chain agentbox_own {{
	}}
}}
"""


def render_wsl(uid: int, reach: list[int]) -> str:
    """The WSL variant: no `socket` and no IPv6 `fib` in WSL's kernel."""
    ports = sorted(set(reach))
    elements = f"\n\t\telements = {{ {', '.join(str(p) for p in ports)} }}" if ports else ""
    off_host = ", ".join(OFF_HOST_V4)
    dns4, dns6 = ", ".join(WSL_DNS4), ", ".join(WSL_DNS6)
    mark, answered = f"{OWN_MARK:#010x}", f"{ANSWERED_MARK:#010x}"
    return f"""#!/usr/sbin/nft -f
# crewbox: the agentbox firewall, WSL variant. Written by
# `crewbox laptop setup` and `crewbox ports apply`; changes here are overwritten. It judges only
# packets agentbox (uid {uid}) sends, and listeners' answers to connections agentbox started.
# Undo: nft delete table {TABLE}

table {TABLE}
delete table {TABLE}

table {TABLE} {{
	# TCP ports on this host marked "agents may reach" (`sudo crewbox ports approve <port> reach <note>`),
	# on any of its addresses.
	set reach_tcp {{
		type inet_service{elements}
	}}

	# Host addresses and ports whose listener isn't agentbox's: refused to agentbox for a minute after
	# the listener answered it (the answer itself is dropped).
	set not_own4 {{
		type ipv4_addr . inet_service
		flags dynamic,timeout
		timeout {NOT_OWN_SECONDS}s
	}}

	set not_own6 {{
		type ipv6_addr . inet_service
		flags dynamic,timeout
		timeout {NOT_OWN_SECONDS}s
	}}

	# This network's public IPv4 address, kept current by {REFRESH_TIMER}.
	set {PUBLIC_SET} {{
		type ipv4_addr
	}}

	# Only packets nft can tie to a socket are judged by uid: a packet the kernel sends itself has no
	# owner, so `meta skuid` doesn't match it and it passes. The one exception is a TCP
	# answer to a connection agentbox started to this host (marked in to_host). The firewall's own
	# refusals are "related", not "established", so they still reach agentbox.
	chain output {{
		type filter hook output priority filter; policy accept;
		ct direction reply ct state established ct mark & {mark} == {mark} meta l4proto tcp jump answer
		meta skuid {uid} jump agentbox_out
	}}

	# Only agentbox's own listener may answer. Its first answer marks the connection. After that, a
	# packet with no owner passes: the kernel sends the last ones of a connection the listener has
	# closed, from a socket that no longer has an owner. With no owner and no mark, it is
	# a closed port's reset, and is dropped. Another account's packet is always dropped (`!=` doesn't
	# match a packet with no owner, so the order of these rules tells the three apart).
	chain answer {{
		meta skuid {uid} ct mark set ct mark or {answered} accept
		meta skuid != {uid} goto not_agentbox
		ct mark & {answered} == {answered} accept
		goto not_agentbox
	}}

	chain not_agentbox {{
		update @not_own4 {{ ip saddr . tcp sport }}
		update @not_own6 {{ ip6 saddr . tcp sport }}
		drop
	}}

	chain agentbox_out {{
		ip daddr . tcp dport @not_own4 goto refuse
		ip6 daddr . tcp dport @not_own6 goto refuse
		ip daddr @{PUBLIC_SET} goto refuse
		ct state established,related accept
		ip daddr {{ {dns4} }} meta l4proto {{ tcp, udp }} th dport 53 accept
		ip6 daddr {{ {dns6} }} meta l4proto {{ tcp, udp }} th dport 53 accept
		meta oifname "lo" jump to_host
		ip daddr {LOOPBACK_V4} goto refuse
		ip daddr {{ {off_host} }} goto refuse
		meta nfproto ipv6 goto refuse
	}}

	# Every one of this host's addresses is routed through lo (IPv4 and IPv6).
	chain to_host {{
		tcp dport @reach_tcp accept
		meta l4proto tcp ct mark set ct mark or {mark} accept
		goto refuse
	}}

	# IPv4: an ICMP error, which connect() reports at once (EHOSTUNREACH). IPv6 TCP: a reset,
	# because an ICMPv6 error only reaches connect() at its next retry, a second later.
	chain refuse {{
		meta nfproto ipv6 meta l4proto tcp reject with tcp reset
		reject with icmpx admin-prohibited
	}}
}}
"""


def own_slice(uid: int) -> str:
    return f"user.slice/user-{uid}.slice"


def own_slice_exists(uid: int) -> bool:
    return os.path.isdir(os.path.join(CGROUP_ROOT, own_slice(uid)))


def render_own(uid: int) -> str:
    """/etc/crewbox/firewall-own.nft: agentbox may reach sockets in its own cgroup."""
    return (f"# crewbox: agentbox may reach its own listeners. Loaded by {OWN_UNIT}.\n"
            f"flush chain {TABLE} agentbox_own\n"
            f'add rule {TABLE} agentbox_own socket cgroupv2 level 2 "{own_slice(uid)}" accept\n')


def render_units(uid: int, wsl: bool = False) -> dict[str, str]:
    setup = "laptop setup" if wsl else "server setup"
    main = f"""# crewbox: the agentbox firewall. Written by `crewbox {setup}`.
# Before sysinit.target, so it is loaded before cron, at or agentbox's user manager can start anything
# of agentbox's.
[Unit]
Description=crewbox: the agentbox firewall
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target sysinit.target cron.service atd.service shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f {RULES}
ExecStartPost=-/usr/bin/python3 -I {REFRESH_SCRIPT} fill
ExecStop=/usr/sbin/nft delete table {TABLE}

[Install]
WantedBy=sysinit.target
"""
    refresh = f"""# crewbox: keep the agentbox firewall loaded, and this network's public address refused to agentbox
# Written by `crewbox {setup}`. Started every minute by {REFRESH_TIMER}.
[Unit]
Description=crewbox: keep the agentbox firewall loaded and its public address current
After={UNIT}

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I {REFRESH_SCRIPT} refresh
# Every minute: keep systemd's "Starting"/"Finished" lines out of the journal; the script's own
# lines are notices.
LogLevelMax=notice
"""
    timer = f"""# crewbox: run {REFRESH_UNIT} every minute. Written by `crewbox {setup}`.
[Unit]
Description=crewbox: keep the agentbox firewall loaded and its public address current, every minute

[Timer]
OnBootSec=20s
OnUnitActiveSec=60s
AccuracySec=5s

[Install]
WantedBy=timers.target
"""
    extra = {os.path.join(UNIT_DIR, REFRESH_UNIT): refresh, os.path.join(UNIT_DIR, REFRESH_TIMER): timer}
    own = f"""# crewbox: let agentbox reach its own listeners. nft resolves the cgroup path when the rule
# loads, so this runs each time agentbox's user manager starts. Written by `crewbox server setup`.
[Unit]
Description=crewbox: agentbox may reach its own listeners
Requires={UNIT}
PartOf={UNIT}
BindsTo=user@{uid}.service
After={UNIT} user@{uid}.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f {OWN_RULES}
ExecStop=-/usr/sbin/nft flush chain {TABLE} agentbox_own

[Install]
WantedBy=user@{uid}.service
"""
    if wsl:
        return {os.path.join(UNIT_DIR, UNIT): main, **extra}
    return {os.path.join(UNIT_DIR, UNIT): main, os.path.join(UNIT_DIR, OWN_UNIT): own, **extra}


def render_refresh_script(uid: int, wsl: bool = False) -> str:
    """/etc/crewbox/firewall-refresh.py, run as root by the refresh unit and after the rules load."""
    from . import limits
    from . import wsl as wsl_
    setup = "laptop setup" if wsl else "server setup"
    gate_record = limits.gate_record_source("the firewall")
    revived_record = limits.record_source(limits.REVIVED_RECORD, "record_revived")
    held_record = limits.record_source(limits.HELD_RECORD, "record_held")
    watcher_record = limits.record_source(limits.WATCHER_RECORD, "record_watcher")
    gate_lines = [" ".join(argv) for _, argv in limits.gates(wsl)]
    return f'''#!/usr/bin/python3 -I
# crewbox: keep the agentbox firewall (uid {uid}) loaded, and this network's public IPv4 address refused to
# agentbox. Written by `crewbox {setup}`; changes here are overwritten. Run as root by
# {REFRESH_UNIT} every minute, with "fill" each time {UNIT} loads the rules, and with "gate" before
# agentbox's user manager starts (its drop-in's ExecStartPre=+): then it loads the rules file, every
# time, and refuses the start unless the table is loaded. It looks the address up every five minutes
# and never prints it, nor nft's quoted input, which can hold it.
# Each minute it also starts agentbox's user manager again if its last start was refused and its checks would
# pass now, with lingering on: the start runs those checks again. A manager stopped with no refused
# start stays stopped. A start it tried that the checks refused isn't tried again until what they read changes,
# or an hour has passed, and that is said once. On WSL it starts the lock's watcher again if it has
# stopped.
# Undo: sudo systemctl disable --now {REFRESH_TIMER}
import hashlib, ipaddress, json, os, re, ssl, subprocess, sys, time, urllib.request

WSL = {wsl!r}
RULES = "{RULES}"
OWN_RULES = "{OWN_RULES}"
OWN_SLICE = "{os.path.join(CGROUP_ROOT, own_slice(uid))}"
STATE = "{PUBLIC_STATE}"
TABLE = "{TABLE}"
SET = "{PUBLIC_SET}"
MARKS = ("meta skuid {uid} jump agentbox_out", "set {PUBLIC_SET} ")
SOURCES = {json.dumps(list(PUBLIC_SOURCES))}
LOOKUP_EVERY = {LOOKUP_SECONDS}
NFT = "/usr/sbin/nft"
SYSTEMCTL = "/usr/bin/systemctl"
PYTHON = "/usr/bin/python3"
MANAGER = "user@{uid}.service"
LINGER = "/var/lib/systemd/linger/{AGENT_USER}"
GATES = {json.dumps(gate_lines)}
GATE_RECORDS = {json.dumps([limits.GATE_RECORDS[what] for what, _ in limits.gates(wsl)])}
LOCK_GATE_RECORD = "{limits.GATE_RECORDS["WSL's lock"]}"
REVIVED = "{limits.REVIVED_RECORD}"
HELD = "{limits.HELD_RECORD}"
HOLD_US = {limits.HOLD_US}
LOCK_SCRIPT = "{wsl_.LOCK_SCRIPT}"
LOCK_UNIT = "{wsl_.LOCK_UNIT}"
LOCK_PATH_UNIT = "{wsl_.LOCK_PATH_UNIT}"


def say(line):
    print("<5>crewbox: " + line, flush=True)  # a notice: the unit keeps info lines out of the journal


def nft(args, text=None):
    return subprocess.run([NFT, *args], input=text, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def nft_error(text):
    """nft's complaint alone: the input lines it quotes (and any address) left out."""
    said = "; ".join(line.split("Error:", 1)[1].strip() for line in text.splitlines() if "Error:" in line)
    return re.sub(r"[0-9A-Fa-f.:]*[0-9][.:][0-9A-Fa-f.:]+", "<address>", said or "nft failed")[:300]
{gate_record}{revived_record}{held_record}{watcher_record}

def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def state():
    try:
        data = json.loads(read(STATE) or "{{}}")
    except ValueError:
        data = {{}}
    return data if isinstance(data, dict) else {{}}


def save(data):
    tmp = STATE + ".crewbox-tmp"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, STATE)


def addresses(data):
    found = []
    for item in data.get("addresses") or []:
        try:
            address = ipaddress.IPv4Address(str(item))
        except ValueError:
            continue
        if address.is_global:
            found.append(str(address))
    return found


def fill_text(found):
    text = "flush set " + TABLE + " " + SET + "\\n"
    if found:
        text += "add element " + TABLE + " " + SET + " {{ " + ", ".join(found) + " }}\\n"
    return text


def loaded():
    listed = nft(["list", "table", *TABLE.split()])
    return listed.returncode == 0 and all(mark in listed.stdout for mark in MARKS)


def lookup():
    for url in SOURCES:
        try:
            with urllib.request.urlopen(url, timeout=10, context=ssl.create_default_context()) as answer:
                text = answer.read(4096).decode("ascii", "replace")
        except (OSError, ValueError):
            continue
        for line in text.splitlines():
            if line.startswith("ip="):
                try:
                    address = ipaddress.ip_address(line[3:].strip())
                except ValueError:
                    break
                if address.version == 4 and address.is_global:
                    return str(address)
                break
    return None


def rules_text():
    """The rules file, and on a server the own-listener rules once agentbox's slice exists; None without it."""
    rules = read(RULES)
    if rules is None:
        return None
    text = rules + "\\n"
    if not WSL and os.path.isdir(OWN_SLICE):
        text += (read(OWN_RULES) or "") + "\\n"
    return text


def main(mode):
    data = state()
    text = ""
    if not loaded():
        text = rules_text()
        if text is None:
            say("no " + RULES + ": nothing to load")
            return 1
        say("the agentbox firewall wasn't loaded as crewbox writes it: loaded " + RULES + " again")
    if mode == "refresh" and time.time() - float(data.get("checked") or 0) >= LOOKUP_EVERY:
        found = lookup()
        if found:
            if not addresses(data):
                say("found this network's public address: agents are refused it")
            elif found not in addresses(data):
                say("this network's public address changed: agents are refused the new one")
            data = {{"addresses": [found], "checked": time.time()}}
            save(data)
        elif not data.get("failed"):
            say("couldn't look up this network's public address; agents stay refused the last one found")
            data["failed"] = True
            save(data)
    result = nft(["-f", "-"], text + fill_text(addresses(data)))
    if result.returncode != 0:
        say("nft: " + nft_error(result.stderr))
        return 1
    return 0


def gate_text():
    """What the firewall's check before agentbox's manager starts loads, and what its dry run tries: the rules file,
    on a server the own-listener rules whenever their file exists, and the public addresses. None
    without the rules file."""
    rules = read(RULES)
    if rules is None:
        return None
    text = rules + "\\n"
    if not WSL and os.path.exists(OWN_RULES):
        text += (read(OWN_RULES) or "") + "\\n"
    return text + fill_text(addresses(state()))


def decide(apply):
    """The firewall's check before agentbox's manager starts (apply), or its dry run in nft's check mode, which
    changes nothing: None if it passes, else why not. One function for both, so they decide alike.
    The text must carry the marks `loaded()` looks for; the check then loads it and looks at the table."""
    try:
        text = gate_text()
        if text is None:
            return "no " + RULES
        if not all(mark in text for mark in MARKS):
            return RULES + " lacks crewbox's rules"
        result = nft(["-f", "-"] if apply else ["-c", "-f", "-"], text)
        if result.returncode != 0:
            return "nft refused " + RULES + ": " + nft_error(result.stderr)
    except Exception as e:
        return "loading the rules failed: " + type(e).__name__
    if apply and not loaded():
        return "crewbox's firewall table not loaded"
    return None


def gate():
    """Before agentbox's user manager starts: load the rules file, every time, so the table it passes is the
    file's, then pass only if it's loaded. The file replaces the table in one transaction."""
    why = decide(True) or ""
    record(not why, why)
    if why:
        say("refusing to start agentbox's user manager: " + why)
        return 1
    return 0


def show(unit, *props):
    """`systemctl show`'s properties. A property listed once per command (ExecStartPre=) keeps every line:
    on a laptop, a second check once hid the first."""
    shown = subprocess.run([SYSTEMCTL, "show", *[a for p in props for a in ("-p", p)], unit],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout
    out = {{}}
    for line in shown.splitlines():
        key, _, value = line.partition("=")
        out[key] = out[key] + "\\n" + value if key in out else value
    return out


def latest_gate():
    """The latest check before agentbox's manager started, at this boot, or None."""
    boot = (read("/proc/sys/kernel/random/boot_id") or "").strip()
    found = []
    for path in GATE_RECORDS:
        try:
            rec = json.loads(read(path) or "null")
        except ValueError:
            continue
        if isinstance(rec, dict) and rec.get("boot_id") == boot:
            found.append(dict(rec, gate_record=path))
    return max(found, key=lambda r: int(r.get("monotonic_us") or 0)) if found else None


def would_pass():
    """Whether the checks before the manager's start would pass now: None, or why not. The firewall's is its own
    check in nft's check mode (`decide`); WSL's lock locks first, as its gate does."""
    why = decide(False)
    if why:
        return why
    if WSL and subprocess.run([PYTHON, "-I", LOCK_SCRIPT, "ready"], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode != 0:
        return "WSL's lock isn't in place"
    return None


def gates_in_unit(shown):
    """Every check runs before the manager starts, and a failure stops the start: systemd's own view of the
    manager's ExecStartPre= (a missing drop-in, or a later one that empties the list, would skip them)."""
    return all(re.search(r"argv\\[\\]=" + re.escape(line) + r" ; ignore_errors=no ", shown) for line in GATES)


def inputs():
    """A digest of what the firewall's check reads, to tell whether it changed since a refused try."""
    return hashlib.sha256((gate_text() or "").encode()).hexdigest()


def held(last):
    """True while this timer's last try was refused and nothing the check reads has changed since,
    for up to an hour. Said once for each such try."""
    tried = latest(REVIVED)
    if not tried or not tried.get("ok") or int(last.get("monotonic_us") or 0) <= int(tried.get("monotonic_us") or 0):
        return False
    if last.get("gate_record") == LOCK_GATE_RECORD:
        # WSL's lock refused the try (a race: its "ready" passed first). What the lock reads isn't in
        # inputs(), so no hold: the next try waits for "ready" to pass again, which locks first.
        return False
    if tried.get("inputs") != inputs() or time.monotonic() * 1e6 - int(tried.get("monotonic_us") or 0) > HOLD_US:
        return False
    told = latest(HELD)
    if not told or told.get("try_us") != tried.get("monotonic_us"):
        say("agentbox's user manager stays down: its checks refused the start this timer tried ("
            + (last.get("why") or "a check failed") + "), and nothing they read has changed. It tries again when "
            + RULES + " or the addresses change, or in an hour")
        record_held(True, last.get("why") or "", try_us=tried.get("monotonic_us"))
    return True


def latest(path):
    """A record of this boot, or None."""
    boot = (read("/proc/sys/kernel/random/boot_id") or "").strip()
    try:
        rec = json.loads(read(path) or "null")
    except ValueError:
        return None
    return rec if isinstance(rec, dict) and rec.get("boot_id") == boot else None


def revive():
    """Start agentbox's user manager again only when lingering is on, it isn't running, the latest
    check before its start at this boot failed, and the checks would pass now. The start runs them again. A
    refused try waits for what the check reads to change (`held`)."""
    if not os.path.exists(LINGER):
        return
    manager = show(MANAGER, "ActiveState", "ExecStartPre")
    if manager.get("ActiveState") not in ("inactive", "failed"):
        return
    last = latest_gate()
    if not last or last.get("ok"):
        return
    if held(last) or would_pass() is not None:
        return
    if not gates_in_unit(manager.get("ExecStartPre", "")):
        say("agentbox's user manager stays down: systemd doesn't list all its checks before its start, so a start "
            "could skip them")
        return
    record_revived(True, last.get("why") or "", inputs=inputs())
    started = subprocess.run([SYSTEMCTL, "start", "--no-block", MANAGER], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
    if started.returncode != 0:
        say("couldn't start agentbox's user manager again: " + (started.stderr.strip()[:200] or "failed"))
        return
    say("started agentbox's user manager again, through its checks: its last start was refused ("
        + (last.get("why") or "a check failed") + "), and they pass now")


def watch_again():
    """The WSL lock's watcher, enabled but stopped (its trigger limit, say), starts again, and the lock runs."""
    shown = show(LOCK_PATH_UNIT, "ActiveState", "Result", "UnitFileState")
    if shown.get("UnitFileState") != "enabled" or shown.get("ActiveState") in ("active", "activating"):
        return
    why = shown.get("Result") if shown.get("Result") not in (None, "", "success") else shown.get("ActiveState")
    subprocess.run([SYSTEMCTL, "reset-failed", LOCK_PATH_UNIT, LOCK_UNIT], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    subprocess.run([SYSTEMCTL, "start", LOCK_PATH_UNIT], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run([SYSTEMCTL, "start", "--no-block", LOCK_UNIT], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    record_watcher(True, why or "stopped")
    say("the WSL lock's watcher had stopped (" + (why or "?") + "): started it again and ran the lock")


def refresh():
    code = main("refresh")
    for step in ((watch_again,) if WSL else ()) + (revive,):
        try:
            step()
        except Exception as e:
            say(step.__name__ + " failed: " + type(e).__name__)
    return code


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "refresh"
    sys.exit(gate() if mode == "gate" else refresh() if mode == "refresh" else main(mode))
'''


def wanted_files(uid: int, reach: list[int], wsl: bool | None = None) -> dict[str, str]:
    """Every file the firewall is loaded from, as this crewbox writes it."""
    wsl = on_wsl(wsl)
    script = {REFRESH_SCRIPT: render_refresh_script(uid, wsl)}
    if wsl:
        return {RULES: render(uid, reach, wsl=True), **script, **render_units(uid, wsl=True)}
    return {RULES: render(uid, reach), OWN_RULES: render_own(uid), **script, **render_units(uid)}


def public_addresses(text: str | None) -> list[str]:
    """The public addresses the refresh timer last found, from its state file (root's)."""
    try:
        data = json.loads(text or "")
    except ValueError:
        return []
    found = []
    for item in (data.get("addresses") or []) if isinstance(data, dict) else []:
        try:
            address = ipaddress.IPv4Address(str(item))
        except ValueError:
            continue
        if address.is_global:
            found.append(str(address))
    return found


def fill_text(addresses: list[str]) -> str:
    """nft commands that make the public-address set hold exactly these addresses."""
    text = f"flush set {TABLE} {PUBLIC_SET}\n"
    if addresses:
        text += f"add element {TABLE} {PUBLIC_SET} {{ {', '.join(addresses)} }}\n"
    return text


_SET = re.compile(r"set reach_tcp\s*\{(.*?)\n\s*\}", re.S)
_ELEMENTS = re.compile(r"elements\s*=\s*\{([^}]*)\}", re.S)


def parse_reach(text: str) -> list[int] | None:
    """The ports in the reach_tcp set of a rule file or of `nft list`; None if there's no such set."""
    found = _SET.search(text or "")
    if not found:
        return None
    elements = _ELEMENTS.search(found.group(1))
    if not elements:
        return []
    ports = []
    for item in elements.group(1).replace("\n", " ").split(","):
        item = item.strip()
        if not item.isdigit():
            return None
        ports.append(int(item))
    return sorted(ports)


def parse_t3_port(text: str | None) -> int:
    """T3's port from the server-runtime.json T3 writes (`port`, or its `origin`); T3's default before it has run.

    `agentbox` can write that file, so this is only ever a hint for `check`'s positive control,
    which `ss` must confirm (only `agentbox` listens there). The rules never use it.
    """
    from urllib.parse import urlsplit
    from .ui import raw_text, their_json
    try:
        state = their_json(text or "")  # agentbox's file, read for a port number only
        port = state.get("port")
        if not isinstance(port, int):
            port = urlsplit(raw_text(state.get("origin", "")) or "").port
    except (ValueError, AttributeError, TypeError):
        return T3_DEFAULT_PORT
    return port if isinstance(port, int) and 0 < port < 65536 else T3_DEFAULT_PORT


# --- root steps --------------------------------------------------------------------------


def _system(argv: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run([system_program(argv[0]), *argv[1:]], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, env={"PATH": SYSTEM_PATH + ":/usr/sbin:/sbin", "LANG": "C.UTF-8"}, **kwargs)


def _read(path: str) -> str | None:
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def root_owned(path: str) -> bool:
    """Owned by root and writable by nobody else; so is its folder."""
    return _root_owned(path)


def _write_root_file(path: str, text: str) -> None:
    rootfile.write(path, text)


def live_problem(uid: int, reach: list[int], wsl: bool | None = None) -> str | None:
    """Why the live table differs from what crewbox wants, or None. Needs root."""
    wsl = on_wsl(wsl)
    listed = _system(["nft", "list", "table", *TABLE.split()])
    if listed.returncode != 0:
        return "the table isn't loaded"
    text = listed.stdout
    if f"meta skuid {uid} jump agentbox_out" not in text:
        return f"its output chain doesn't send uid {uid}'s packets to its rules"
    if parse_reach(text) != sorted(set(reach)):
        return f"its ports differ ({parse_reach(text)})"
    if 'comment "T3"' in text:
        return "it still has the rule for T3's port, which crewbox no longer writes"
    if wsl and ("jump answer" not in text or "socket cgroupv2" in text):
        return "it isn't the WSL variant (no check on listeners' answers)"
    # `nft list` prints `meta oifname` as `oifname`.
    loopback = f"ip daddr {LOOPBACK_V4} goto refuse" if wsl else f'ip daddr {LOOPBACK_V4} oifname != "lo" goto refuse'
    if f"set {PUBLIC_SET} " not in text or loopback not in text.replace("meta oifname", "oifname"):
        return ("it is from an older crewbox (no set for this network's public address, or loopback addresses "
                "aren't refused off lo)")
    if wsl:
        if f"ct mark & {ANSWERED_MARK:#010x} == {ANSWERED_MARK:#010x} accept" not in text:
            return ("it refuses agentbox its own listeners for a minute after they close a connection "
                    "(an early version's WSL rules)")
        return None
    if own_slice_exists(uid) and "socket cgroupv2" not in text:
        return "agentbox's own-listener rule isn't loaded"
    return None


def nft_error(text: str) -> str:
    """nft's complaint alone: it quotes the input it rejects, which can hold this network's public address,
    and crewbox's errors reach the terminal and logs."""
    said = "; ".join(line.split("Error:", 1)[1].strip() for line in text.splitlines() if "Error:" in line)
    return re.sub(r"[0-9A-Fa-f.:]*[0-9][.:][0-9A-Fa-f.:]+", "<address>", said or "nft failed")[:300]


def load(uid: int, wsl: bool | None = None) -> None:
    """Load the rule files in one transaction: the table, the own-listener rule if the slice exists,
    and the public address the refresh timer last found."""
    text = _read(RULES) or ""
    if not on_wsl(wsl) and own_slice_exists(uid):
        text += "\n" + (_read(OWN_RULES) or "")
    text += "\n" + fill_text(public_addresses(_read(PUBLIC_STATE)))
    result = _system(["nft", "-f", "-"], input=text)
    if result.returncode != 0:
        raise CrewboxError(f"nft could not load {RULES}: {nft_error(result.stderr)}")


def setup(agent_uid: int, wsl: bool | None = None) -> bool:
    """The firewall root step: write its files, enable its units, load it. Returns True if anything changed.

    It reads only root's files: the ports list and the rule files under /etc/crewbox, the units,
    and the cgroup folder. Nothing in agentbox's home.
    """
    wsl = on_wsl(wsl)
    units = [*unit_names(wsl), REFRESH_TIMER]
    reach = config.reach_ports()
    files = wanted_files(agent_uid, reach, wsl)
    stale = [path for path, text in files.items() if _read(path) != text or not root_owned(path)]
    shown = ", ".join(str(p) for p in sorted(set(reach))) or "none"
    why = {RULES: f"on this host agents may reach ports {shown}, DNS and their own listeners, T3 among them; "
                  "loopback addresses only through lo; never this network's public address",
           REFRESH_SCRIPT: "looks up this network's public address every five minutes, and loads the rules again "
                           "if something deleted them",
           os.path.join(UNIT_DIR, UNIT): "loads the rules before anything of agentbox's can start at boot"}
    for path in stale:
        plan(f"write {path}" + (f" ({why[path]})" if path in why else ""))
    if stale:
        # Check the new rules before writing anything: a file nft rejects must never reach /etc.
        own = not wsl and own_slice_exists(agent_uid)
        candidate = files[RULES] + ("\n" + files[OWN_RULES] if own else "")
        checked = _system(["nft", "-c", "-f", "-"], input=candidate)
        if checked.returncode != 0:
            raise CrewboxError(f"nft rejects the new rules, so nothing was changed: {checked.stderr.strip()[:400]}")
    for path in stale:
        _write_root_file(path, files[path])
    if any(path.startswith(UNIT_DIR) for path in stale):
        _system(["systemctl", "daemon-reload"])
    enabled = _system(["systemctl", "is-enabled", *units]).stdout.split()
    if enabled != ["enabled"] * len(units):
        plan(f"enable {UNIT} (loads the rules at boot)"
             + ("" if wsl else f", {OWN_UNIT} (each time {AGENT_USER}'s services start)")
             + f" and {REFRESH_TIMER} (every minute)")
        result = _system(["systemctl", "enable", *units])
        if result.returncode != 0:
            raise CrewboxError(f"`systemctl enable {' '.join(units)}` failed: {result.stderr.strip()[:300]}")
    problem = None if stale else live_problem(agent_uid, reach, wsl)
    did = bool(stale) or enabled != ["enabled"] * len(units)
    if stale or problem:
        plan("load the firewall for " + AGENT_USER + (f" ({problem})" if problem else ""))
        load(agent_uid, wsl)
        did = True
    user_manager = _system(["systemctl", "is-active", f"user@{agent_uid}.service"]).stdout.strip() == "active"
    for unit in units:
        if unit == OWN_UNIT and not user_manager:
            continue
        if _system(["systemctl", "is-active", unit]).stdout.strip() != "active":
            _system(["systemctl", "start", unit])
            did = True
    if not public_addresses(_read(PUBLIC_STATE)):
        plan("look up this network's public address now, so agents are refused it from the start")
        _system(["systemctl", "start", REFRESH_UNIT])
        if public_addresses(_read(PUBLIC_STATE)):
            changed(f"{AGENT_USER} is refused this network's public address (looked up every five minutes)")
        else:
            warn("couldn't look up this network's public address (no internet?); the timer tries every five "
                 f"minutes. `journalctl -u {REFRESH_UNIT}` says why")
        did = True
    problem = live_problem(agent_uid, reach, wsl)
    if problem:
        raise CrewboxError(f"The firewall didn't load as written: {problem}. See `sudo nft list table {TABLE}`.")
    for why in other_firewalls(lambda argv: _system(argv)):
        warn(why)
    if did:
        changed(f"the {AGENT_USER} firewall is on: other machines on your networks refused; on this host, "
                f"ports {shown}, DNS and {AGENT_USER}'s own listeners (T3 among them) only")
    else:
        done(f"the {AGENT_USER} firewall is on (ports {shown}, DNS and {AGENT_USER}'s own listeners on this host)")
    return did


# --- tailscaled's socket ----------------------------------------------------------

ACL_ATTR = "system.posix_acl_access"
USER_OBJ, USER, GROUP_OBJ, GROUP, MASK, OTHER = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
NO_ID = 0xFFFFFFFF


def acl_entries(blob: bytes) -> list[tuple[int, int, int]]:
    """(tag, perm, id) entries of a POSIX ACL attribute."""
    if len(blob) < 4 or struct.unpack_from("<I", blob)[0] != 2:
        raise ValueError("not a version 2 POSIX ACL")
    return [struct.unpack_from("<HHI", blob, 4 + 8 * i) for i in range((len(blob) - 4) // 8)]


def acl_blob(entries: list[tuple[int, int, int]]) -> bytes:
    ordered = sorted(entries, key=lambda e: (e[0], e[2] if e[0] in (USER, GROUP) else 0))
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in ordered)


def with_denial(entries: list[tuple[int, int, int]] | None, mode: int, uid: int) -> list[tuple[int, int, int]]:
    """The ACL with `user:<uid>:---` added (what `setfacl -m u:<uid>:---` does), its mask recalculated."""
    if not entries:
        entries = [(USER_OBJ, (mode >> 6) & 7, NO_ID), (GROUP_OBJ, (mode >> 3) & 7, NO_ID), (OTHER, mode & 7, NO_ID)]
    kept = [e for e in entries if not (e[0] == USER and e[2] == uid) and e[0] != MASK]
    kept.append((USER, 0, uid))
    group_class = 0
    for tag, perm, _ in kept:
        if tag in (USER, GROUP_OBJ, GROUP):
            group_class |= perm
    kept.append((MASK, group_class, NO_ID))
    return kept


def denies(path: str, uid: int) -> bool:
    """The folder's ACL has `user:<uid>:---`."""
    try:
        return any(tag == USER and ident == uid and perm == 0
                   for tag, perm, ident in acl_entries(os.getxattr(path, ACL_ATTR)))
    except (OSError, ValueError):
        return False


def tailscale_sockets() -> list[str]:
    seen, found = set(), []
    for path in TAILSCALE_SOCKETS:
        try:
            real = os.path.realpath(path)
            if stat.S_ISSOCK(os.stat(real).st_mode) and real not in seen:
                seen.add(real)
                found.append(real)
        except OSError:
            continue
    return found


def close_tailscaled(agent_uid: int) -> bool:
    """The tailscaled root step. Returns True if it changed anything."""
    did = False
    for sock in tailscale_sockets():
        folder = os.path.dirname(sock)
        if denies(folder, agent_uid):
            done(f"tailscaled's socket is closed to {AGENT_USER} (an ACL entry on {folder})")
            continue
        plan(f"close tailscaled's socket to {AGENT_USER}: an ACL entry user:{AGENT_USER}:--- on {folder}, "
             f"so agents can't have tailscaled connect for them (`tailscale nc`)")
        try:
            current = acl_entries(os.getxattr(folder, ACL_ATTR))
        except OSError:
            current = None
        mode = stat.S_IMODE(os.stat(folder).st_mode)
        os.setxattr(folder, ACL_ATTR, acl_blob(with_denial(current, mode, agent_uid)))
        if not denies(folder, agent_uid):
            raise CrewboxError(f"The ACL on {folder} didn't take. Nothing else was changed.")
        changed(f"{AGENT_USER} can no longer reach tailscaled's socket ({sock})")
        if folder.startswith(("/run/", "/var/run/")):
            warn(f"{folder} is made again at each boot, so the entry goes with it; crewbox measured only the "
                 f"snap's folder. `crewbox check` fails if {AGENT_USER} can reach the socket again.")
        did = True
    return did


# --- check: run as agentbox, and as the member for the controls ----------------------------

PROBE = r"""
import errno, json, socket, sys, time
out = {}
for label, kind, host, port in json.loads(sys.stdin.read()):
    t = time.monotonic()
    try:
        if kind == "ndp":
            # One empty UDP datagram. If IPv6 neighbor discovery can't resolve the next hop, the kernel
            # reports "Address unreachable" (EHOSTUNREACH) after about 3 s; if it can, the datagram
            # leaves and the wait ends in a timeout (or ECONNREFUSED, if the router answers).
            family, _, _, _, target = socket.getaddrinfo(host, port, socket.AF_INET6, socket.SOCK_DGRAM, 0,
                                                         socket.AI_NUMERICHOST)[0]
            s = socket.socket(family, socket.SOCK_DGRAM)
            s.setsockopt(socket.IPPROTO_IPV6, getattr(socket, "IPV6_RECVERR", 25), 1)
            s.settimeout(max(float(sys.argv[1]), 6.0))
            try:
                s.connect(target)
                s.send(b"")
                s.recv(64)
                r = "reply"
            finally:
                s.close()
            out[label] = {"result": r, "ms": int((time.monotonic() - t) * 1000)}
            continue
        if kind == "unix":
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            target = host
        elif kind.startswith("bound:"):
            # A loopback address sent out of a network device (SO_BINDTODEVICE, 25), not lo.
            family, _, _, _, target = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM,
                                                         flags=socket.AI_NUMERICHOST)[0]
            s = socket.socket(family, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_BINDTODEVICE", 25), kind[6:].encode())
        else:
            family, _, _, _, target = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM,
                                                         flags=socket.AI_NUMERICHOST)[0]
            s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(float(sys.argv[1]))
        try:
            s.connect(target)
            r = "connected"
        finally:
            s.close()
    except socket.timeout:
        r = "timeout"
    except OSError as e:
        r = errno.errorcode.get(e.errno, str(e.errno))
    out[label] = {"result": r, "ms": int((time.monotonic() - t) * 1000)}
print(json.dumps(out))
"""


def default_device(route_text: str) -> str | None:
    """The device of the IPv4 default route, from /proc/net/route (where a bound SYN would leave)."""
    for line in route_text.splitlines()[1:]:
        fields = line.split()
        if len(fields) > 3 and fields[1] == "00000000" and fields[0] != "lo":
            return fields[0]
    return None


def lookup_public(urlopen=None) -> str | None:
    """This network's public IPv4 address, looked up as the member for check's try; never printed."""
    import ssl
    import urllib.request
    urlopen = urlopen or (lambda url: urllib.request.urlopen(url, timeout=10, context=ssl.create_default_context()))
    for url in PUBLIC_SOURCES:
        try:
            with urlopen(url) as answer:
                text = answer.read(4096).decode("ascii", "replace")
        except (OSError, ValueError):
            continue
        for line in text.splitlines():
            if line.startswith("ip="):
                try:
                    address = ipaddress.ip_address(line[3:].strip())
                except ValueError:
                    break
                if address.version == 4 and address.is_global:
                    return str(address)
                break
    return None


def judge_at_boot(shown: dict[str, str], manager: dict[str, str], gate: dict | None = None,
                  uid: int | str = "<uid>", linger: bool = True) -> tuple[str, str]:
    """What the firewall unit did at this boot (systemd's record, which starts afresh at each boot),
    against agentbox's user manager's start. `shown` and `manager` are `systemctl show` of each; `gate` is the
    manager's last check at this boot (`/run/crewbox/gate-firewall.json`), which sees a table deleted since.
    A failure says whether the manager is down, and what brings it back: the timer only when
    lingering is on (`linger`)."""
    state, result = shown.get("ActiveState", ""), shown.get("Result", "")
    when = shown.get("ActiveEnterTimestamp") or "?"
    unit = f"user@{uid}.service"
    if manager.get("ActiveState") == "active":
        manager_now = f"{AGENT_USER}'s user manager is running"
    elif linger:
        manager_now = (f"{AGENT_USER}'s user manager isn't running: once its check would pass, the refresh timer starts "
                       f"it again within a minute, through that check; `sudo systemctl start {unit}` does it now")
    else:
        manager_now = (f"{AGENT_USER}'s user manager isn't running, and lingering is off, so the refresh timer won't "
                       f"start it again (that needs lingering); `sudo systemctl start {unit}` does, through its check")
    if state != "active" or result not in ("", "success"):
        return "FAIL", (f"{UNIT} is {state or '?'} ({result or '?'}) at this boot: it didn't load the table. "
                        f"`journalctl -b -u {UNIT}` says why. The refresh timer loads the table again within a minute "
                        f"if it can, and {AGENT_USER}'s user manager doesn't start without it. {manager_now}")
    loaded_at = int(shown.get("ActiveEnterTimestampMonotonic") or 0)
    if gate and not gate.get("ok") and int(gate.get("monotonic_us") or 0) > loaded_at:
        return "FAIL", (f"{UNIT} loaded the table at {when}, but {AGENT_USER}'s user manager's check after that "
                        f"found {gate.get('why') or 'it missing'}. The refresh timer loads the table again within a "
                        f"minute; `journalctl -b -u {REFRESH_UNIT}` says if it can't. {manager_now}")
    began = int(manager.get("ExecMainStartTimestampMonotonic") or 0)
    if began and loaded_at > began:
        order = (f"it was loaded again after {AGENT_USER}'s user manager started (a restart); the manager's own check "
                 "says whether it was in place at its start")
    elif began:
        order = f"before {AGENT_USER}'s user manager started at {manager.get('ExecMainStartTimestamp') or '?'}"
    else:
        order = f"{AGENT_USER}'s user manager hasn't started"
    return "PASS", f"{UNIT} loaded the table at {when}, at this boot; {order}"


def judge_refresh(enabled: str, active: str, result: str, status: str, linger: bool = True) -> tuple[str, str]:
    """The timer that keeps the public address current and the table loaded. It starts
    agentbox's manager again only when lingering is on (`linger`)."""
    if enabled != "enabled" or active != "active":
        return "FAIL", (f"{REFRESH_TIMER} is {enabled or '?'} and {active or '?'}: this network's public address "
                        f"isn't kept current, and nothing loads the table again if something deletes it. Run "
                        f"`{_setup_sudo()}`")
    if result not in ("", "success") or status not in ("", "0"):
        return "WARN", (f"{REFRESH_UNIT}'s last run ended in {shown(result)} (exit {shown(status)}): see `journalctl -u "
                        f"{REFRESH_UNIT}`")
    revive = (f"starts {AGENT_USER}'s user manager again after a start its checks refused once they would pass"
              if linger else f"would start {AGENT_USER}'s user manager again after a refused start, but lingering is "
                             "off, so it doesn't (that needs lingering)")
    return "PASS", (f"{REFRESH_TIMER} runs every minute: it loads the table again if it's gone, looks up this "
                    f"network's public address every five minutes, {revive}, and on WSL starts the lock's watcher "
                    "again if it stopped")


def default_gateway(route_text: str) -> str | None:
    """The IPv4 default gateway from /proc/net/route."""
    for line in route_text.splitlines()[1:]:
        fields = line.split()
        if len(fields) > 3 and fields[1] == "00000000" and int(fields[3], 16) & 0x2:
            raw = int(fields[2], 16)
            return ".".join(str((raw >> shift) & 0xFF) for shift in (0, 8, 16, 24))
    return None


def default_gateway6(route_text: str) -> str | None:
    """The IPv6 default gateway from /proc/net/ipv6_route, as "address%device" (it's usually link-local)."""
    import ipaddress
    for line in route_text.splitlines():
        f = line.split()
        if (len(f) >= 10 and f[0] == "0" * 32 and f[1] == "00" and f[4] != "0" * 32
                and int(f[8], 16) & 0x2):
            address = ipaddress.IPv6Address(bytes.fromhex(f[4]))
            return f"{address}%{f[9]}" if address.is_link_local else str(address)
    return None


def judge_host_ipv6(member: dict | None) -> tuple[str, str]:
    """The member's own IPv6 to the router: the firewall must leave the kernel's own packets alone.

    An early version's rules judged packets with no owner (IPv6 neighbor discovery) as agentbox's,
    and the whole host lost IPv6 ("Address unreachable"). The member sends one UDP datagram to the
    router: EHOSTUNREACH means neighbor discovery failed; a timeout means the datagram left.
    """
    got = (member or {}).get("result", "not tried")
    if got in ("timeout", "reply", "ECONNREFUSED"):
        return "PASS", (f"neighbor discovery reaches the router for the member ({got}): the firewall leaves "
                        "the host's own packets alone")
    if got in ("EHOSTUNREACH", "ENETUNREACH", "EADDRNOTAVAIL"):
        return "FAIL", (f"the member's own IPv6 can't reach the router ({got}): neighbor discovery is failing. "
                        f"If `sudo nft delete table {TABLE}` fixes it, the firewall is catching the kernel's own "
                        f"packets: run `{apply_command()}` with this crewbox")
    return "WARN", f"the member's own datagram to the IPv6 router ended in {got}"


def blocked_listener(listeners, open_ports: set[int], agent_uid: int) -> int | None:
    """A loopback or all-interface port someone other than agentbox listens on that agents may not reach."""
    ports = sorted({l.port for l in listeners if l.scope in ("loopback", "all") and l.uid != agent_uid
                    and l.port not in open_ports and l.port != 53})
    return 22 if 22 in ports else (ports[0] if ports else None)


def own_tailscale(listeners, open_ports: set[int], agent_uid: int) -> tuple[str, int] | None:
    """A port on this host's own Tailscale address that agents may not reach (tailscaled's own, usually)."""
    import ipaddress
    tailnet = ipaddress.ip_network("100.64.0.0/10")
    for l in sorted(listeners, key=lambda l: l.port):
        try:
            on_tailnet = ipaddress.ip_address(l.address) in tailnet
        except ValueError:
            continue
        if on_tailnet and l.uid != agent_uid and l.port not in open_ports:
            return l.address, l.port
    return None


def judge_refused(what: str, agent: dict | None, member: dict | None) -> tuple[str, str]:
    """A target agentbox must be refused by the firewall, with the member's own try as the control."""
    target = shown(what)
    PASS, FAIL, WARN = "PASS", "FAIL", "WARN"
    if not agent:
        return FAIL, f"{target}: no result from the try as {AGENT_USER}"
    got = shown(agent["result"])  # the probe runs as agentbox
    control = shown(member["result"]) if member else "not tried"
    if got == "connected":
        return FAIL, f"{AGENT_USER} connected to {target}; the firewall isn't stopping it (run `{apply_command()}`)"
    if got not in REFUSED:
        return FAIL, (f"{AGENT_USER}'s try at {target} ended in {got}, not the firewall's refusal "
                      f"(EHOSTUNREACH); the member's: {control}")
    if control == "connected" or control == "ECONNREFUSED" or (control != got and control != "not tried"):
        return PASS, f"refused for {AGENT_USER} ({got}, {shown(agent['ms'])} ms); the member's own try: {control}"
    return WARN, (f"refused for {AGENT_USER} ({got}), but the member's own try ended the same way ({control}), "
                  "so this doesn't show the firewall did it")


FILES_TARGET = "rule files and units"


def judge_files(found: dict[str, str | None], owned: dict[str, bool], expected: list[int], units: list[str],
                wanted: dict[str, str], names: tuple[str, ...] = (UNIT, OWN_UNIT)) -> tuple[str, str]:
    """Every file the firewall loads from (both rule files, both units), as this crewbox writes them."""
    if found.get(RULES) is None:
        return "FAIL", f"{RULES} is missing: the firewall isn't installed (run `{apply_command()}`)"
    missing = [path for path in wanted if found.get(path) is None]
    if missing:
        return "FAIL", f"{', '.join(missing)} missing, so the firewall isn't all there (run `{apply_command()}`)"
    loose = [path for path in wanted if not owned.get(path)]
    if loose:
        return "FAIL", (f"{', '.join(loose)} or its folder is not root's alone; anyone who can write it can open the "
                        "firewall")
    reach = parse_reach(found[RULES])
    if reach != sorted(expected):
        return "FAIL", (f"{RULES} lets agents reach ports {reach}, but the ports marked \"agents may reach\" are "
                        f"{sorted(expected)} (run `{apply_command()}`)")
    differ = [path for path, text in wanted.items() if found.get(path) != text]
    if differ:
        return "FAIL", (f"{', '.join(differ)} isn't what this crewbox writes (from an older version, or changed by "
                        f"hand?): run `{apply_command()}`")
    if units != ["enabled"] * len(names):
        return "FAIL", (f"{', '.join(names)} {'aren' if len(names) > 1 else 'isn'}'t "
                        f"{'all ' if len(names) > 1 else ''}enabled ({' '.join(units) or '?'}), so a reboot drops it")
    shown = ", ".join(str(p) for p in sorted(expected)) or "none"
    return "PASS", (f"{', '.join(os.path.basename(p) for p in wanted)}: as this crewbox writes them, root's alone, "
                    f"units enabled; ports marked \"agents may reach\": {shown} (plus DNS and agentbox's own "
                    "listeners, T3 among them)")


# Services that would replace or wipe crewbox's table: nftables.service runs /etc/nftables.conf,
# which on Debian and Ubuntu starts with `flush ruleset`; firewalld manages the host's rules itself.
OTHER_FIREWALLS = ("nftables.service", "firewalld.service")
NFTABLES_CONF = "/etc/nftables.conf"


def other_firewalls(run) -> list[str]:
    """Why each other firewall service that is enabled or running could undo crewbox's table.

    `run(argv)` runs systemctl (as root in setup, as the member in check) and returns a CompletedProcess.
    """
    found = []
    for unit in OTHER_FIREWALLS:
        enabled = (run(["systemctl", "is-enabled", unit]).stdout or "").strip()
        active = (run(["systemctl", "is-active", unit]).stdout or "").strip()
        states = [s for s, on in ((enabled, enabled.startswith("enabled")), ("active", active == "active")) if on]
        if not states:
            continue
        if unit == "nftables.service":
            flushes = "flush ruleset" in (_read(NFTABLES_CONF) or "")
            why = (f"{NFTABLES_CONF} starts with `flush ruleset`, which deletes crewbox's table"
                   if flushes else f"it loads {NFTABLES_CONF}, which may delete or replace crewbox's table")
            found.append(f"{unit} is {' and '.join(states)}: {why} at boot, in an order nothing sets. Turn it off "
                         f"(`sudo systemctl disable --now {unit}`), or take the flush out of its file")
        else:
            found.append(f"{unit} is {' and '.join(states)}: it manages the host's rules itself and may replace "
                         f"crewbox's table when it starts or reloads. crewbox wasn't measured beside it")
    return found


def judge_other_firewalls(found: list[str]) -> tuple[str, str]:
    if found:
        return "WARN", "; ".join(found)
    return "PASS", f"neither {' nor '.join(OTHER_FIREWALLS)} is enabled or running, so nothing else rewrites the rules"


def judge_tailscaled(path: str, agent: dict | None) -> tuple[str, str]:
    got = shown((agent or {}).get("result", "no result"))  # the probe runs as agentbox
    if got in ("EACCES", "EPERM"):
        return "PASS", f"{AGENT_USER} can't reach it ({got}), so it can't have tailscaled connect for it"
    if got == "connected":
        return "FAIL", (f"{AGENT_USER} can reach it: through `tailscale nc`, tailscaled (root) connects anywhere for "
                        f"it, around the firewall. Run `{_setup_sudo()}`")
    return "WARN", f"{AGENT_USER}'s try ended in {got}"


def judge_own(what: str, agent: dict | None, member: dict | None, wsl: bool = False) -> tuple[str, str]:
    """The positive control: agentbox reaches one of its own listeners (T3's, when `ss` confirms it's
    agentbox's alone), so its refusals are the firewall's, not a broken probe, and the own-listener
    rule, which T3 Connect and Preview go through, is loaded. On WSL there's no such rule to
    load: agentbox's own listener is told by its answers, and a refusal means the firewall took one
    of them for another account's."""
    target = shown(what)
    got = shown((agent or {}).get("result", "no result"))  # the probe runs as agentbox
    control = shown((member or {}).get("result", "not tried"))
    if got == "connected":
        return "PASS", (f"{AGENT_USER} reached {target}, as it must: the own-listener rule is loaded (T3 Connect "
                        "goes through it)")
    if got in REFUSED and wsl:
        return "FAIL", (f"{AGENT_USER} is refused at {target} ({got}), so T3 Connect and Preview break. On WSL the "
                        f"firewall refuses a port to {AGENT_USER} for a minute after an answer from it that isn't "
                        f"{AGENT_USER}'s own listener's; rules older than this crewbox's did that too once the "
                        f"listener had closed a connection. Run `{apply_command()}`, then check again")
    if got in REFUSED:
        return "FAIL", (f"{AGENT_USER} is refused at {target} ({got}): the own-listener rule isn't loaded "
                        f"({OWN_UNIT}), so T3 Connect and Preview break. Run `{apply_command()}`")
    return "WARN", f"neither {AGENT_USER} ({got}) nor the member ({control}) reached {target}: is T3 running?"


def judge_fastopen(text: str | None) -> tuple[str, str]:
    """WSL: TCP Fast Open's server side would hand a SYN's data to a listener before the firewall
    sees its answer, so it must stay off (bit 2 of net.ipv4.tcp_fastopen)."""
    try:
        value = int((text or "").strip())
    except ValueError:
        return "WARN", f"could not read {TCP_FASTOPEN}"
    if value & 0x2:
        return "FAIL", (f"{TCP_FASTOPEN} is {value}: TCP Fast Open's server side is on, so data in {AGENT_USER}'s "
                        "first packet reaches another account's listener before the firewall refuses it. Set it "
                        "back to 1 (`sudo sysctl net.ipv4.tcp_fastopen=1`)")
    return "PASS", (f"{TCP_FASTOPEN} is {value}: TCP Fast Open's server side is off, so nothing {AGENT_USER} sends "
                    "reaches another account's listener before the firewall refuses it")


def own_control(listeners, agent_uid: int, hint: int | None = None) -> tuple[str, str, int] | None:
    """(label, address, port) of a listener only agentbox has, for the positive control.

    T3's port from its runtime file (`hint`) is used only when `ss`, run as the member, shows
    agentbox's uid alone on it: agentbox can write that file, not the socket owners `ss` shows.
    """
    by_port: dict[int, list] = {}
    for l in listeners:
        by_port.setdefault(l.port, []).append(l)
    own = {port: found for port, found in by_port.items()
           if all(l.uid == agent_uid for l in found) and any(l.scope in ("loopback", "all") for l in found)}
    if not own:
        return None
    port = hint if hint in own else min(own)

    def target(l):
        if l.scope == "all":
            return "::1" if ":" in l.address else "127.0.0.1"
        return l.address
    found = sorted((l for l in own[port] if l.scope in ("loopback", "all")), key=lambda l: ":" in l.address)
    address = target(found[0])
    shown = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
    label = f"T3's port {shown}" if port == hint else f"{AGENT_USER}'s own listener {shown}"
    return label, address, port


def member_probe(targets: list, timeout: float = PROBE_TIMEOUT) -> dict:
    # Targets on stdin, never in argv: they hold this network's public address.
    result = subprocess.run([system_program("python3"), "-I", "-c", PROBE, str(timeout)], input=json.dumps(targets),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            env={"PATH": SYSTEM_PATH, "LANG": "C.UTF-8"}, timeout=120)
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        return {}


def agent_uid_of(user: str = AGENT_USER) -> int:
    return pwd.getpwnam(user).pw_uid
