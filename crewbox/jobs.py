"""agentbox may not schedule jobs with cron or at.

cron runs a user's `@reboot` jobs as soon as it starts, which nothing orders after crewbox's
locks: at a WSL start, agentbox's job reached WSL's interop sockets 0.37 s before the lock shut
them. cron and at also let an agent keep code running after T3 stops. So agentbox is listed in
`/etc/cron.deny`, and in `/etc/at.deny` when at is installed (its package ships that file). An
`/etc/cron.allow` or `/etc/at.allow`, if there is one, takes over: agentbox must not be in it.
Setup also removes any crontab or at job agentbox already has.

agentbox's services also run with no_new_privs, so `crontab`, which is setgid, can't
write its spool from them anyway; the deny files hold for `sudo -u agentbox` as well.
"""

from __future__ import annotations

import os
import pwd
import subprocess

from . import AGENT_USER, rootfile
from .agentbox import SYSTEM_PATH, system_program
from .ui import CrewboxError, changed, done, plan, shown, theirs, warn

ROW = "Scheduled jobs"
CRON_DENY, CRON_ALLOW = "/etc/cron.deny", "/etc/cron.allow"
AT_DENY, AT_ALLOW = "/etc/at.deny", "/etc/at.allow"
CRONTABS = "/var/spool/cron/crontabs"
AT_SPOOL = "/var/spool/cron/atjobs"
AT_PROGRAM = "/usr/bin/at"
# What `check` tries as agentbox, to see the tool refuse it. On Ubuntu 22.04 `at` (and `atq`, a link to it)
# is setuid daemon, so root alone can't change it; crewbox never runs such a program, as any account, and judges at
# by its deny file and its spool instead.
TRIES = (("cron", "/usr/bin/crontab", ["-l"]), ("at", "/usr/bin/atq", []))
# (name, deny file, allow file, whether the tool is there to deny)
TOOLS = (("cron", CRON_DENY, CRON_ALLOW), ("at", AT_DENY, AT_ALLOW))


def _system(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run([system_program(argv[0]), *argv[1:]], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, env={"PATH": SYSTEM_PATH + ":/usr/sbin:/sbin", "LANG": "C.UTF-8"})


def listed(text: str | None, user: str) -> bool:
    """`user` has a line of its own in an allow or deny file."""
    return any(line.strip() == user for line in (text or "").splitlines())


def installed(tool: str) -> bool:
    """cron.deny is written whether or not cron is installed (no package owns it); at.deny only with at."""
    return tool == "cron" or os.path.exists(AT_PROGRAM)


def denied(tool: str, user: str = AGENT_USER) -> tuple[bool, str]:
    """(whether `user` may not use the tool, the file that decides it)."""
    deny, allow = {"cron": (CRON_DENY, CRON_ALLOW), "at": (AT_DENY, AT_ALLOW)}[tool]
    allow_text = rootfile.read(allow)
    if allow_text is not None:
        return not listed(allow_text, user), allow
    return listed(rootfile.read(deny), user), deny


def _append_line(path: str, user: str) -> None:
    """Add `user` on a line of its own, keeping the file's other lines, owner and mode (644 if new)."""
    text = rootfile.read(path)
    if text is None:
        rootfile.write(path, user + "\n", mode=0o644)
        return
    st = os.stat(path)
    tmp = f"{path}.crewbox-tmp"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text + ("" if text.endswith("\n") or not text else "\n") + user + "\n")
    os.chown(tmp, st.st_uid, st.st_gid)
    os.chmod(tmp, st.st_mode & 0o7777)
    os.replace(tmp, path)


def remove_line(path: str, user: str) -> bool:
    """Take `user`'s own line out of a deny file (uninstall). Returns True if it was there.

    The file stays, even empty: with no at.deny (and no at.allow) only root may use at, while an empty one
    lets everyone, as before crewbox (at(1)); cron treats both alike on Debian and Ubuntu (crontab(1)).
    """
    text = rootfile.read(path)
    if text is None or not listed(text, user):
        return False
    kept = [line for line in text.splitlines() if line.strip() != user]
    st = os.stat(path)
    tmp = f"{path}.crewbox-tmp"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("".join(line + "\n" for line in kept))
    os.chown(tmp, st.st_uid, st.st_gid)
    os.chmod(tmp, st.st_mode & 0o7777)
    os.replace(tmp, path)
    return True


def at_jobs(uid: int) -> list[str]:
    """agentbox's waiting at jobs, as files in at's spool (root reads it)."""
    try:
        names = os.listdir(AT_SPOOL)
    except OSError:
        return []
    found = []
    for name in sorted(names):
        path = os.path.join(AT_SPOOL, name)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if st.st_uid == uid and not name.startswith("."):
            found.append(path)
    return found


def setup(user: str = AGENT_USER) -> bool:
    """The root step: agentbox in cron.deny (and at.deny), and none of its jobs left. True if it changed anything."""
    did = False
    for tool, deny, allow in TOOLS:
        if not installed(tool):
            continue
        allow_text = rootfile.read(allow)
        if allow_text is not None:
            if listed(allow_text, user):
                raise CrewboxError(f"{allow} lets {user} use {tool}, whose jobs run before crewbox's locks at boot. "
                                   f"Take its line out of {allow}, then run setup again.")
            done(f"only the accounts in {allow} may use {tool}; {user} isn't one")
            continue
        if listed(rootfile.read(deny), user):
            done(f"{user} may not use {tool} ({deny})")
            continue
        plan(f"add {user} to {deny}: agents can't schedule {tool} jobs, which ran before crewbox's locks at boot")
        _append_line(deny, user)
        changed(f"{user} may no longer use {tool}")
        did = True
    uid = pwd.getpwnam(user).pw_uid
    crontab = os.path.join(CRONTABS, user)
    if os.path.lexists(crontab):
        plan(f"remove {user}'s crontab ({crontab}): an agent wrote it, and it runs at the next boot")
        result = _system(["crontab", "-u", user, "-r"])
        if result.returncode != 0 and os.path.lexists(crontab):
            raise CrewboxError(f"`crontab -u {user} -r` failed: {result.stderr.strip()[:300]}")
        changed(f"{user}'s crontab is gone")
        did = True
    jobs = at_jobs(uid)
    if jobs:
        plan(f"remove {user}'s {len(jobs)} waiting at job(s) from {AT_SPOOL}")
        for path in jobs:
            os.unlink(path)
        changed(f"{user}'s at jobs are gone")
        did = True
    return did


def spooled(tool: str, user: str = AGENT_USER) -> list[str] | None:
    """`user`'s jobs already in the tool's spool, which a deny file doesn't stop from running: None when this
    process can't read the spool (it's root's; `check` as the member can't)."""
    if tool == "cron":
        crontab = os.path.join(CRONTABS, user)
        try:
            os.lstat(crontab)
            return [crontab]
        except FileNotFoundError:
            return [] if os.access(CRONTABS, os.R_OK | os.X_OK) else None
        except OSError:
            return None
    if not os.access(AT_SPOOL, os.R_OK | os.X_OK):
        return None if os.path.isdir(AT_SPOOL) else []
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return []
    return at_jobs(uid)


def judge_spool(tool: str, found: list[str] | None) -> tuple[str, str] | None:
    """A job already spooled runs whatever the deny file says. None when there's nothing to add."""
    from .launcher import setup_sudo
    if found:
        return "FAIL", (f"{AGENT_USER} already has {len(found)} {tool} job(s) waiting ({', '.join(found[:3])}), which run "
                        f"at boot before crewbox's locks. Run `{setup_sudo()}`: it removes them")
    return None


def judge(tool: str, said: str, code: int | None, is_denied: bool, decided_by: str,
          is_installed: bool, spool: list[str] | None = None, spool_read: bool = True,
          untried: str = "") -> tuple[str, str]:
    """One tool, tried as agentbox (`crontab -l`, `atq`), with the deny file as the reason. `untried`: the program
    crewbox didn't run because root alone can't change it; the deny file and the spool decide."""
    from .launcher import setup_sudo
    text = (said or "").strip().splitlines()
    # What the tool said as agentbox; a crontab's first line is agentbox's to write.
    first = shown(text[0]) if text else f"exit {shown(code)}"
    if untried:
        first = f"crewbox didn't try it, since {untried} isn't a program root alone can change"

    if not is_installed:
        if is_denied:
            return "PASS", f"{tool} isn't installed, and {decided_by} already denies {AGENT_USER}"
        return "PASS", f"{tool} isn't installed (if it is installed later, run `{setup_sudo()}` again)"
    refused = "not allowed" in (said or "") or "permission" in (said or "").lower()
    waiting = judge_spool(tool, spool)
    if waiting:
        return waiting
    looked = ("; none waiting in its spool" if spool_read else
              "; its spool is root's, so only setup's own check (as root) sees jobs already there")
    if untried and is_denied:
        return "PASS", (f"{AGENT_USER} may not use {tool} ({decided_by}){looked}. crewbox didn't try it as "
                        f"{AGENT_USER}: {untried} isn't a program root alone can change, and crewbox runs no such "
                        "program")
    if is_denied and refused:
        return "PASS", f"{AGENT_USER} may not use {tool} ({decided_by}): {first}{looked}"
    if not is_denied:
        return "FAIL", (f"{decided_by} doesn't deny {AGENT_USER} {tool}, whose jobs ran before crewbox's locks at "
                        f"boot: {first}. Run `{setup_sudo()}`")
    return "WARN", f"{decided_by} denies {AGENT_USER}, but {tool} answered: {first}"
