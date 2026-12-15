"""`crewbox login claude|codex [--as <name>]`: sign agentbox in to a Claude or ChatGPT account.

Without --as it signs in T3's default instance (claudeAgent or codex), whose
config folder is ~agentbox/.claude or ~agentbox/.codex. With --as it adds a
separate instance with its own config folder (~/.claude-<name>, ~/.codex-<name>)
and label, for a friend's account. Either way the instance gets crewbox's
settings before anything can run on it.

Claude signs in with a token from `claude setup-token`: a normal sign-in
lets any agent reach the account's claude.ai connectors, and a token can't fetch
them. The member runs `claude setup-token` on their own computer and pastes the
token at a prompt that shows only stars, with spaces and line breaks taken out
: nothing on the host runs `claude` for sign-in, since agents can replace the
`claude` on agentbox's PATH. The token never appears in an argument list, a log, or
crewbox's output, and the only file it goes to is T3's own secret store, the way
T3's app keeps a sensitive variable (`~agentbox/.t3/userdata/secrets/`, mode 600).
crewbox never sends it to Anthropic itself: once stored, T3 restarts and
`check`'s Claude thread must get a reply from the model. If it doesn't, the token
is removed (a token it replaced is put back) and the revoke page given. A stored
token is proven the same way each time `login claude` runs again.
Anything that could answer for the token in that thread goes first, after asking:
a full sign-in in the instance's folder (`.credentials.json`, signed out with
`claude auth logout`), an Anthropic API key or auth token on the instance,
and any Claude sign-in variable in T3's service.env.

Codex signs in with a ChatGPT plan token by default: OpenAI's sign-in for
open-source apps, whose token can make model calls on the account's plan and reach
nothing else that was tried. crewbox prints the sign-in link; the
member signs in on any device and pastes back the address the browser ends on, at the
star prompt (`chatgptplan.py`). The scope is confirmed from the token's claims and one
tool-less Responses call must answer before the record is stored, for agentbox only, by
crewbox's helper (`planhelper.py`), which Codex then runs to get the token, renewed when
due, with no T3 restart. `--api-key` is the other way: an OpenAI API key
pasted at the same prompt, checked with one tool-less model call (`openaikey.py`),
stored in T3's secret store like the Claude token, with config.toml routing Codex to a
provider that reads it (`codexconfig.PROVIDER_ID`). Run again, a stored plan token or
key makes the same call (the helper's `probe` or `key-probe`, as agentbox), and
one OpenAI refuses is replaced.
Either way, a full ChatGPT sign-in is never made, and any sign-in file already in the
Codex folder (`auth.json`) is signed out first with `codex logout`, after asking: a
ChatGPT sign-in lets any agent reach the account's Codex Cloud threads, plugins, other
workspaces and remote control of the host. Switching an
instance from one way to the other takes the old one off the host: a plan token is
revoked, a key deleted from T3's store (with where to revoke it).

Signing out doesn't revoke: every sign-out, and every token or key
replaced, ends with where the person revokes it themselves (`revoke.py`).
"""

from __future__ import annotations

import os
import re
import socket

from . import AGENT_USER, apply, chatgptplan, check, codexconfig, openaikey, planhelper, providers, revoke, t3settings
from .agentbox import Agentbox
from .restart import Gate
from .ui import (CrewboxError, ask, ask_pasted_secret, changed, confirm, done, heading, is_interactive, note, normpath,
                 passed, plan, checked, listed, path_join, raw_text, say, say_link, say_wrapped, shown, theirs, warn)

DRIVERS = {"claude": t3settings.CLAUDE_DRIVER, "codex": t3settings.CODEX_DRIVER}
NAMES = {t3settings.CLAUDE_DRIVER: "Claude", t3settings.CODEX_DRIVER: "Codex"}
# Names `crewbox logout` reads as the host's own accounts, so `--as` can't use them.
RESERVED_NAMES = frozenset({"claude", "codex", "claudeagent"})

# A token is one word of letters, digits, `-` and `_` (Claude Code's start with sk-ant-).
# Spaces and line breaks are taken out first (a terminal that wraps a long line puts
# them in a copy); anything else (a code pasted by mistake) is refused.
_TOKEN = re.compile(r"[A-Za-z0-9_-]{20,}")
TOKEN_PREFIX = "sk-ant-"


def check_name(name: str) -> None:
    """Refuse an `--as` name that would make an instance `crewbox logout` can't remove by name."""
    slug = t3settings.instance_id_for(t3settings.CLAUDE_DRIVER, name)[len(t3settings.CLAUDE_DRIVER) + 1:]
    if slug in RESERVED_NAMES:
        raise CrewboxError(f"--as {name!r} is the name of this host's own account. Pick another name for a friend's "
                           "account, such as their first name.")


def named_instance(agent: Agentbox, driver: str, name: str) -> tuple[str, str, str]:
    """(instance id, display name, config folder) for `--as <name>`.

    `check` prints `--as Alex` for an instance `codex_Alex`, and crewbox makes ids in
    lower case, so this would make a second instance, `codex_alex`, and leave the flagged one as it was. When T3
    already has `<driver>_<name>` as typed, and it isn't the id crewbox would make, say so and change nothing."""
    instance_id = t3settings.instance_id_for(driver, name)
    typed = f"{driver}_{name.strip()}"
    if typed != instance_id and t3settings.valid_instance_id(typed) and \
            typed in (t3settings.load(agent).get("providerInstances") or {}):
        raise CrewboxError(f"T3 has an instance {shown(typed)}, and crewbox makes instance ids in lower case, so "
                           f"`crewbox login --as` can't name it (it would make {instance_id} beside it). Sign that "
                           "instance in from T3's settings, or remove it there and run this again. Nothing was "
                           "changed.")
    slug = instance_id[len(driver) + 1:]
    folder = ".claude-" if driver == t3settings.CLAUDE_DRIVER else ".codex-"
    return instance_id, f"{NAMES[driver]} ({name.strip()})", agent.path_in_home(folder + slug)


def own_folder(driver: str, slug) -> str:
    return (".claude-" if driver == t3settings.CLAUDE_DRIVER else ".codex-") + slug


def choosable(agent: Agentbox, driver: str) -> tuple[list[tuple[t3settings.Instance, str]], int]:
    """This driver's instances crewbox signs in, each with its folder: T3's default one, and each
    one `--as` made (an id crewbox makes for its name, its folder `.claude-<name>` or `.codex-<name>` in agentbox's
    home, the name not one of this host's own); and how many other instances of the driver T3 has. The ids are
    agentbox's to write: each stays a Checked, shown as agentbox's, and is never put in a command."""
    found, others = [], 0
    for instance in t3settings.list_instances(t3settings.load(agent), agent.home):
        if instance.driver != driver:
            continue
        if instance.id == driver:
            found.append((instance, instance.home))
            continue
        slug = instance.id[len(driver) + 1:] if instance.id.startswith(f"{driver}_") else ""
        ours = t3settings.made_slug(slug) and slug not in RESERVED_NAMES  # an id `--as` makes for a name
        folder = agent.path_in_home(own_folder(driver, slug)) if ours else ""
        # agentbox's: compared, not shown. Its folder set in T3's config (as `--as` sets it), not by a variable.
        if ours and instance.config.get("homePath") and normpath(instance.home) == folder:
            found.append((instance, folder))
        else:
            others += 1
    return found, others


def choose(agent: Agentbox, driver: str) -> tuple[t3settings.Instance, str]:
    """Which account `crewbox login <provider> --choose` signs in, picked by its number, so no command crewbox
    prints needs an instance's name, which is agentbox's to write (the rule: crewbox never prints a command that
    contains anything an agent chose)."""
    if not is_interactive():
        raise CrewboxError("`crewbox login --choose` asks which account to sign in, so it needs a terminal.")
    found, others = choosable(agent, driver)
    if others:
        note(f"T3 has {others} other {NAMES[driver]} instance(s) crewbox didn't make: sign those in from T3's "
             "settings")
    if not found:
        raise CrewboxError(f"T3 has no {NAMES[driver]} account here that crewbox signs in. Nothing was changed.")
    say(f"{NAMES[driver]} accounts on this host:")
    for number, (instance, _) in enumerate(found, start=1):
        # The id only, never T3's display name. The display name is agentbox's to write, and
        # inline after the id it could read as crewbox's own note (`x) (this host's own account`). The id is
        # T3's pattern (letters, digits, `_` and `-`: `checked_id`), so nothing agentbox wrote on this row can hold
        # a blank, a parenthesis or an apostrophe, and none can look like the note, at any width. The id is what
        # the member goes by: `claudeAgent` or `codex` alone is the host's own, `<driver>_<name>` is `<name>`'s.
        own = " (this host's own account)" if instance.id == driver else ""
        say(f"  {number}  T3 instance {instance.id}{own}")
    while True:
        answer = ask("Which one? Enter its number:")
        if answer.isdecimal() and answer.isascii() and 1 <= int(answer) <= len(found):
            return found[int(answer) - 1]
        say(f"  Enter a number from 1 to {len(found)}.")


def find_instance(agent: Agentbox, instance_id: str) -> t3settings.Instance:
    for instance in t3settings.list_instances(t3settings.load(agent), agent.home):
        if instance.id == instance_id:
            return instance
    raise CrewboxError(f"T3 has no instance {instance_id} after crewbox set it up; this is a crewbox bug.")


# --- Codex: the sign-in already in its folder ----------------------------------------------


def wrap(text: str, indent: str = "        ", width: int = 100) -> None:
    # Never inside a word or at a hyphen: an address split over two lines can't be copied. Never with
    # `textwrap` either, which cut agentbox's text (an instance's display name) into rows of crewbox's own:
    # `ui.say_wrapped` wraps the line by its parts, agentbox's text one unit, and `render` lays out each row.
    say_wrapped(text, indent, width)


def describe_codex_file(said: str | None, chatgpt: bool) -> str:
    if chatgpt:
        return (f"{said}: any agent on this host could use it to reach the account's Codex Cloud threads, plugins, "
                "other workspaces and remote control of this host, whatever config.toml says")
    if said is None:
        return "a sign-in `codex login status` doesn't name, so crewbox can't show it isn't a ChatGPT one"
    return f"{said}, kept by Codex itself in auth.json, which no host may hold"


def codex_revoke_note(said: str | None, chatgpt: bool) -> str:
    if chatgpt or said is None:
        return f"{revoke.NOT_REVOKED}. {revoke.chatgpt()}"
    if said == "an OpenAI API key":
        return f"{revoke.NOT_REVOKED}. {revoke.openai_key('that key')}"
    return f"{revoke.NOT_REVOKED}. Revoke it where it was made."


def sign_out_codex(agent: Agentbox, instance: t3settings.Instance, auth: str, said: str | None,
                   chatgpt: bool) -> None:
    """`codex logout` for the instance's own folder (never another), then confirm auth.json is gone."""
    plan(f"sign out {shown(said or 'the sign-in')} in {shown(instance.home)}: `codex logout` as {agent.user}")
    try:
        result = agent.run(["codex", "logout"], env=instance.cli_env(), timeout=120, no_stdin=True)
        code = result.returncode
    except CrewboxError:
        code = None
    if agent.stat(auth)[auth] is not None:
        raise CrewboxError(f"`codex logout` ({'did not finish' if code is None else f'exit {code}'}) left "
                           f"{shown(auth)} in place. Nothing else was changed. Sign it out by hand, then run this again.")
    changed(f"signed out; {shown(auth)} is gone")
    wrap(codex_revoke_note(said, chatgpt))


def sign_out_auth_json(agent: Agentbox, instance: t3settings.Instance, auth: str, assume_yes: bool) -> None:
    """Any auth.json in the instance's folder is signed out first, after asking."""
    said, chatgpt = providers.codex_sign_in_kind(agent, instance)
    note(f"the file {shown(auth)} holds {shown(describe_codex_file(said, chatgpt))}.")
    if not confirm("Sign it out with `codex logout`?", assume_yes):
        raise CrewboxError("Nothing was changed. `crewbox check` fails while it is there.")
    sign_out_codex(agent, instance, auth, said, chatgpt)


def not_signed_in_now(exc: CrewboxError, what: str, label: str) -> CrewboxError:
    """A failure after an earlier sign-in was removed: "Nothing was changed" would be wrong."""
    message = str(exc).replace(" Nothing was changed.", "").replace(" Nothing was stored.", "")
    return CrewboxError(f"{message} {shown(what)}, so {label} is not signed in now.")


# --- Codex: an OpenAI API key kept in T3's secret store (`--api-key`) ----------------------


def paste_key() -> str:
    """An OpenAI API key pasted at a prompt that shows only stars; spaces and line breaks go."""
    pasted = ask_pasted_secret("Paste the OpenAI API key (shown as *; Enter on nothing stops):")
    key = openaikey.clean(pasted)
    if not key:
        raise CrewboxError("No key given. Nothing was changed.")
    if not openaikey.valid_shape(key):
        raise CrewboxError("That is not an OpenAI API key: it is too short, or has characters a key can't have. "
                           "Nothing was stored.")
    removed = " (spaces or line breaks taken out)" if key != pasted.strip() else ""
    note(f"read a {len(key)}-character key{removed}")
    if not key.startswith(openaikey.KEY_PREFIX) and not confirm(
            f"        It doesn't start with {openaikey.KEY_PREFIX}, as OpenAI's API keys do. Use it anyway?", False):
        raise CrewboxError("Nothing was changed.")
    return key


def obtain_key(agent: Agentbox, instance: t3settings.Instance) -> str:
    """A pasted OpenAI API key that answered one tool-less model call. Nothing is stored before this returns."""
    if not is_interactive():
        raise CrewboxError(
            f"Signing {instance.label} in needs your terminal, so the key is never echoed or logged. "
            "Run this again in one (over SSH, use `ssh -t`)."
        )
    wrap(f"T3 instance {instance.label} signs in with an OpenAI API key, kept in T3's secret store. Use of "
         "the key is billed at OpenAI's API rates. (Without --api-key, crewbox signs Codex in with a ChatGPT plan token "
         "instead. A full ChatGPT sign-in is never allowed on a host: it would let any agent here reach the "
         "account's Codex Cloud threads, plugins, other workspaces and remote control of this host.)")
    wrap(revoke.spend_cap())
    key = paste_key()
    model = providers.cheapest_model(agent, t3settings.CODEX_DRIVER)
    plan(f"check the key with one tool-less model call ({model}, POST {openaikey.RESPONSES_URL})")
    ok, what = openaikey.check_key(key, model)
    if not ok:
        raise CrewboxError(f"The key failed its check: {shown(what)}. Nothing was stored.")
    passed(f"OpenAI answered: {shown(what)}")  # OpenAI's answer, after crewbox's words
    return key


def stored_key_works(agent: Agentbox, instance: t3settings.Instance) -> bool:
    """The stored key answers one tool-less model call, made as agentbox. False: OpenAI refuses it."""
    model = providers.cheapest_model(agent, t3settings.CODEX_DRIVER)
    secret = t3settings.env_secret_path(agent.home, instance.id, t3settings.CODEX_KEY_VAR)
    plan(f"check the stored key with one tool-less model call ({model})")
    call = chatgptplan.key_probe(agent, instance.id, secret, model)
    detail = shown(call.get("call_detail") or "no answer")  # the helper runs as agentbox
    if call.get("call_ok"):
        done(f"T3 instance {instance.label} signs in with an OpenAI API key kept in T3's secret store; it answered one "
             f"tool-less call ({detail})")
        return True
    if detail.startswith("HTTP 401"):
        warn(f"OpenAI refuses {instance.label}'s stored key ({detail}): it was deleted or revoked.")
        return False
    raise CrewboxError(f"crewbox couldn't confirm {instance.label}'s stored key works ({detail}). Nothing was "
                       "changed; try again, or replace it with --new-key.")


def route_to_key(agent: Agentbox, instance: t3settings.Instance, gate: Gate) -> bool:
    """config.toml routes Codex to crewbox's API-key provider. True if it changed."""
    path = path_join(instance.home, "config.toml")
    if not _config_changes(codexconfig.set_key_provider, agent, path):
        done(f"Codex's config {shown(path)} routes Codex to the API-key provider {codexconfig.PROVIDER_ID}")

        return False
    gate.clear("T3's Codex reads config.toml when it starts")
    return apply.codex_key_provider(agent, instance.home)


def _config_changes(edit, agent: Agentbox, path: str) -> bool:
    """Whether `edit` would change config.toml, including taking the other provider's table out.

    A form crewbox can't rewrite counts as a change, so apply says what to fix.
    """
    try:
        return edit(raw_text(agent.read_file(path)) or "")[1]  # config.toml parsed, never shown
    except codexconfig.UnsupportedConfig:
        return True


def key_state(agent: Agentbox, instance: t3settings.Instance) -> tuple[bool, bool]:
    """(a key in T3's secret store, a key written into settings.json itself)."""
    secret = t3settings.env_secret_path(agent.home, instance.id, t3settings.CODEX_KEY_VAR)
    stored = (t3settings.secret_entry(instance, t3settings.CODEX_KEY_VAR)
              and bool((agent.stat(secret)[secret] or {}).get("size")))
    return bool(stored), bool(t3settings.plain_value(instance, t3settings.CODEX_KEY_VAR))


def revoke_plan(agent: Agentbox, instance: t3settings.Instance, retry: str, stop: bool) -> None:
    """Revoke and delete the instance's plan token, and say how to be sure.

    If OpenAI's revocation endpoint doesn't answer 200, the token is kept to try again
    (`check` fails it meanwhile), and `retry` names the command that does.
    `stop`: nothing else has changed yet, so stop there; otherwise warn and go on, so the
    restart for what did change still happens.
    """
    plan(f"revoke {instance.label}'s ChatGPT plan token with OpenAI's revocation endpoint, and delete it from "
         f"{chatgptplan.store(agent)}")
    result = chatgptplan.helper(agent, "revoke", instance.id)
    what = revoke.chatgpt_plan_revoked(result, retry)

    if result.get("present") and not result.get("deleted"):
        if stop:
            raise CrewboxError(f"The ChatGPT plan token of instance {instance.label}: {what}. Nothing else was "
                               "changed. " + revoke.chatgpt_plan("it"))
        warn(f"the ChatGPT plan token of instance {instance.label}: {what}")
    else:
        changed(what)
    wrap(revoke.chatgpt_plan("it"))


def sign_in_codex(agent: Agentbox, instance: t3settings.Instance, gate: Gate, assume_yes: bool,
                  new_key: bool) -> tuple[bool, bool]:
    """Sign a Codex instance in with an OpenAI API key. Returns (signed in, needs a T3 restart)."""
    auth = path_join(instance.home, providers.CREDENTIAL_FILES[instance.driver])
    had_auth = agent.stat(auth)[auth] is not None
    stored, _ = key_state(agent, instance)
    on_plan = chatgptplan.status(agent, instance.id).get("present")
    if on_plan:
        note(f"T3 instance {instance.label} signs in with a ChatGPT plan token now. Switching it to an API key "
             "revokes the plan token once the key has passed its check.")
        if not confirm("Switch to an OpenAI API key?", assume_yes):
            raise CrewboxError("Nothing was changed.")
    if had_auth:
        sign_out_auth_json(agent, instance, auth, assume_yes)
    if stored and not new_key:
        if stored_key_works(agent, instance):
            restart = route_to_key(agent, instance, gate)
            if on_plan:
                revoke_plan(agent, instance, f"{chatgptplan.login_command(instance.id)} --api-key", stop=False)
            return True, restart
        if not is_interactive():
            raise CrewboxError(f"The stored key of instance {instance.label} doesn't work. Run "
                               f"`{chatgptplan.login_command(instance.id)} --api-key --new-key` in a terminal to "
                               "replace it.")
        say("        Paste a new key to replace it.")
    try:
        key = obtain_key(agent, instance)
    except CrewboxError as exc:
        if not had_auth:
            raise
        raise not_signed_in_now(exc, f"No key was stored, and the sign-in that was in {auth} is signed out",
                                instance.label) from None
    store_secret(agent, instance, t3settings.CODEX_KEY_VAR, key, gate, "key")
    if stored:
        wrap(f"The key it replaces still works. {revoke.openai_key('it')}")
    route_to_key(agent, instance, gate)
    if on_plan:
        revoke_plan(agent, instance, f"{chatgptplan.login_command(instance.id)} --api-key", stop=False)
    wrap(f"Done. If you haven't yet, set a monthly hard spend limit on the key ({revoke.OPENAI_KEYS_PAGE}).")
    return True, True


# --- Codex: a ChatGPT plan token kept in crewbox's store ------------------------


def plan_steps(instance: t3settings.Instance, name: str = chatgptplan.APP_NAME) -> None:
    """What the member does with the link: the browser is usually on another device than the host."""
    say(f"        Sign {instance.label} in to ChatGPT, in a browser on any device:")
    say("          1. Open the link below and sign in to the ChatGPT account whose plan Codex should use.")
    say(f'             ChatGPT asks to "Connect {shown(name)} to ChatGPT": allow it.')
    say("          2. The browser then goes to an address on 127.0.0.1 and shows an error, such as")
    say("             \"This site can't be reached\". That is expected: the sign-in is in that address.")
    say("          3. Copy the whole address from the browser's address bar. It starts")
    say(f"             {chatgptplan.REDIRECT_URI}?code=  (on a phone, tap the address bar to see all of it).")
    say("             Paste it at the prompt below; it shows a * for each character.")
    say("        Signing in a friend's account? Send them the link and these steps, and paste the address they")
    say("        send back. The address works once, and only with this run of crewbox, so nobody else can use it.")


def plan_test_call(agent: Agentbox, access_token: str) -> None:
    """One Responses call with no tools, on the cheapest model, before anything is stored."""
    model = providers.cheapest_model(agent, t3settings.CODEX_DRIVER)
    plan(f"test the token with one call: POST /v1/responses, {model}, no tools, store false")
    while True:
        result = planhelper.test_call(access_token, planhelper.API_BASE, model)
        said = shown(result["detail"])  # OpenAI's answer
        if result["ok"]:
            passed(f"the token works: {said}; no tools")
            return
        if result.get("code") != chatgptplan.USAGE_LIMIT_CODE:
            raise CrewboxError(f"The test call failed: {said}.")
        wrap("ChatGPT refused the call because crewbox is switched off, or at its limit, for this account under "
             f"ChatGPT's {revoke.CHATGPT_USAGE}. In testing it was switched off after a new "
             "consent. Switch crewbox on there (and check its limit), then try again.")
        if not confirm("        Try the call again?", False, default=True):
            raise CrewboxError(f"The test call failed: {said}.")


def plan_sign_in(agent: Agentbox, instance: t3settings.Instance, client_id: str | None) -> dict:
    """A plan-token record that passed every check and one test call. Nothing is stored here."""
    if not is_interactive():
        raise CrewboxError(f"Signing {instance.label} in needs your terminal, so what you paste is never echoed or "
                           "logged. Run this again in one (over SSH, use `ssh -t`).")
    wrap(f"T3 instance {instance.label} signs in with a ChatGPT plan token: OpenAI's sign-in for open-source "
         "apps, which lets crewbox use the account's ChatGPT plan for model calls only. In testing it reached no "
         "Codex Cloud, plugins, apps, conversations or other API. The token is kept for "
         f"{agent.user} only, and every agent on this host can use the plan's usage through it.")
    host = chatgptplan.host_id(agent)
    parts = (chatgptplan.APP_NAME,) if client_id else chatgptplan.registration_parts(socket.gethostname(), instance.id)
    name = "".join(raw_text(part) for part in parts)  # the name's text, shown as agentbox's (`shown`)
    if client_id:
        note("signing in again with the client ID saved for this instance; ChatGPT keeps the name it has")
    while True:
        attempt = chatgptplan.begin(host, client_id, parts)
        if not client_id:
            note(f"ChatGPT will list this sign-in as \"{shown(name)}\" under Login connections")
        plan_steps(instance, name)
        if name != chatgptplan.APP_NAME:
            say("        If ChatGPT shows an error page instead of sending you on, press Enter on nothing here.")
        say()
        say_link(attempt.link)  # agentbox's pieces of it (host id, client ID, instance id) never start a row
        say()
        pasted = ask_pasted_secret("Paste the address the browser ended on (shown as *; Enter on nothing stops):")
        try:
            params = chatgptplan.callback_params(pasted)
            issued = chatgptplan.check_callback(attempt, params)
            break
        except CrewboxError as exc:
            # OpenAI's limits on the name weren't measured. A refusal, or an error page that
            # sends the browser nowhere, gets one more try with the plain name.
            text = "".join((pasted or "").split())
            refused = not text or ("error=" in text and "error=access_denied" not in text)  # not a "no" to consent
            if name == chatgptplan.APP_NAME or not refused:
                raise
            warn(f"{exc} ChatGPT may not take the name \"{shown(name)}\" (its limits weren't measured).")
            if not confirm(f"        Try again with the plain name \"{chatgptplan.APP_NAME}\"?", False, default=True):
                raise
            name, parts = chatgptplan.APP_NAME, (chatgptplan.APP_NAME,)
    tokens = chatgptplan.exchange(attempt, issued, params["code"])
    try:
        sub, scopes = chatgptplan.check_tokens(attempt, issued, tokens)
        passed(f"ChatGPT granted {planhelper.PLAN_SCOPE}, in the token's own claims (scopes: "
               f"{shown(', '.join(scopes))})")
        plan_test_call(agent, tokens["access_token"])
    except KeyboardInterrupt:
        note(f"stopped before the token was stored; {shown(chatgptplan.revoke_unstored(issued, tokens))}")
        raise
    except CrewboxError as exc:
        what = shown(chatgptplan.revoke_unstored(issued, tokens))
        raise CrewboxError(f"{exc} Nothing was stored; {what}.") from None
    return chatgptplan.build_record(attempt, instance.id, issued, tokens, sub)


def route_to_plan(agent: Agentbox, instance: t3settings.Instance, gate: Gate) -> bool:
    """config.toml gets the token from crewbox's helper. True if it changed."""
    chatgptplan.install_helper(agent)
    command, args, cwd = chatgptplan.token_command(agent, instance.id)
    path = path_join(instance.home, "config.toml")
    if not _config_changes(lambda text: codexconfig.set_plan_provider(text, command, args, cwd), agent, path):
        done(f"Codex's config {shown(path)} gets Codex's token from crewbox's helper ({codexconfig.PLAN_PROVIDER_ID})")
        return False
    gate.clear("T3's Codex reads config.toml when it starts")
    return apply.codex_plan_provider(agent, instance.home, command, args, cwd)


def remove_key(agent: Agentbox, instance: t3settings.Instance, gate: Gate) -> bool:
    """Take an OpenAI API key off the instance, once a plan token replaced it. True if settings.json changed."""
    secret = t3settings.env_secret_path(agent.home, instance.id, t3settings.CODEX_KEY_VAR)
    plan(f"take the OpenAI API key off {instance.label}: its value in T3's secret store and its settings.json entry")
    gate.clear("T3 reads provider instances when it starts")
    agent.run(["rm", "-f", "--", secret])
    if agent.stat(secret)[secret] is not None:
        raise CrewboxError(f"Could not delete {shown(secret)}. The plan token is stored; run this again to take the key "
                           "off.")
    changed(f"deleted {shown(secret)}")


    def drop(settings):
        return t3settings.remove_env(settings, instance.id, t3settings.CODEX_KEY_VAR)

    settings_changed = apply.settings(agent, drop, f"no OpenAI API key on {instance.id}", gate)
    wrap(f"{revoke.NOT_REVOKED}: the key still works wherever a copy is. {revoke.openai_key('it')}")
    return settings_changed


def keep_plan(agent: Agentbox, instance: t3settings.Instance, facts: dict) -> bool:
    """Whether the stored plan token still works. Renews it first if due, or close to the end of its lifetime."""
    if not facts.get("plan_scope"):
        warn(f"the stored plan token doesn't carry {planhelper.PLAN_SCOPE} in its claims; signing in again")
        return False
    # Renewed early when its 30 days end soon; then the helper's probe, one tool-less model call:
    # GET /v1/models runs no model, and passed a token stopped by ChatGPT's usage switch.
    renewed = chatgptplan.helper(agent, "renew", instance.id, extra=("--within-days", str(chatgptplan.WARN_DAYS)))
    renew_error = renewed.get("renew_error") or ""
    model = providers.cheapest_model(agent, t3settings.CODEX_DRIVER)
    result = {} if renew_error else chatgptplan.probe(agent, instance.id, model)
    # The helper runs as agentbox: what it says is its text.
    error = shown(renew_error or result.get("renew_error") or "")
    detail = shown(result.get("call_detail") or "")
    login = chatgptplan.login_command(instance.id)
    if error.startswith(("HTTP 400", "HTTP 401")) or detail.startswith("HTTP 401"):
        warn(f"OpenAI refuses the stored plan token ({error or detail}): it was revoked, removed under ChatGPT's "
             "Login connections, or unused for 30 days. Signing in again.")
        return False
    if error or not result.get("call_ok"):
        why = chatgptplan.call_failure(result, login) if result else shown(error)
        raise CrewboxError(f"crewbox couldn't confirm {instance.label}'s plan token still works: {why}. Nothing "
                           "was changed; try again.")
    _, lifetime = chatgptplan.judge_renewal(result, login)
    done(f"T3 instance {instance.label} signs in with a ChatGPT plan token kept in crewbox's store; it answered one "
         f"tool-less call ({detail})" + ("; renewed it now" if renewed.get("renewed") or result.get("renewed") else ""))
    note(f"it {lifetime}")
    return True


def sign_in_codex_plan(agent: Agentbox, instance: t3settings.Instance, gate: Gate, assume_yes: bool,
                       new_token: bool) -> tuple[bool, bool]:
    """Sign a Codex instance in with a ChatGPT plan token. Returns (signed in, needs a T3 restart)."""
    auth = path_join(instance.home, providers.CREDENTIAL_FILES[instance.driver])
    had_auth = agent.stat(auth)[auth] is not None
    key_stored, key_plain = key_state(agent, instance)
    has_key = key_stored or key_plain
    facts = chatgptplan.status(agent, instance.id)
    if has_key:
        note(f"T3 instance {instance.label} has an OpenAI API key. Switching it to a ChatGPT plan token takes the key "
             "off this host once the token works (with --api-key, crewbox keeps the key instead).")
        if not confirm("Switch to a ChatGPT plan token?", assume_yes):
            raise CrewboxError("Nothing was changed.")
    if had_auth:
        sign_out_auth_json(agent, instance, auth, assume_yes)
    if facts.get("present") and not new_token and keep_plan(agent, instance, facts):
        restart = remove_key(agent, instance, gate) if has_key else False
        return True, route_to_plan(agent, instance, gate) or restart
    client_id = None
    if facts.get("present"):
        # The helper's record (agentbox's file): sent to OpenAI, so only a client ID of OpenAI's shape.
        client_id = checked(facts.get("client_id"), planhelper._WORD) or None
        revoke_plan(agent, instance, f"{chatgptplan.login_command(instance.id)} --new-token", stop=True)
    try:
        record = plan_sign_in(agent, instance, client_id)
    except CrewboxError as exc:
        if facts.get("present"):
            raise not_signed_in_now(exc, "The plan token it had was revoked", instance.label) from None
        if had_auth:
            raise not_signed_in_now(exc, f"The sign-in that was in {shown(auth)} is signed out",
                                    instance.label) from None
        raise
    path = chatgptplan.record_path(agent, instance.id)
    plan(f"keep the plan token in {shown(path)} (mode 600, readable by {agent.user} only)")
    agent.makedirs(chatgptplan.store(agent))
    try:
        stored = chatgptplan.helper(agent, "store", instance.id, data=record)
    except CrewboxError as exc:
        # Nobody holds the new token once crewbox exits, but it would stay live in Login connections.
        what = shown(chatgptplan.revoke_unstored(record.get("client_id") or "", record))
        raise CrewboxError(f"{exc} The new sign-in wasn't stored; {what}.") from None
    changed(f"stored it ({shown(path)}, mode {shown(stored.get('mode'))})")

    restart = remove_key(agent, instance, gate) if has_key else False
    restart = route_to_plan(agent, instance, gate) or restart
    wrap("Codex gets the token from crewbox's helper, which renews it when it is close to expiry, with no T3 "
         f"restart. To cap how much of the plan agents here can use, see crewbox under ChatGPT's "
         f"{revoke.CHATGPT_USAGE}: it has an on/off switch and a limit. Switching it off stops use but doesn't "
         f"revoke. To revoke: {revoke.CHATGPT_REMOVE_ACCESS} in ChatGPT.")
    return True, restart


# --- Claude: a token made on the member's own computer, kept in T3's secret store ------------
# A token, never a full sign-in; made on the member's own computer (nothing on the host runs
# `claude` for sign-in); proven by check's Claude thread, not a test call.


def clean_token(text: str) -> str:
    """A pasted token with every space and line break taken out (a real token has none)."""
    return "".join(text.split())


def check_token(token: str) -> None:
    """Refuse anything that can't be a token, without ever showing what was pasted."""
    if not _TOKEN.fullmatch(token):
        raise CrewboxError("That is not a token: it is too short, or has characters a token can't have. "
                           "Nothing was changed. Copy the whole token `claude setup-token` printed.")


def setup_token_steps(instance: t3settings.Instance) -> list[str]:
    """What the member runs on their own computer, and where the token goes. On a laptop the host is the
    member's own computer: what matters is that it runs as the member, never as agentbox."""
    from .hostinfo import is_wsl
    where = ("In a terminal of your own where Claude Code is installed (Windows, or this WSL as you; never as "
             f"{AGENT_USER}):" if is_wsl() else
             "On your own computer, not this host, in a terminal where Claude Code is installed:")
    return [
        where,
        "  1. Run:  claude setup-token",
        f"  2. Sign in on the page it opens (or the link it prints) with the Claude account {instance.label} "
        "should use.",
        f"  3. It prints a long token starting with {TOKEN_PREFIX}. Copy all of it.",
        "  4. Paste it at the prompt below, here. Lines a terminal wrapped are fine: spaces and line breaks are "
        "taken out.",
        "  5. Then clear that terminal on your computer (`clear`), so the token isn't left on screen.",
    ]


def paste_token(instance: t3settings.Instance) -> str:
    """A token made on the member's own computer, pasted at a prompt that shows only stars."""
    if not is_interactive():
        raise CrewboxError(
            f"Signing {instance.label} in needs your terminal, so the token is never echoed or logged. "
            "Run this again in one (over SSH, use `ssh -t`)."
        )
    say(f"        T3 instance {instance.label} signs in with a long-lived token from `claude setup-token`, kept in")
    say("        T3's secret store. A token can't fetch the account's claude.ai connectors; a normal sign-in can.")
    for line in setup_token_steps(instance):
        say("        " + line)
    pasted = ask_pasted_secret("Paste the token (shown as *; Enter on nothing stops):")
    token = clean_token(pasted)
    if not token:
        raise CrewboxError("No token given. Nothing was changed.")
    check_token(token)
    removed = " (spaces or line breaks taken out)" if token != pasted.strip() else ""
    note(f"read a {len(token)}-character token{removed}")
    if not token.startswith(TOKEN_PREFIX) and not confirm(
            f"        It doesn't start with {TOKEN_PREFIX}, as Claude Code's tokens do. Use it anyway?", False):
        raise CrewboxError("Nothing was changed.")
    return token


def sign_out_full(agent: Agentbox, instance: t3settings.Instance, credentials: str) -> None:
    """`claude auth logout` for the instance's own folder (never another), then confirm the file is gone.

    A sign-out, not a sign-in: if a program an agent planted answers instead, the file
    check below still holds, and `check` fails while the file exists.
    """
    plan(f"sign out the full sign-in in {shown(instance.home)}: `claude auth logout` as {agent.user}")
    result = agent.run(["claude", "auth", "logout"], env=instance.cli_env(), timeout=120, no_stdin=True)
    if agent.stat(credentials)[credentials] is not None:
        raise CrewboxError(f"`claude auth logout` (exit {result.returncode}) left {shown(credentials)} in place. "
                           "No token was stored. Sign it out by hand, then run this again.")
    changed(f"signed out the full sign-in; {shown(credentials)} is gone")
    wrap(f"{revoke.NOT_REVOKED}. {revoke.claude_token('that sign-in')}")


def store_secret(agent: Agentbox, instance: t3settings.Instance, variable: str, value: str, gate: Gate,
                 what: str) -> None:
    """A secret into T3's secret store, then the sensitive variable into settings.json, as T3's app does.

    The secret goes first: T3 reads it from the store when it sees settings.json change.
    """
    path = t3settings.env_secret_path(agent.home, instance.id, variable)
    plan(f"keep the {what} as {shown(instance.id)}'s sensitive variable {variable} in T3's secret store")
    gate.clear("T3 reads provider instances when it starts")
    agent.makedirs(t3settings.secrets_dir(agent.home))
    agent.write_file(path, value, mode=0o600)
    changed(f"stored the {what} in {shown(path)} (mode 600, readable by {agent.user} only)")

    def add(settings):
        return t3settings.ensure_secret_env(settings, instance.id, variable)

    apply.settings(agent, add, f"{instance.id}'s {what} variable", gate)


def delete_secret_file(agent: Agentbox, path: str) -> None:
    agent.run(["rm", "-f", "--", path])
    if agent.stat(path)[path] is not None:
        raise CrewboxError(f"Could not delete {shown(path)}. Delete it as {agent.user}, then run this again.")



def remove_claude_keys(agent: Agentbox, instance: t3settings.Instance, names: list[str], gate: Gate) -> None:
    """Take an Anthropic API key or auth token off the instance, settings.json and secret store."""
    plan(f"take {' and '.join(names)} off {instance.label}: settings.json entries and any value in T3's "
         "secret store")
    gate.clear("T3 reads provider instances when it starts")
    for name in names:
        delete_secret_file(agent, t3settings.env_secret_path(agent.home, instance.id, name))

        def drop(settings, name=name):
            return t3settings.remove_env(settings, instance.id, name)

        apply.settings(agent, drop, f"no {name} on {instance.id}", gate)
    wrap(f"{revoke.NOT_REVOKED}: {revoke.anthropic_key('it')}")


def remove_service_env_sign_ins(agent: Agentbox, names: list[str], gate: Gate) -> None:
    """Claude sign-in variables out of service.env, which every thread on every instance gets."""
    path = t3settings.service_env_path(agent.home)
    plan(f"take {' and '.join(names)} out of {path}")
    gate.clear("T3 reads service.env when it starts")
    text = t3settings.load_service_env(agent)  # read again: the gate may have waited for agent turns
    t3settings.save_service_env(agent, t3settings.remove_service_env(text, names))
    changed(f"took {' and '.join(names)} out of {path}")
    keys = [n for n in names if n in t3settings.FORBIDDEN_CLAUDE_VARS]
    tokens = [n for n in names if n not in t3settings.FORBIDDEN_CLAUDE_VARS]
    if keys:
        wrap(f"{revoke.NOT_REVOKED}: {revoke.anthropic_key('it')}")
    if tokens:
        wrap(f"{revoke.NOT_REVOKED}: {revoke.claude_token('the token that was there')}")


def service_env_sign_ins(agent: Agentbox) -> list[str]:
    """Claude sign-in variables set (not empty) in service.env. Their values never leave this function."""
    values = t3settings.parse_service_env(t3settings.load_service_env(agent))
    return [n for n in t3settings.CLAUDE_SIGN_IN_VARS if values.get(n)]


def drop_leftover(agent: Agentbox, leftover: str) -> None:
    """A token an earlier run set aside, deleted once a token is proven."""
    if agent.stat(leftover)[leftover] is None:
        return
    delete_secret_file(agent, leftover)
    changed(f"deleted {shown(leftover)}, the token an earlier run set aside")
    wrap(f"That token still works. {revoke.claude_token('it')}")


def prove_token(agent: Agentbox, instance: t3settings.Instance) -> tuple[bool, str, list[str]]:
    """(it works, what check's Claude thread showed, the account's own servers it started).

    A thread that starts the account's claude.ai connectors or claude-artifacts
    wasn't signed in by a `claude setup-token` token alone, so the token is refused like
    one that got no reply. Any other server that isn't T3's still only warns.
    """
    plan(f"prove {instance.label}'s token: a thread in T3 that must get a reply from the model and start none "
         "of the account's own servers (check's connectors thread)")
    replied, row, account = check.prove_claude(agent, instance.id)
    if account:
        return False, (f"its thread started {listed(map(shown, account))}, the account's own servers, which a "
                       "`claude setup-token` token never brings: something more than a token signed it in"), account
    # The row's detail quotes T3's log and answer through `shown` already; shown once more, as one value.
    detail = shown(row.detail)
    if replied and row.result != check.PASS:
        warn(f"the model replied, so the token works, but the connectors row failed: {detail}")
    return replied, detail, []



def sign_in_claude(agent: Agentbox, instance: t3settings.Instance, gate: Gate, assume_yes: bool,
                   new_token: bool, restart_first: bool = False) -> bool:
    """Sign a Claude instance in with a pasted token, proven by a thread. True once proven.

    `restart_first`: settings.json changed before this, so T3 restarts before any thread.
    """
    login = check.claude_login_command(instance.id)
    status = apply.t3_status(agent)
    if not status or not (status.get("service") or {}).get("installed"):
        raise CrewboxError("T3's service isn't installed, and a token is proven by a thread in T3. Finish "
                           "the server setup in the README first. Nothing was changed.")
    credentials = path_join(instance.home, providers.CREDENTIAL_FILES[instance.driver])
    secret = t3settings.env_secret_path(agent.home, instance.id, t3settings.TOKEN_VAR)
    leftover = secret + ".crewbox-old"
    # Paths in agentbox's home, named after its settings: shown on one line.
    credentials_at, secret_at, leftover_at = shown(credentials), shown(secret), shown(leftover)
    found = agent.stat(credentials, secret, leftover)
    if found[leftover] is not None:
        # An earlier run stopped between setting the old token aside and proving the new one.
        if found[secret] is None:
            plan(f"put back the token an earlier run set aside ({leftover_at}); it stopped before its new token was "
                 "proven")
            gate.clear("T3 reads provider instances when it starts")
            moved = agent.run(["mv", "-f", "--", leftover, secret])
            if moved.returncode != 0:
                raise CrewboxError(f"Could not put {leftover_at} back ({theirs(moved.stderr or '')}). Move it to "
                                   f"{secret_at} as {agent.user}, then run this again.")
            changed(f"the token an earlier run set aside is back in place ({secret_at})")
            found = agent.stat(credentials, secret, leftover)
        else:
            note(f"an earlier run stopped before its new token was proven; the token it was replacing waits in "
                 f"{leftover_at}. It's deleted once a token here is proven.")
    full = found[credentials] is not None
    stored = bool(t3settings.secret_entry(instance, t3settings.TOKEN_VAR)) and bool((found[secret] or {}).get("size"))
    keys = t3settings.env_entry_names(instance, t3settings.FORBIDDEN_CLAUDE_VARS)
    in_env = service_env_sign_ins(agent)

    # Everything that could answer for the token goes before it is proven, after asking:
    # Claude Code prefers an API key or auth token to a token, and may use a full sign-in.
    if full:
        note(f"the file {credentials_at} is a full sign-in: any agent on this host could use it to reach the account's "
             "claude.ai connectors. crewbox signs it out and uses a token instead.")
    if keys:
        note(f"T3 instance {instance.label} has {shown(' and '.join(keys))}: Claude on hosts signs in only with a "
             "`claude setup-token` token, and a key would answer for it. crewbox takes it off.")
    if in_env:
        note(f"T3's service.env sets {shown(' and '.join(in_env))}: every thread on every instance gets it. crewbox "
             "takes it out, so only each instance's own token signs it in.")
    cleanup = full or bool(keys) or bool(in_env)
    if cleanup and not confirm("Do that?", assume_yes):
        raise CrewboxError("Nothing was changed. `crewbox check` fails until that is done.")
    token = paste_token(instance) if (new_token or not stored) else None  # before anything changes
    if full:
        sign_out_full(agent, instance, credentials)
    if keys:
        remove_claude_keys(agent, instance, keys, gate)
    if in_env:
        remove_service_env_sign_ins(agent, in_env, gate)

    if token is None:
        # A stored token is proven by a thread each time, never assumed.
        if restart_first or cleanup or not apply.t3_service_active(agent):
            gate.restart("settings.json or service.env changed" if restart_first or cleanup
                         else "T3's service isn't running")
        works, how, account = prove_token(agent, instance)
        if works:
            passed(f"the stored token of instance {instance.label} works: {how}")
            drop_leftover(agent, leftover)
            return True
        warn(f"the stored token of instance {instance.label} "
             f"{'is refused' if account else 'got no reply from the model'}: {how}")
        if not is_interactive():
            raise CrewboxError(f"The stored token of instance {instance.label} doesn't work. Make a new one with "
                               f"`claude setup-token` on your own computer, then run `{login} --new-token` in a terminal. "
                               f"{revoke.claude_token('the old token')}")
        say("        Make a new token to replace it.")
        token = paste_token(instance)

    backup = None
    if stored:
        # The old token waits beside the new one until the new one is proven. crewbox never reads it.
        backup = secret + ".crewbox-old"
        gate.clear("T3 reads provider instances when it starts")
        moved = agent.run(["mv", "-f", "--", secret, backup])
        if moved.returncode != 0:
            raise CrewboxError(f"Could not set the old token aside ({theirs(moved.stderr or '')}). The new token "
                               "was not stored.")
    store_secret(agent, instance, t3settings.TOKEN_VAR, token, gate, "token")
    del token  # nothing below needs it
    gate.restart("the token changed")
    works, how, account = prove_token(agent, instance)
    if works:
        passed(f"the token of instance {instance.label} works: {how}")
        if backup:
            delete_secret_file(agent, backup)
            wrap(f"The token it replaces still works. {revoke.claude_token('it (the older one)')}")
        else:
            drop_leftover(agent, leftover)
        return True

    # Say so, remove the token, give the revoke page.
    why = "started the account's own servers" if account else "got no reply"
    plan(f"remove the token that {why} from {instance.label}")
    gate.clear("T3 reads provider instances when it starts", changed_already=True)
    if backup:
        restored = agent.run(["mv", "-f", "--", backup, secret])
        kept = ("the token it was to replace is back in place" if restored.returncode == 0
                else f"the token it was to replace is still in {shown(backup)}; move it back to {secret_at}")
    else:
        delete_secret_file(agent, secret)

        def drop(settings):
            return t3settings.remove_env(settings, instance.id, t3settings.TOKEN_VAR)

        apply.settings(agent, drop, f"no token on {instance.id}", gate)
        kept = f"instance {instance.label} is not signed in"
    gate.restart("the token was removed")
    if account:
        raise CrewboxError(f"The token was refused: {how}. crewbox removed it; {kept}. Paste only a token that "
                           f"`claude setup-token` printed, then run `{login} --new-token`. Revoke the one you pasted "
                           f"now, since it can reach the account's connectors: "
                           f"{revoke.claude_token('the token you pasted')}")
    raise CrewboxError(f"The token got no reply from the model in a thread: {how}. crewbox removed it; {kept}. "
                       f"A 401 means Anthropic refused it: check you copied all of it, or make another with `claude "
                       f"setup-token` and run `{login} --new-token`. {revoke.claude_token('the token you pasted')}")


def main(args) -> int:
    agent = Agentbox.lookup()
    agent.require()
    driver = DRIVERS[args.provider]
    api_key = getattr(args, "api_key", False) is True
    new_key = getattr(args, "new_key", False) is True
    new_token = getattr(args, "new_token", False) is True
    if driver == t3settings.CLAUDE_DRIVER and (api_key or new_key):
        raise CrewboxError("--api-key and --new-key are for Codex. For Claude, --new-token replaces a stored token.")
    if driver == t3settings.CODEX_DRIVER and new_token and (api_key or new_key):
        raise CrewboxError("--new-token signs Codex in to ChatGPT again for a new plan token. With --api-key, "
                           "--new-key replaces a stored OpenAI API key.")
    if args.name:
        check_name(args.name)
    heading(f"{NAMES[driver]} for {agent.user}" + (f", as {args.name}" if args.name else ""))
    gate = Gate(agent, args.restart_now)
    chosen = choose(agent, driver) if getattr(args, "choose", False) is True else None

    if chosen is not None and chosen[0].id != driver:
        instance_id, folder = chosen[0].id, chosen[1]  # agentbox's (Checked) id; crewbox's folder for it
        home_setting = chosen[0].config.get("homePath")  # as T3's settings hold it (`~/` or not): left as it is

        def add(settings):
            return t3settings.ensure_named_instance(settings, driver, instance_id, "", home_setting)

        if driver == t3settings.CODEX_DRIVER:
            apply.codex_config(agent, folder)
        settings_changed = apply.settings(agent, add, f"{instance_id} with crewbox's settings", gate)
    elif args.name:
        instance_id, display, folder = named_instance(agent, driver, args.name)

        def add(settings):
            return t3settings.ensure_named_instance(settings, driver, instance_id, display, folder)

        if agent.makedirs(folder):
            changed(f"created {folder} (mode 700)")
        else:
            done(f"the folder {folder} exists")  # crewbox's words first (an instance's folder is agentbox's)
        if driver == t3settings.CODEX_DRIVER:
            # Apps off before T3 knows the instance, so no thread can start on it with apps on.
            apply.codex_config(agent, folder)
        settings_changed = apply.settings(agent, add, f"{instance_id} ({display}) with crewbox's settings", gate)
    else:
        instance_id = driver
        settings_changed = apply.settings(agent, gate=gate)

    instance = find_instance(agent, instance_id)
    if not instance.enabled:
        raise CrewboxError(f"T3 instance {instance.label} is turned off in T3. Turn it on there, then run this again.")
    if driver == t3settings.CODEX_DRIVER:
        if instance.managed:
            raise CrewboxError(f"T3 instance {instance.label} is a T3-managed Codex runtime; crewbox cannot turn its "
                               "apps off.")
        apply.codex_config(agent, instance.home)
        if api_key or new_key:
            signed_in, config_changed = sign_in_codex(agent, instance, gate, args.yes, new_key)
        else:
            signed_in, config_changed = sign_in_codex_plan(agent, instance, gate, args.yes, new_token)
        if settings_changed or config_changed:
            gate.restart("settings.json or config.toml changed")
    else:
        # The proof thread runs even with --skip-check: it is how a token is kept.
        signed_in = sign_in_claude(agent, instance, gate, args.yes, new_token, restart_first=settings_changed)
    result = apply.run_check(agent, args.skip_check)
    return result if signed_in else (result or 1)
