"""Where a person revokes a sign-in themselves, and the words crewbox uses for it.

Signing an account out on a host doesn't revoke it: `claude auth logout` left
both earlier tokens live at claude.ai, and an agent could have
copied any sign-in before it was removed. So every crewbox path that signs a
Claude or Codex account out, or replaces its token or key, says so plainly and
names the page where the person revokes it. The pages, as checked on 2026-12-10:

- Claude tokens: claude.ai → Settings → Claude Code. Anthropic's docs name no
  revoke page for `claude setup-token` tokens; two were revoked there in testing.
- OpenAI API keys: the trash can icon next to the key at
  platform.openai.com/api-keys (help.openai.com/en/articles/9047852).
- ChatGPT sign-ins in Codex: OpenAI documents no page that revokes a Codex CLI
  sign-in. ChatGPT's Active sessions, where "Log out all" lives, "does not show
  or manage ... Codex CLI sessions" (help.openai.com/en/articles/20001257).
  `codex logout` asks OpenAI to revoke the refresh token, but only logs a failure
  (Codex 0.175.0, `login/src/auth/revoke.rs`).
- ChatGPT plan tokens: crewbox revokes one itself with OpenAI's revocation
  endpoint. The way to be sure is the account's own ChatGPT Settings →
  Security and login → Login connections → the crewbox entry → Remove access, which ended every
  token of the sign-in within a minute. The switch for crewbox under
  Settings → Usage → Connected App Limits stops use but doesn't revoke: the token kept
  renewing with it off.
"""

from __future__ import annotations

from .ui import shown

CLAUDE_PAGE = "claude.ai/settings/claude-code"
# Where an Anthropic API key is deleted (support.claude.com/en/articles/8384961, read 2026-12-10).
ANTHROPIC_KEYS_PAGE = "platform.claude.com/settings/keys"
OPENAI_KEYS_PAGE = "platform.openai.com/api-keys"
OPENAI_SESSIONS_HELP = "help.openai.com/en/articles/20001257"
OPENAI_REPORT_FORM = "openai.com/form/appeal"
OPENAI_SPEND_LIMITS_HELP = "developers.openai.com/api/docs/guides/spend-limits"

# The entry is "crewbox (<host>, <instance>)" for sign-ins registered by current versions, "crewbox" for older ones.
CHATGPT_REMOVE_ACCESS = ("Settings → Security and login → Login connections → crewbox (<host>, <instance>), or "
                         "crewbox for a sign-in made by an early version → Remove access")
CHATGPT_USAGE = "Settings → Usage → Connected App Limits"

NOT_REVOKED = "Signing out doesn't revoke it"


def claude_token(what: str = "the token") -> str:
    """How to revoke a Claude token or sign-in made for a host."""
    return (f"Revoke {what} at {CLAUDE_PAGE} (claude.ai → Settings → Claude Code); until then it keeps working, "
            "wherever a copy is.")


def anthropic_key(what: str = "the key") -> str:
    """How to revoke an Anthropic API key, or a token for another gateway (ANTHROPIC_AUTH_TOKEN)."""
    return (f"Delete {what} at {ANTHROPIC_KEYS_PAGE} if it is an Anthropic API key, or where it was made if it is "
            "a gateway's token; until then it keeps working, wherever a copy is.")


def openai_key(what: str = "the key") -> str:
    """How to revoke an OpenAI API key."""
    return (f"Delete {what} at {OPENAI_KEYS_PAGE} (the trash can icon next to it); until then it keeps working, "
            "wherever a copy is.")


def chatgpt() -> str:
    """What a person can do about a ChatGPT sign-in that was in Codex on a host."""
    return ("`codex logout` asks OpenAI to revoke the sign-in, but doesn't say whether that worked, and OpenAI has "
            "no page that revokes a Codex CLI sign-in: ChatGPT's Settings → Security and login → Active sessions "
            f"(\"Log out all\") doesn't cover Codex CLI sessions ({OPENAI_SESSIONS_HELP}). If a copy may have been "
            "taken, OpenAI's advice is to change the account's password and report it with its unauthorized-activity "
            f"form ({OPENAI_REPORT_FORM}).")


def spend_cap() -> str:
    """The spending-cap advice for an OpenAI API key."""
    return ("Set a monthly hard spend limit on the key before you paste it: at "
            f"{OPENAI_KEYS_PAGE}, edit the key, and under Monthly spend limit choose Set hard limit (or set one for "
            f"its project, under the project's Settings → Limits; {OPENAI_SPEND_LIMITS_HELP}). Every agent on this "
            "host can use the key, so a key from a project made only for crewbox is safest.")


GITHUB_TOKENS_PAGE = "github.com/settings/personal-access-tokens"


def github_token(what: str = "the project's GitHub token") -> str:
    """How to revoke the fine-grained token `crewbox project add` stored."""
    return (f"Revoke {what} at {GITHUB_TOKENS_PAGE} (GitHub → Settings → Developer settings → Personal access "
            "tokens → Fine-grained tokens); until then it keeps working, wherever a copy is.")


def chatgpt_plan(what: str = "the plan token") -> str:
    """How to be sure a ChatGPT plan token made for a host is revoked."""
    return (f"To be sure {what} is revoked, remove crewbox's access in that ChatGPT account: {CHATGPT_REMOVE_ACCESS} "
            "(it ended every token of crewbox's sign-in within a minute). ChatGPT keeps listing the "
            "sign-in there after crewbox revokes its token, until Remove access takes it off. "
            "Switching crewbox off under "
            f"{CHATGPT_USAGE} doesn't revoke it: the token keeps renewing, and only its use stops.")


def chatgpt_plan_revoked(result: dict, retry: str = "") -> str:
    """What crewbox's own revocation of a plan token did, from the helper's answer.

    `retry` is the command that tries again when the record was kept.
    """
    if not result.get("present"):
        return "there was no plan token to revoke"
    if not result.get("deleted", result.get("revoke_status") == 200):  # kept to try again
        again = f": `{retry}` tries again" if retry else ""
        # The helper runs as agentbox: what it says is its text.
        said = shown(result.get('revoke_error') or 'HTTP ' + str(result.get('revoke_status')))
        return (f"crewbox couldn't revoke it ({said})"
                f", so it may still work; crewbox kept it on this host to revoke it later{again}")
    waited = result.get("checked_for_s")
    after = f" {shown(waited)} s later" if isinstance(waited, int) and waited > 0 else ""
    if result.get("confirmed") is True:
        done = f"crewbox revoked it with OpenAI's revocation endpoint, and OpenAI refused it{after} (token_revoked)"
    elif result.get("revoke_status") == 200 and result.get("confirmed") is False:
        done = ("crewbox asked OpenAI to revoke it (the revocation endpoint answered 200), but the access token "
                f"still worked{after or ' afterwards'}")
    elif result.get("revoke_status") == 200:
        done = ("crewbox asked OpenAI to revoke it (the revocation endpoint answered 200); OpenAI didn't confirm it, "
                "because the access token had already expired or there was no answer")
    else:
        done = (f"crewbox couldn't revoke it ({shown(result.get('revoke_error') or 'no answer')}); its access token ends "

                "within the hour")
    return done + ", and deleted it from this host"
