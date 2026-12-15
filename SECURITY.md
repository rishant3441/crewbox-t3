# Security

## What crewbox protects against

crewbox is for a small group of friends who trust each other and share one project. The people are trusted; the agents are not. An agent can be tricked (a prompt injection in a web page, an issue or a dependency) or simply make a mistake, so every agent runs as a separate Linux account, `agentbox`, whose reach crewbox limits and checks.

On a host, agents can't reach:
- the host's personal files and credentials: its home folder, its own Claude and Codex settings, credential files elsewhere on the machine, and on a laptop, Windows drives and Windows programs;
- other machines on the host's network, or the host's own ports (SSH included) unless the host approves one;
- other accounts' processes, SSH logins as `agentbox`, container sockets, or a way to become root;
- the accounts' claude.ai connectors and ChatGPT apps: crewbox signs accounts in only in ways that can't reach them.

`crewbox check` tries each of these as `agentbox` and fails if one gets through. Text from agents' programs and files reaches your screen as printable ASCII only, marked as theirs, and no command crewbox prints holds anything an agent chose, so an agent can't fake a verdict or slip you a command.

## What it doesn't protect against

- **Shared on purpose.** Every agent on a host can use every account signed in there (the host's and any friend's) and the project's GitHub token. A paired device can do everything the host can in T3.
- **A deliberately hostile member.** crewbox's boundary is for agents, not people. Anyone you pair can run agents with your accounts and change T3's settings.
- **What you do by hand.** If you paste a command an agent wrote, sign in an account the wrong way, or hand a pairing link to the wrong person, crewbox can't undo it.
- **Copied secrets.** Signing an account out doesn't revoke it, and an agent could have copied a token while it was signed in. crewbox revokes ChatGPT plan tokens itself; Claude tokens and OpenAI API keys you revoke yourself.
- **The machine itself.** crewbox doesn't harden the operating system, T3 Code, Claude Code or Codex, and doesn't protect against kernel bugs or a host that is already compromised.
- **The project.** Agents can read, change and push the project, on purpose: that's the work.

## Habits

1. Type the commands crewbox suggests; don't paste them while agents are running.
2. Send each pairing link privately, to one person, one link per device.
3. Send or paste only a token that `claude setup-token` printed.
4. Pair no one while a `crewbox check` row fails.
5. After a `crewbox logout`, revoke what crewbox can't revoke itself (a Claude token, an OpenAI API key).
6. Run `crewbox check` after updates and whenever something seems off.

The guide, [docs/onboarding.md](docs/onboarding.md), says what each habit stops.

## Reporting a problem

- **Something serious** (a way for an agent to reach personal files, credentials, connectors, other machines or root, or to make crewbox print text or commands of its choosing): report it privately, with a [GitHub security advisory](https://github.com/rishant3441/crewbox-t3/security/advisories/new). Please don't open a public issue for it.
- **Anything else** (a wrong `check` row, a confusing message, a doc that doesn't match what crewbox does): [open a GitHub issue](https://github.com/rishant3441/crewbox-t3/issues).

Say what you ran, on which tier (server or WSL laptop), what you expected and what happened. Leave out tokens, pairing links and codes.
