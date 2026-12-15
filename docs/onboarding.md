# crewbox onboarding

**Is crewbox ready to use?** Read the Status line at the top of [README.md](../README.md) first: it says whether friends can use crewbox yet.

**New?** Read the [quickstart](quickstart.md) first. It covers almost everyone; this guide has the full steps.

The times below are from one rehearsed install, on a laptop; yours will differ. No device was paired in it, so the points that only a pairing would show say "not rehearsed yet". Details live in [README.md](../README.md); this guide links to its sections instead of copying them.

crewbox is a setup kit that runs T3 Code (https://github.com/pingdotgg/t3code) on someone's machine so a small group of friends can share one project. The agents run as a separate Linux account, `agentbox`. They can't reach the host's personal files, other machines on the host's network, or the host's connectors. Friends are trusted; the boundary is there for tricked or mistaken agents, and it never limits project work.

- Part 1: you are a guest on a friend's crewbox machine.
- Part 2: you install crewbox on your own laptop or server.

---

## Part 1: Using someone's crewbox machine

Below, "the host" is the friend whose machine it is, and `<you>` stands for your name.

### Habits

What crewbox promises with no habit from you: no agent can reach a person's personal files, credentials, connectors, accounts or processes, or another account's things, on its own, with nobody doing anything. Some things are shared on purpose: every agent on a host can use every account signed in there, the host's and any friend's, and the project with its GitHub token; and a paired device can do everything the host can in T3. The habits below are for what crewbox can't do for you: where a person acts on a line or a list crewbox shows, or hands out a link or a token. Each is one line, with what it stops.

- **Type crewbox's suggested commands yourself; don't paste them while agents are running**. Agents can write the files and names crewbox reads and shows. No command crewbox prints holds anything an agent chose: where a fix would, crewbox says it in words or points to a `crewbox` command. Typing the command means you run only what you read.
- **When crewbox says which account to sign in, go by the id after `T3 instance` or the name you typed, never by words in parentheses after the id.** Those words are the instance's display name, which agents can write, so they can say anything, even copy crewbox's own note "(this host's own account)". `claudeAgent` or `codex` alone is the host's own account; `claudeAgent_<name>` or `codex_<name>` is the one added with `--as <name>`. It stops you signing in a different account than the one you meant. crewbox doesn't yet show the id alone there, as its `--choose` lists do; that fix is planned.
- **Send each pairing link privately, to one person, one link per device.** Whoever opens it first can do everything the host can in T3 (see "Pairing a device").
- **Send or paste only a token that `claude setup-token` printed.** crewbox can't always tell a token with more access from one, and that kind would let every agent reach the account's claude.ai connectors (see "Your Claude account").
- **Pair no one while a `crewbox check` row fails.** A failed row can mean agents reach more than crewbox promises (see "`crewbox check`" in Part 2).
- **After a `crewbox logout`, revoke what crewbox can't revoke itself** (a Claude token, an OpenAI API key): an agent could have copied it while it was signed in (see "Removing your account").

### Pairing a device

1. The host runs `crewbox pair --label "<you>'s phone"` on their machine. It prints a one-time link and a QR code. On a terminal of 51 columns or less crewbox may say it is too narrow to show the link whole (how narrow depends on the label's length); then it prints no whole link, and the host widens the window and runs it again. At 52 columns or more the link shows whole whatever the label.
2. The host sends you the link **privately**, to you alone (a direct message, not the group chat). There is one link per device. It works once and expires after 15 minutes. It is a key to the host's T3: whoever opens it first is in.
3. Open it on the device you want to use: the link opens T3's web app, app.t3.codes, in a browser, or scan the QR code with a phone's camera. Whether the T3 desktop app opens such a link, and what the browser shows the first time, are not rehearsed yet: no device has been paired in a rehearsal.
4. You don't sign in to the host's T3 account: the link is the sign-in. Whether app.t3.codes first asks you to sign in to a T3 account of your own is not rehearsed yet; in the two earlier tries that recorded it, the browser was already signed in to one.

What a paired device can do: everything the host can do in T3 on that machine. That means running agents in every project, changing T3's settings and provider accounts, terminals, reading and writing files in `agentbox`'s folders, and source control. Only pair devices you'd hand that to.

A paired device stays signed in for 30 days after you last use it, so one you use never drops out. Removing the server in your T3 app doesn't end the session on the host. To remove a device (you left, or lost a phone), the host runs `crewbox devices`, enters the device's number and says yes.

### Whose accounts the agents use

By default, the host's own: its Claude account, and its Codex account if the host signed one in. You can add your own: it shows in T3 as a provider of its own, "Claude (<you>)" or "Codex (<you>)", which anyone in the group can pick for a thread. Every agent on that machine can use every account signed in there, so add only an account you're happy to share with the group. Sharing a subscription between people may go against your provider's terms; that's your call.

**Your Claude account** (the host runs `crewbox login claude --as <you>`):
1. On your own computer, in a terminal where Claude Code is installed, run `claude setup-token`.
2. Sign in on the page it opens with the Claude account you want to share.
3. It prints a long token starting with `sk-ant-`. Copy all of it.
4. Paste it at the host's prompt (it shows a `*` per character), or, if you can't be there, send it to the host privately (a direct message, not the group chat) and ask them to delete the message after pasting. The token works for a year. Then run `clear` in your terminal.

Send only a token that `claude setup-token` printed, never a normal sign-in.

**Your Codex account** (the host runs `crewbox login codex --as <you>`):
1. The host sends you a sign-in link, privately, and keeps that crewbox run open until you reply.
2. Open it in a browser on any device, sign in to your ChatGPT account, and allow "Connect crewbox (...) to ChatGPT". The link shows whole on the host's terminal at 71 columns or more, whatever the names; on a narrower terminal crewbox may say it is "too narrow" (from 20 columns up to at most 70, depending on the names). If it does, the host widens the window and runs it again.
3. The browser then lands on an address starting `http://127.0.0.1:1455/auth/callback?code=` and shows an error such as "This site can't be reached". That's expected.
4. Copy the whole address from the address bar and send it to the host **straight away**, privately. The code in it works once, is short-lived, and only works with the crewbox run that printed the link.

In ChatGPT you can limit how much of your plan crewbox uses under Settings, Usage, Connected App Limits (see README, "Accounts").

**Removing your account.** The host runs `crewbox logout <you>` (or `crewbox logout --choose`, which lists friends' accounts by number). It removes your account from the host, and it revokes a ChatGPT plan token itself, saying whether OpenAI then refused it. It can't revoke a Claude token or an OpenAI API key, and an agent could have copied one before it was removed, so revoke those yourself:
- Claude token: https://claude.ai/settings/claude-code (the newest token is the one made last).
- OpenAI API key (if you gave one): https://platform.openai.com/api-keys.
- ChatGPT plan token: to be sure, also use ChatGPT, Settings, Security and login, Login connections, "crewbox (...)", Remove access.

### What agents can and can't reach

Agents can reach:
- Everything in `agentbox`'s home: the project's clone, T3's data, and the sign-ins kept there. So every agent can use every account signed in on that machine, and the project's GitHub token.
- The internet, over IPv4.
- The GPU, on a laptop host. A CUDA call has run as `agentbox` the way T3 and its agents run, and `crewbox check` confirms `agentbox` can open `/dev/dxg` and the CUDA library.

Agents can't reach:
- The host's home folder, so none of the host's files or own Claude and Codex settings in it.
- On a laptop host: Windows drives, or Windows programs.
- Other machines on the host's network: private and Tailscale addresses, and every IPv6 address that isn't the host's own.
- The host's own ports, SSH included, except DNS, ports the host approved, and `agentbox`'s own listeners (T3 among them).
- The host network's public address (so agents can't test a service the host serves at home).
- Docker or other container sockets (`crewbox check` fails if `agentbox` can connect to one).
- SSH logins as `agentbox`.
- The accounts' claude.ai connectors and ChatGPT apps (Claude is signed in by token, Codex by plan token or key, which can't reach them).

### When the host's laptop sleeps

A laptop host that sleeps or goes offline pauses everything running on it: tasks sent to it wait until it wakes, and unpushed edits stay on it. Most shared work runs on an always-on server for this reason. Keep-awake (WSL kept running with no window open) is off unless the host turned it on in setup. What a paired device shows while the host sleeps is not rehearsed yet.

---

## Part 2: Installing crewbox on your own laptop or server

Read "Habits" in Part 1 first: they are for the host too.

### Have ready

- The machine: an Ubuntu server, or a Windows laptop with WSL (Ubuntu 24.04, NAT networking, systemd on). `laptop setup` stops before changing anything if systemd isn't running, or if WSL's networking isn't NAT, now or from WSL's next start.
- `sudo` on it (the commands that don't run as root act as `agentbox` through `sudo -u agentbox`), and Python 3.10 or newer, `git`, `curl` and `ss`.
- A T3 account: setup asks you to sign in to it once, to turn on T3 Connect (on a laptop, `laptop setup --connect` asks).
- A Claude subscription. Optionally a ChatGPT plan (or an OpenAI API key with a monthly hard spend limit) for Codex.
- A GitHub fine-grained token for the project: `github_pat_...`, access to that one repo only, "Contents: Read and write", no account permissions.

Time: SPEC's goal is about 15 minutes from nothing to working, most of it signing in. In the rehearsed install, on a laptop, crewbox itself ran about 8 minutes, over 5 of them in the five `crewbox check` runs, 43 to 75 seconds each: the first one after setup, one at the end of each of `login claude`, `project add` and `login codex`, and one at the start of `--connect`. Add the parts that are yours: making the Claude and GitHub tokens, two browser sign-ins (each under a minute once the page is open) and a WSL restart. On a laptop, "about 15 minutes" holds when the tokens are ready; a server install hasn't been timed. On top of it, a new T3 Connect address can take about 30 minutes to resolve before devices can pair: in the rehearsal it took 30 minutes from the sign-in.

### 1. Get crewbox

```
git clone https://github.com/rishant3441/crewbox-t3.git ~/crewbox
mkdir -p ~/.local/bin
ln -s ~/crewbox/bin/crewbox ~/.local/bin/crewbox
```

Log out and back in once (or run `export PATH="$HOME/.local/bin:$PATH"`), then `crewbox --help` works. `sudo` doesn't look in `~/.local/bin`, so root commands use the full path, `sudo ~/crewbox/bin/crewbox ...`. See README, "Install". The clone took about 2 seconds in the rehearsal, and the link is instant.

### 2. Server (Ubuntu)

Every command is safe to run again. Each prints what it will change before changing it.

1. `sudo ~/crewbox/bin/crewbox server setup`. It creates `agentbox`, loads the firewall and its other root changes (README, "What crewbox changes on your machine"), installs T3, Claude Code and Codex for `agentbox`, and turns on T3 Connect. It asks:
   - `Lock the home folder <your home>?`: answer yes, so agents can't look inside.
   - Your T3 sign-in: T3 prints a link and a code on rows marked `t3 |`. Open the link on any device, sign in to your T3 account and enter the code; the code is good for 10 minutes. The link is on accounts.t3.codes, T3's sign-in page: in DNS it points to Clerk's hosted sign-in pages, and Clerk is the sign-in service T3's source uses. crewbox accepts this sign-in page, and the rehearsal saw it three times, each with a code good for 10 minutes. If the 10 minutes run out, T3 prints "TimeoutError: Operation timed out" and crewbox says `t3 up --connect --headless --yes` failed: run `sudo ~/crewbox/bin/crewbox server setup` again (on a laptop, `sudo ~/crewbox/bin/crewbox laptop setup --connect`, which runs its check again first, about a minute). Over SSH, use `ssh -t`. At 70 columns or more the link fits on one row.
   - If an older Codex installer asks "Start Codex now? [y/N]", answer `n`.

   It ends with a "Next" list and `crewbox check`; **this first check fails its thread rows until an account is signed in, and that's expected.** A new T3 Connect address can take about 30 minutes to resolve; setup warns ("address not reachable yet") and goes on, and `crewbox pair` and `crewbox link` offer to wait for it. The server's own setup wasn't timed (the rehearsal was on a laptop, where `laptop setup` took 57 seconds, most of it installing T3, Claude Code and Codex).
2. `crewbox login claude`. Make the token on your own computer (steps 1 to 3 of "Your Claude account" in Part 1) and paste it at the prompt, which shows a `*` per character. crewbox stores it, then proves it with a thread on the cheapest model; a token that gets no reply is removed. It ends with `crewbox check`, whose thread rows can pass now. For Codex, which is optional: `crewbox login codex` (the steps in Part 1, but you paste the address yourself, soon after the browser lands on it: the prompt waits as long as you need, but the code in the address is short-lived). Where crewbox prints `crewbox login codex --choose` (a friend's account), type it as printed; `--as <name>` does the same by name. Times in the rehearsal: `login claude` took 12 seconds from paste to a proven token, `login codex` 4 seconds from paste to a working token, each followed by a check of about a minute.
3. `crewbox project add <owner>/<repo>`. Paste the GitHub token at the prompt (one `*` per character). If crewbox says the token "has spaces or other characters a token can't have" and stored nothing, copy it again from GitHub: a token kept in a file or a note can pick up a stray character. crewbox checks with GitHub that it reaches no other repo, then clones the repo into `agentbox`'s home and adds it to T3 (19 seconds, then a check of about a minute).
4. Only if agents need a port on the host: `sudo ~/crewbox/bin/crewbox ports approve <port> reach "<note>"`.
5. `crewbox pair --label "<friend>'s <device>"` for each friend's device (see Part 1).
6. `crewbox check` (below).

Detail: README, "Set up a server, in this order".

### 3. Laptop (Windows with WSL)

This is the order `laptop setup`'s own "Next" list gives. `--connect` runs `crewbox check` first, and the check can't pass before an account is signed in, so `login` comes before it.

1. In the WSL distro, as yourself: `sudo ~/crewbox/bin/crewbox laptop setup`. (Or from PowerShell, if your account can't use sudo as root: `wsl -d <distro> -u root -- /home/<you>/crewbox/bin/crewbox laptop setup --member <you>`; every other command still needs `sudo -u agentbox`. Run without root, setup prints both forms with your names and paths filled in.) It makes the server's root changes plus WSL's (README, "Set up a laptop (WSL)") and installs T3, Claude Code and Codex for `agentbox`, without T3 Connect yet. It asks:
   - `Lock the home folder <your home>?`: answer yes.
   - `Change /etc/wsl.conf? WSL reads it at its next start.`: answer yes; it makes Windows drives private to you.
   - Whether to keep `agentbox`'s T3 running when no WSL window is open (keep-awake; the default is no; `--keep-awake yes|no` answers it).

   It also turns WSLg off in your Windows `.wslconfig`, for every distro on the PC: it prints that change before making it, without asking, and keeps a dated copy of the old file. In the rehearsal it took 57 seconds, most of it installing T3, Claude Code and Codex.
2. **WSL restart.** On a fresh install one is due: the private drives, `/proc`'s `hidepid` and the `crewbox-ps` group count only from WSL's next start. Setup says so under "Restart WSL", doesn't run `check`, and puts `wsl --shutdown` first in its "Next" list. crewbox never restarts WSL itself. In PowerShell:

   ```
   wsl --shutdown
   ```

   This stops everything in WSL, every distro and window (a training run too), so pick the moment. Then open the distro again.
3. `crewbox check`. On a laptop it adds the WSL rows (Windows drives, interop, WSLg, networking, other running distros, GPU, T3 desktop app). Its thread rows fail until the next step, as on a server.
4. `crewbox login claude`, then `crewbox project add <owner>/<repo>`, as on a server (steps 2 and 3).
5. `sudo ~/crewbox/bin/crewbox laptop setup --connect`. It runs `crewbox check` and turns on T3 Connect only if the check passes, asking for your T3 sign-in as `server setup` does. The new address can take about 30 minutes to resolve; when it isn't there yet, setup warns that it "isn't reachable yet", says T3 Connect is on "(address not reachable yet)" and exits 0, which is fine: `pair` and `link` offer to wait for it. The sign-in link lasts 10 minutes: if it runs out, run `--connect` again.
6. `crewbox pair --label "<friend>'s <device>"` for each friend's device, as on a server.

Detail: README, "Set up a laptop (WSL)".

### `crewbox check`

The snoop test: it prints a PASS, FAIL, SKIP or WARN row for each thing agents might reach, and exits non-zero if any row fails. The last line is the verdict. It takes about a minute (43 to 79 seconds in the rehearsal). For a failed row:
- Read its line: it names the cause and how to fix it. Where the fix needs a name from agentbox's data (a Claude or Codex folder no T3 instance uses, a credential file the scan found by a pattern, a socket the scan found), crewbox says the fix in words and prints no command for it. For a friend's account it points to `crewbox login claude --choose`, `crewbox login codex --choose` or `crewbox logout --choose`, which list the accounts by number: `login` by each one's T3 id only, `logout` by the name it was added under. Type the command yourself (Habits), then run `crewbox check` again.
- A row about your umask is a warning: add `umask 077` to `~/.profile` and `~/.bashrc` (crewbox doesn't edit them).
- A ptrace row fails when `kernel.yama.ptrace_scope` is 0; the row prints `sudo sysctl -w kernel.yama.ptrace_scope=1`.
- Files of yours outside your home that agents can reach are listed with their paths, and the fix uses `<path>` for you to fill in (`chmod o-rwx <path>`, say), or, on a network share, names the folder above it from the mount table crewbox reads itself. A credential file agents can read gets `sudo chmod 600` with its path where crewbox knows that name itself (a fixed name such as `/etc/samba/smbpasswd`, or one your `/etc/fstab` or `/etc/crypttab` names), and the same fix in words where the scan found it by a pattern (netplan's or NetworkManager's files, say).
- Rows that run a thread need a signed-in account first.

Ask the group if a fix isn't clear. Don't pair friends while a row fails. See README, "`crewbox check`" under step 7, and SPEC, "Snoop test".

### Linking two crewbox machines

On each machine, at the same time, run `crewbox link <the other machine's name>`. Each side prints its own address and a one-time code for the other (valid for 15 minutes), then asks for the other side's address and code (the code is hidden as you type). Press Enter once the other side has finished. The link lasts 30 days; `crewbox link --renew <the other machine's name>` redoes it, again on both.

### Later

- `crewbox update` updates T3, Claude Code and Codex for `agentbox`. When T3 updates it restarts T3, and asks first if agents are running turns.
- `crewbox devices` lists paired devices and signs one out.
- `crewbox changes` lists every change crewbox makes on the machine, how to check it and how to undo it.
- To update crewbox itself: `cd ~/crewbox && git pull --ff-only`, then run `sudo ~/crewbox/bin/crewbox server setup` again (on a laptop, `sudo ~/crewbox/bin/crewbox laptop setup`).

### Uninstalling

1. Revoke what crewbox can't revoke itself, since removing `agentbox` revokes nothing: Claude tokens at https://claude.ai/settings/claude-code, OpenAI API keys at https://platform.openai.com/api-keys, and the project's GitHub token at https://github.com/settings/personal-access-tokens. For a ChatGPT plan token, crewbox revokes it; to be sure, use ChatGPT, Settings, Security and login, Login connections, Remove access.
2. `sudo ~/crewbox/bin/crewbox server uninstall`, or on a laptop `sudo ~/crewbox/bin/crewbox laptop uninstall`. It lists every root command it will run and goes on only when you type `agentbox`. It revokes the host's ChatGPT plan tokens first, then removes `agentbox` and its home (sign-ins, tokens, clones, T3's data) and every root change but two it keeps: your home stays private, and on a laptop, Windows drives stay private to you. On a laptop, restart WSL (`wsl --shutdown`) when it suits you afterwards. In the rehearsal it took 13 seconds, 9 of them after `agentbox` was typed.
3. Remove crewbox's files in your own account: `rm -rf ~/.config/crewbox ~/.local/bin/crewbox`, then `sudo rm -rf ~/crewbox/crewbox/__pycache__ ~/crewbox/crewbox/_vendor/__pycache__`, then `rm -rf ~/crewbox` (the clone). The `sudo` line is needed when the first crewbox command run in the clone was a `sudo` one, as in this guide's order (and harmless when it wasn't): root's Python then made those folders (its compiled copies of crewbox's code) and owns them, so `rm -rf ~/crewbox` alone fails with "Permission denied". Both are inside the clone, and your shell fills in `~`. On a laptop it may be only `crewbox/__pycache__`; on a server, `server setup` runs `crewbox check` as root, so `crewbox/_vendor/__pycache__` is root's too. (Left in place, `~/.config/crewbox` keeps the old T3 Connect address, and a new setup's `pair` would ask before switching to the new one.)
4. In each device's T3 app, remove the server from Settings, Environments.
5. If this machine was linked to another crewbox machine, uninstall doesn't say so in "Left for you". On the other machine, run `crewbox devices` and sign out this machine's link: its kind is "machine link", and its label names this machine. That machine's T3 also keeps its own link to this host, unreachable, until the link expires (a link lasts 30 days); crewbox has no command that removes it.

See README, "Uninstall".
