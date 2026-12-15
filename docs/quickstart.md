# crewbox quickstart

The full details are in [onboarding.md](onboarding.md) and the [README](../README.md).

## A common setup

crewbox works with any mix of machines: one laptop, two laptops linked to each other, or a server and laptops. The steps below work for all of them. A setup that works well:

- **A hub:** one always-on server (Ubuntu). Everyone pairs their devices with it, shared threads run on it, and it holds a clone of each shared repo.
- **GPU laptops (optional):** members' Windows laptops running crewbox in WSL. Each one is linked to the hub, so a thread on the hub can hand a GPU job to one of them.
- **Git does the syncing.** Each machine has its own clone; agents commit, push and pull through GitHub.

## Joining a group

1. The hub's owner runs `crewbox pair --label "<you>'s laptop"` on the hub and sends you the link **privately**. It works once, for 15 minutes.
2. Open it in a browser on your device. You're in: in T3's web app, pick the hub and a project, and start a thread.
3. **Optional, your own Claude account on the hub:** run `claude setup-token` on your own computer and send the token it prints to the hub's owner, privately. They run `crewbox login claude --as <you>` on the hub and paste it. It shows up in T3 as "Claude (<you>)".

Repeat step 1 for each device you'll use.

## Adding your laptop as a GPU host (Windows, WSL, Ubuntu 24.04)

Have ready:
- a fine-grained GitHub token for the shared project repo only, with "Contents: Read and write". If the repo is in a GitHub organization you're in, make your own. If it's someone's personal repo, its owner makes one for your machine, since GitHub's fine-grained tokens don't work for collaborators;
- Claude Code on your own computer, for step 5.

1. **Get crewbox:**
   ```bash
   git clone https://github.com/rishant3441/crewbox-t3.git ~/crewbox
   mkdir -p ~/.local/bin && ln -s ~/crewbox/bin/crewbox ~/.local/bin/crewbox
   export PATH="$HOME/.local/bin:$PATH"
   ```
2. **Set up:** `sudo ~/crewbox/bin/crewbox laptop setup`, and answer yes to its questions.
3. **Restart WSL:** in PowerShell, `wsl --shutdown`, then open Ubuntu again.
4. **Check:** `crewbox check`. The rows about threads fail until step 5; that's expected.
5. **Your Claude account:** `crewbox login claude`. Run `claude setup-token` on your computer and paste the token it prints.
6. **The project:** `crewbox project add <owner>/<repo>`, and paste the GitHub token.
7. **T3 Connect:** `sudo ~/crewbox/bin/crewbox laptop setup --connect`. Sign in to your T3 account with the link and code it shows. Linking with the hub needs it.
8. **Link with the hub:** you run `crewbox link <hub>` here while the hub's owner runs `crewbox link <your laptop>` on the hub, at the same time. Each side prints its address and a one-time code, then asks for the other side's.
9. **Optional:** `crewbox pair --label "<you>'s phone"` to drive this laptop directly from your other devices.

## Setting up the hub (Ubuntu server)

1. Get crewbox, as in step 1 above.
2. `sudo ~/crewbox/bin/crewbox server setup`. It does everything, including the T3 sign-in.
3. `crewbox login claude`, then `crewbox project add <owner>/<repo>`, as in steps 5 and 6 above.
4. `crewbox pair --label "<member>'s <device>"` for each member's device, and `crewbox link` with each GPU laptop.

## Adding a new repo

1. Create it on GitHub, in the group's organization if you have one.
2. On each machine that should work on it: `crewbox project add <owner>/<new-repo>`, with a fine-grained token for that repo only, one token per machine.

No new pairing or linking is needed.

## Three habits

1. **Type commands crewbox suggests; don't paste them** while agents are running.
2. **Send pairing links and tokens privately,** one person per link.
3. **Pair no one while a `crewbox check` row fails.**

## Keeping it running

- `crewbox check` whenever something's off. Every failed row says what's wrong and what to do.
- `crewbox update` now and then, on each machine.
- `crewbox link --renew <machine>` on both machines every 30 days; `check` warns a week ahead.
- `crewbox devices` to remove a device (a lost phone, someone leaving).
