# LAN-Whisper

End-to-end encrypted direct and group chat for a local network. There is no server and no
internet access: peers talk directly over SMB named pipes. Messages and photos are encrypted
with NaCl Box (X25519 + XSalsa20-Poly1305) before they leave the process.

The app is a terminal UI (Textual). It runs on Windows only, because the transport is the
named pipe `\\host\pipe\lanwhisper`. Linux and macOS can run the code and the tests, not chat.

## Requirements

- Windows, Python 3.10 or newer on `PATH`, Git
- Python packages `textual` and `pynacl` (the start scripts install them)

## Quick start

```powershell
git clone https://github.com/seggsdungeon/LAN-E2EE-P2P-chat.git
cd LAN-E2EE-P2P-chat
git switch claude/charming-dijkstra-rdjii2
.\run.ps1 Alice
```

Without a name the computer's host name is used. Double-click `run.cmd` in Explorer to start
without a console; in Git Bash use `./run.sh Alice`. Both scripts update the branch, install the dependencies
and start `tui.py` with the given name.

Peers are not discovered automatically. Add one with `Ctrl+N` by hostname, IP address or MAC.
A MAC is resolved through the ARP table and only works for hosts in the same subnet that
were pinged before.

## Key bindings

| Key / command | Action                                           |
|---------------|--------------------------------------------------|
| `Ctrl+N`      | Add chat (hostname, IP or MAC)                   |
| `Ctrl+G`      | New group (members from known peers)             |
| `Ctrl+T`      | Verify the fingerprint of the open chat          |
| `Ctrl+O`      | Open the latest photo of the open chat           |
| `Ctrl+Q`      | Quit                                             |
| `/img <path>` | Send a photo (JPEG, PNG, GIF, WebP; max 5 MB)    |

## Options

```text
python tui.py NAME [--dir DIR] [--no-bell] [--popups off|name|text]
```

- `--dir DIR`: data directory (default `~/.lanwhisper`)
- `--version`: print the version (and the git commit, if run from a checkout); the TUI shows it at the bottom of the sidebar
- `--no-bell`: no bell or terminal alert for new messages
- Every chat line is prefixed with its time (`HH:MM`, with the date for older days).
- `--popups`: Windows toast notifications. `name` (default) shows only the sender,
  `text` also shows the message text, `off` disables them

## Groups and offline members

Group texts are signed by their author, so any member can verify who wrote a message even when
another member relays it. Every member keeps a log of up to 500 messages and 14 days per group
(`glog.bin`), including its own messages. A member who was offline catches up from any online
member through gossip sync, even if the original sender is gone. Sync needs at least one online
member reachable by host. Direct (1:1) chats have no log and no retry: a message to an offline peer
fails. Group messages have no delivery receipts. Everyone must update, because older clients drop
the new group messages.

## Data directory

Default `~/.lanwhisper`, or the `--dir` value:

- `identity.key`: your Ed25519 identity (keep private)
- `verified.json`: fingerprints you verified
- `contacts.json`: saved chats
- `groups.json`: signed group descriptions
- `glog.bin`: encrypted group message log (a casual-reading protection only; the key is derived from `identity.key` in the same folder)
- `known.json`: name and host of peers that share a group with you, used to reconnect after a restart

## Files

| File                    | Purpose                                                          |
|-------------------------|------------------------------------------------------------------|
| `whisper.py`            | Core: identity, key exchange, encryption, pipe transport, groups, photos |
| `tui.py`                | Textual user interface, notifications, commands                  |
| `run.ps1`               | Windows start script: update branch, install dependencies, run   |
| `run.cmd`               | Double-click launcher for Explorer, runs `run.ps1`               |
| `run.sh`                | Same as `run.ps1`, for Git Bash                                  |
| `tests/fakenet.py`      | In-memory stand-in for the named pipe, used by the tests         |
| `tests/test_whisper.py` | Protocol, group and photo tests                                  |
| `tests/test_tui.py`     | Headless UI tests using Textual's Pilot                          |
| `CONTEXT.md`            | Design notes and open points (German)                            |
| `.gitignore`            | Ignored files (caches, local data)                               |

## Tests

```sh
pip install textual pynacl
python3 -m unittest discover -s tests -v
```

The tests run on any platform but use `tests/fakenet.py` instead of the named pipe. The
Windows pipe code and its ACL are not covered; test them by hand on two Windows machines.
