"""In-memory stand-in for the SMB named-pipe transport, so everything is testable on Linux.

Each Whisper instance gets its own 'host' name. A send looks the target up by host and delivers the
raw bytes to its _handle_raw() in a NEW THREAD (like the real pipe server, which handles every
connection in its own thread), so packets can overtake each other.
"""
import sys, tempfile, threading, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from whisper import MAX_WIRE, Whisper

REG = {}


class T(Whisper):
    def __init__(self, name, host, folder=None):
        self.folder = Path(folder or tempfile.mkdtemp())
        super().__init__(name, self.folder, host)
        REG[host.lower()] = self
        self.log, self.errors, self.hold = [], [], None     # hold: list -> collect packets, do not deliver
        self.sent = []                                       # every raw packet this instance put on the wire
        self.bodies = []                                     # every payload dict that was sent (before encryption)

    def _send(self, pid, body):
        super()._send(pid, body)
        self.bodies.append(body)

    def _pipe_send(self, host, data):
        target = REG.get(host.lower())
        if target is None:
            raise OSError(f"unreachable: {host}")
        if len(data) > MAX_WIRE:
            raise OSError("message too large")
        self.sent.append(data)
        if self.hold is not None:
            self.hold.append((target, data))
            return
        threading.Thread(target=target._handle_raw, args=(data,), daemon=True).start()

    def on_peer(self, pid): self.log.append(("peer", pid))
    def on_text(self, pid, text): self.log.append(("dm", self.peers[pid]["name"], text))
    def on_group(self, gid): self.log.append(("grp", self.groups[gid]["name"]))
    def on_group_message(self, gid, author, name, seq, ts, text, live):
        self.log.append(("g" if live else "gs", self.groups[gid]["name"], name, text))
    def on_group_synced(self, gid, n): self.log.append(("synced", self.groups[gid]["name"], n))
    def on_image(self, pid, name, path): self.log.append(("img", self.peers[pid]["name"], name, path))
    def on_group_image(self, pid, gid, name, path): self.log.append(("gimg", self.groups[gid]["name"], self.peers[pid]["name"], name, path))
    def on_error(self, text): self.errors.append(text)


def wait(cond, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def settle(ws, quiet=0.3, timeout=5.0):
    """Wait until nobody has put a packet on the wire for `quiet` seconds (background sync finished)."""
    end, last, since = time.time() + timeout, -1, time.time()
    while time.time() < end:
        n = sum(len(w.sent) for w in ws)
        if n != last:
            last, since = n, time.time()
        elif time.time() - since >= quiet:
            return True
        time.sleep(0.02)
    return False


def connect(*ws):
    """Everybody greets everybody (like 'Add chat'), wait until all know each other."""
    for a in ws:
        for b in ws:
            if a is not b:
                a.hello(b.host, ask=True)
    assert wait(lambda: all(o.me in w.peers for w in ws for o in ws if o is not w)), [len(w.peers) for w in ws]


def restart(w, **kw):
    """Simulate quitting and starting the app again with the same data folder (same identity, new session)."""
    w.close()
    REG.pop(w.host.lower(), None)
    return T(w.name, w.host, folder=w.folder)
