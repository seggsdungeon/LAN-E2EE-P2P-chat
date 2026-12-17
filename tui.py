#!/usr/bin/env python3
"""TUI for whisper.py. Needs: pip install textual pynacl"""
import argparse, json, re, socket, subprocess, sys, threading, time
from pathlib import Path

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, ListItem, ListView, RadioButton, RadioSet, RichLog

from whisper import Whisper, addr_label, fingerprint

MSG_PORT = 47778


def mac_to_ip(mac):
    """Look the MAC up in the OS neighbour (ARP) table. Same subnet only, no scanning."""
    want = re.sub(r"[^0-9a-f]", "", mac.lower())
    if len(want) != 12:
        raise ValueError("not a MAC address")
    cmd = ["arp", "-a"] if sys.platform == "win32" else ["ip", "neigh"]
    out = subprocess.run(cmd, capture_output=True, text=True, errors="ignore").stdout
    for line in out.lower().splitlines():
        m = re.search(r"(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}", line)
        ip = re.search(r"\d+\.\d+\.\d+\.\d+", line)
        if m and ip and re.sub(r"[:-]", "", m[0]) == want:
            return ip[0]
    raise ValueError("MAC not in ARP table (ping the device first, or use IP/DNS)")


def resolve(kind, value):
    """Return ('udp', (ip, port)) or ('pipe', hostname)."""
    if kind == "pipe":
        return "pipe", value.strip()
    if kind == "mac":
        return "udp", (mac_to_ip(value), MSG_PORT)
    host, _, port = value.partition(":")
    if kind == "ip":
        socket.inet_aton(host)
    info = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)
    return "udp", (info[0][4][0], int(port or MSG_PORT))


class Net(Whisper):
    def __init__(self, app, *args):
        super().__init__(*args)
        self.app = app

    def on_peer(self, pid):
        self.app.call_from_thread(self.app.peer_found, pid)

    def on_text(self, pid, text):
        self.app.call_from_thread(self.app.add_line, pid, f"{self.peers[pid]['name']}: {text}")

    def on_error(self, text):
        self.app.call_from_thread(self.app.notify, text, severity="error", markup=False)


class AddChat(ModalScreen):
    KINDS = ("ip", "dns", "mac", "pipe")
    BINDINGS = [("escape", "dismiss", "Cancel")]

    def compose(self) -> ComposeResult:
        with Vertical(id="box"):
            yield Label("Add chat")
            with RadioSet(id="kind"):
                yield RadioButton("IP address", value=True)
                yield RadioButton("DNS name")
                yield RadioButton("MAC address")
                yield RadioButton("Named pipe (cross-VLAN, Windows)")
            yield Input(placeholder="10.0.0.5 / host.domain / aa:bb:cc:dd:ee:ff / WAP183445", id="target")
            yield Button("Connect", variant="primary")

    def submit(self):
        value = self.query_one("#target", Input).value.strip()
        if value:
            self.dismiss((self.KINDS[self.query_one(RadioSet).pressed_index], value))

    def on_button_pressed(self):
        self.submit()

    def on_input_submitted(self):
        self.submit()


class Verify(ModalScreen):
    def __init__(self, text):
        super().__init__()
        self.text = text

    def compose(self) -> ComposeResult:
        with Vertical(id="box"):
            yield Label(self.text, markup=False)
            yield Button("They match", id="yes", variant="success")
            yield Button("Cancel", id="no")

    def on_button_pressed(self, event):
        self.dismiss(event.button.id == "yes")


class ChatApp(App):
    CSS = """
    #side { width: 32; border-right: solid $primary; }
    #side Button { width: 100%; }
    RichLog { height: 1fr; }
    AddChat, Verify { align: center middle; }
    #box { width: 60; height: auto; border: solid $primary; padding: 1; background: $surface; }
    #kind { width: 100%; }
    """
    BINDINGS = [("ctrl+n", "add", "Add chat"), ("ctrl+t", "verify", "Verify"), ("ctrl+q", "quit", "Quit")]

    def __init__(self, name, folder, ip, port):
        super().__init__()
        self.args = (name, folder, ip, port)
        self.contacts_file = folder / "contacts.json"
        self.history, self.pending, self.current = {}, {}, None   # pending: target -> address

    def compose(self) -> ComposeResult:
        with Horizontal():
            with Vertical(id="side"):
                yield Button("+ Add chat", id="add")
                yield Button("Verify (ctrl+t)", id="verify")
                yield ListView(id="chats")
                yield Button("Exit (ctrl+q)", id="exit", variant="error")
            with Vertical():
                yield Label("No chat selected", id="title", markup=False)
                yield RichLog(wrap=True)
                yield Input(placeholder="Message, then Enter", id="msg")

    def on_mount(self):
        self.net = Net(self, *self.args)
        saved = json.loads(self.contacts_file.read_text()) if self.contacts_file.exists() else []
        for kind, value in saved:
            self.connect(kind, value)
        for target, args in ((self.net.listen, (self.net.sock,)), (self.net.listen, (self.net.disc,)),
                             (self.net.announce, ()), (self.net.listen_pipe, ()), (self.knock, ())):
            threading.Thread(target=target, args=args, daemon=True).start()

    def knock(self):
        """Keep greeting manually added hosts (also reconnects after they restart)."""
        while True:
            for addr in list(self.pending.values()):
                try:
                    self.net.hello(addr, ask=True)
                except OSError:
                    pass
            time.sleep(5)

    def connect(self, kind, value):
        """Resolve in a background thread so a slow DNS does not freeze the UI."""
        self.notify(f"Looking up {value} ...", markup=False)
        threading.Thread(target=self.lookup, args=(kind, value), daemon=True).start()

    def lookup(self, kind, value):
        start = time.time()
        try:
            addr = resolve(kind, value)
            self.net.hello(addr, ask=True)
        except (OSError, ValueError) as e:
            self.call_from_thread(self.notify, f"{value}: {e}", severity="error", markup=False)
            return
        self.call_from_thread(self.added, f"{kind} {value}", addr, time.time() - start)

    def added(self, target, addr, seconds):
        self.pending[target] = addr
        self.contacts_file.write_text(json.dumps([t.split(" ", 1) for t in self.pending]))
        self.notify(f"{target} -> {addr_label(addr)} ({seconds:.1f}s)", markup=False)
        self.refresh_list()

    def refresh_list(self):
        online = {tuple(p["addr"]) for p in list(self.net.peers.values())}
        rows = [(pid, self.net.label(pid)) for pid in list(self.net.peers)]
        rows += [(None, f"{t} (waiting)") for t, a in self.pending.items() if tuple(a) not in online]
        view = self.query_one("#chats", ListView)
        view.clear()
        for pid, text in rows:
            item = ListItem(Label(text, markup=False))
            item.pid = pid
            view.append(item)

    def peer_found(self, pid):
        self.history.setdefault(pid, [])
        self.refresh_list()

    def add_line(self, pid, line):
        self.history.setdefault(pid, []).append(line)
        if pid == self.current:
            self.query_one(RichLog).write(line)
        else:
            self.notify(line[:80], markup=False)

    def show(self, pid):
        self.current = pid
        self.query_one("#title", Label).update(f"{self.net.label(pid)}  {addr_label(self.net.peers[pid]['addr'])}")
        log = self.query_one(RichLog)
        log.clear()
        for line in self.history.get(pid, []):
            log.write(line)
        self.query_one("#msg", Input).focus()

    def on_list_view_selected(self, event):
        if event.item.pid:
            self.show(event.item.pid)

    def on_input_submitted(self, event):
        text = event.value.strip()
        if event.input.id != "msg" or not text:
            return
        if not self.current:
            self.notify("Select a chat first")
            return
        try:
            self.net.send(self.current, text)
        except OSError as e:
            self.notify(str(e), severity="error", markup=False)
            return
        self.add_line(self.current, f"me: {text}")
        event.input.value = ""

    def on_button_pressed(self, event):
        if event.button.id == "add":
            self.action_add()
        elif event.button.id == "verify":
            self.action_verify()
        elif event.button.id == "exit":
            self.exit()

    def action_add(self):
        def done(result):
            if result:
                self.connect(*result)
        self.push_screen(AddChat(), done)

    def action_verify(self):
        pid = self.current
        if not pid:
            return self.notify("Select a chat first")

        def done(ok):
            if ok:
                self.net.verified.add(pid)
                self.net.trustfile.write_text(json.dumps(sorted(self.net.verified)))
                self.refresh_list()
                self.show(pid)
        mine = fingerprint(bytes.fromhex(self.net.me))
        theirs = fingerprint(bytes.fromhex(pid))
        self.push_screen(Verify(f"Compare in person or by phone.\n\nYours:\n{mine}\n\nTheirs:\n{theirs}\n"), done)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("name")
    ap.add_argument("--ip", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=MSG_PORT)
    ap.add_argument("--dir", default=str(Path.home() / ".lanwhisper"))
    a = ap.parse_args()
    ChatApp(a.name, Path(a.dir), a.ip, a.port).run()
