#!/usr/bin/env python3
"""TUI for whisper.py. Needs: pip install textual pynacl"""
import argparse, base64, json, os, re, socket, subprocess, sys, threading, time
from pathlib import Path

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from rich.text import Text
from textual.widgets import Button, Input, Label, ListItem, ListView, RadioButton, RadioSet, RichLog, SelectionList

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


# Windows-Toast ueber PowerShell (WinRT). Titel/Text kommen aus Umgebungsvariablen, nie aus dem
# Skripttext, damit Netzwerkdaten nichts einschleusen koennen. Als AppId dient PowerShell selbst.
TOAST_PS = r"""
$null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
$null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
$t = [System.Security.SecurityElement]::Escape($env:LW_TITLE)
$b = [System.Security.SecurityElement]::Escape($env:LW_BODY)
$x = New-Object Windows.Data.Xml.Dom.XmlDocument
$x.LoadXml("<toast><visual><binding template='ToastGeneric'><text>$t</text><text>$b</text></binding></visual></toast>")
$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($x))
"""


def popup(title, body):
    """Windows-Desktop-Benachrichtigung; auf anderen Systemen oder bei Fehlern still ohne Wirkung."""
    if sys.platform != "win32":
        return
    cmd = base64.b64encode(TOAST_PS.encode("utf-16-le")).decode()
    try:
        subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", cmd],
                         env={**os.environ, "LW_TITLE": title[:80], "LW_BODY": body[:200]},
                         creationflags=0x08000000,                       # CREATE_NO_WINDOW
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass


class Net(Whisper):
    def __init__(self, app, *args):
        super().__init__(*args)
        self.app = app

    def on_peer(self, pid):
        self.app.call_from_thread(self.app.peer_found, pid)

    def on_text(self, pid, text):
        self.app.call_from_thread(self.app.incoming, pid, self.peers[pid]["name"], text)

    def on_group(self, gid):
        self.app.call_from_thread(self.app.group_added, gid)

    def on_group_text(self, pid, gid, text):
        self.app.call_from_thread(self.app.incoming, "g:" + gid, self.peers[pid]["name"], text)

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


class NewGroup(ModalScreen):
    BINDINGS = [("escape", "dismiss", "Cancel")]

    def __init__(self, peers):
        super().__init__()
        self.peers = peers                                   # [(pid, label)]

    def compose(self) -> ComposeResult:
        with Vertical(id="box"):
            yield Label("New group (space = select members)")
            yield Input(placeholder="Group name", id="gname")
            yield SelectionList(*[(Text(label), pid) for pid, label in self.peers])
            yield Button("Create", variant="primary")

    def submit(self):
        name = self.query_one("#gname", Input).value.strip()
        members = list(self.query_one(SelectionList).selected)
        if name and members:
            self.dismiss((name, members))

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
    AddChat, NewGroup, Verify { align: center middle; }
    #box { width: 60; height: auto; border: solid $primary; padding: 1; background: $surface; }
    #kind { width: 100%; }
    SelectionList { height: 10; }
    """
    BINDINGS = [("ctrl+n", "add", "Add chat"), ("ctrl+g", "group", "New group"),
                ("ctrl+t", "verify", "Verify"), ("ctrl+q", "quit", "Quit")]

    def __init__(self, name, folder, ip, port, bell=True, popups="name"):
        super().__init__()
        self.args = (name, folder, ip, port)
        self.bell_on, self.popups, self.unread = bell, popups, {}   # unread: Chat-Key -> Anzahl ungelesen
        self.last_popup = {}                                 # Chat-Key -> Zeitpunkt, gegen Popup-Flut
        self.contacts_file = folder / "contacts.json"
        self.history, self.pending, self.current = {}, {}, None   # pending: target -> address

    def compose(self) -> ComposeResult:
        with Horizontal():
            with Vertical(id="side"):
                yield Button("+ Add chat", id="add")
                yield Button("+ New group (ctrl+g)", id="group")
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
        self.refresh_list()                                  # gespeicherte Gruppen sofort anzeigen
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
        rows += [("g:" + gid, f"# {g['name']} ({len(g['members'])})") for gid, g in list(self.net.groups.items())]
        rows += [(None, f"{t} (waiting)") for t, a in self.pending.items() if tuple(a) not in online]
        view = self.query_one("#chats", ListView)
        view.clear()
        for key, text in rows:
            item = ListItem(Label(self.row_text(key, text), markup=False))
            item.key, item.base = key, text                  # key: Peer-ID oder "g:<gruppen-id>"
            view.append(item)

    def row_text(self, key, base):
        n = self.unread.get(key)
        return f"* {base} [{n}]" if n else base

    def refresh_badges(self):
        """Nur die Beschriftungen aktualisieren, damit die Auswahl in der Liste stehen bleibt."""
        for item in self.query_one("#chats", ListView).children:
            if getattr(item, "key", None):
                item.query_one(Label).update(self.row_text(item.key, item.base))
        total = sum(self.unread.values())
        title = f"LAN-Whisper ({total})" if total else "LAN-Whisper"
        self.title = title
        try:                                                 # Fenster-/Tab-Titel, Windows Terminal zeigt ihn an
            self._driver.write(f"\x1b]2;{title}\x07")
        except Exception:
            pass

    def incoming(self, key, name, text):
        """Eingehende Nachricht: anzeigen, und wenn man sie nicht gerade liest, als ungelesen markieren."""
        self.add_line(key, f"{name}: {text}")
        if key != self.current or not self.app_focus:
            self.unread[key] = self.unread.get(key, 0) + 1
            self.refresh_badges()
            if self.bell_on:
                self.bell()                                  # Windows Terminal: Ton + blinkende Taskleiste
            self.desktop_popup(key, name, text)

    def desktop_popup(self, key, name, text):
        if self.popups == "off" or time.time() - self.last_popup.get(key, 0) < 3:
            return
        self.last_popup[key] = time.time()
        group = self.net.groups[key[2:]]["name"] if key.startswith("g:") else None
        title = group or name
        if self.popups == "text":
            body = f"{name}: {text}" if group else text
        else:
            body = f"New message from {name}" if group else "New message"      # Inhalt bleibt im Terminal
        threading.Thread(target=popup, args=(title, body), daemon=True).start()

    def on_app_focus(self):
        if self.unread.pop(self.current, None):
            self.refresh_badges()

    def peer_found(self, pid):
        self.history.setdefault(pid, [])
        self.refresh_list()

    def group_added(self, gid):
        self.history.setdefault("g:" + gid, [])
        self.refresh_list()
        self.notify(f"Added to group {self.net.groups[gid]['name']}", markup=False)

    def add_line(self, key, line):
        self.history.setdefault(key, []).append(line)
        if key == self.current:
            self.query_one(RichLog).write(line)
        else:
            where = f"[{self.net.groups[key[2:]]['name']}] " if key.startswith("g:") else ""
            self.notify(where + line[:80], markup=False)

    def title_of(self, key):
        if key.startswith("g:"):
            g = self.net.groups[key[2:]]
            return f"# {g['name']}  ({len(g['members'])} members)"
        return f"{self.net.label(key)}  {addr_label(self.net.peers[key]['addr'])}"

    def show(self, key):
        self.current = key
        if self.unread.pop(key, None):
            self.refresh_badges()
        self.query_one("#title", Label).update(self.title_of(key))
        log = self.query_one(RichLog)
        log.clear()
        for line in self.history.get(key, []):
            log.write(line)
        self.query_one("#msg", Input).focus()

    def on_list_view_selected(self, event):
        if getattr(event.item, "key", None):
            self.show(event.item.key)

    def send_group(self, gid, text):
        """Fan-out im Hintergrund, Pipe-Verbindungen koennen dauern."""
        try:
            missed = self.net.send_group(gid, text)
        except Exception as e:
            self.call_from_thread(self.notify, str(e), severity="error", markup=False)
            return
        if missed:
            names = [self.net.peers[p]["name"] if p in self.net.peers else f"#{p[:4]} (offline)" for p in missed]
            self.call_from_thread(self.notify, "Not delivered to: " + ", ".join(names),
                                  severity="warning", markup=False)

    def on_input_submitted(self, event):
        text = event.value.strip()
        if event.input.id != "msg" or not text:
            return
        if not self.current:
            self.notify("Select a chat first")
            return
        if self.current.startswith("g:"):
            threading.Thread(target=self.send_group, args=(self.current[2:], text), daemon=True).start()
        else:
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
        elif event.button.id == "group":
            self.action_group()
        elif event.button.id == "verify":
            self.action_verify()
        elif event.button.id == "exit":
            self.exit()

    def action_add(self):
        def done(result):
            if result:
                self.connect(*result)
        self.push_screen(AddChat(), done)

    def action_group(self):
        peers = [(pid, self.net.label(pid)) for pid in list(self.net.peers)]
        if not peers:
            return self.notify("No peers online yet")

        def done(result):
            if result:
                gid = self.net.new_group(*result)
                self.history.setdefault("g:" + gid, [])
                self.refresh_list()
                threading.Thread(target=self.net.invite_group, args=(gid,), daemon=True).start()
                self.show("g:" + gid)
        self.push_screen(NewGroup(peers), done)

    def action_verify(self):
        pid = self.current
        if not pid:
            return self.notify("Select a chat first")
        if pid.startswith("g:"):
            return self.notify("Verify each member in their own chat")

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
    ap.add_argument("--no-bell", action="store_true", help="kein Klingelzeichen bei neuen Nachrichten")
    ap.add_argument("--popups", choices=("off", "name", "text"), default="name",
                    help="Windows-Popups: off, name (nur Absender, Standard) oder text (mit Nachrichtentext)")
    a = ap.parse_args()
    ChatApp(a.name, Path(a.dir), a.ip, a.port, bell=not a.no_bell, popups=a.popups).run()
