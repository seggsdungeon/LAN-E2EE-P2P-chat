#!/usr/bin/env python3
"""TUI for whisper.py. Needs: pip install textual pynacl"""
import argparse, base64, bisect, json, os, queue, re, socket, subprocess, sys, threading, time
from pathlib import Path

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from rich.text import Text
from textual.widgets import Button, Input, Label, ListItem, ListView, RichLog, SelectionList

from whisper import Whisper, addr_label, fingerprint, version

MAC_RE = re.compile(r"[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}")
HOSTNAME_RE = re.compile(r"[A-Za-z0-9._-]{1,255}")
IPV4_RE = re.compile(r"\d{1,3}(\.\d{1,3}){3}")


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


def resolve(value):
    """Host string for a typed value: host name or IP as is, a MAC via the ARP table. No DNS lookup."""
    value = value.strip().lstrip("\\")
    if MAC_RE.fullmatch(value):
        return mac_to_ip(value)
    if not HOSTNAME_RE.fullmatch(value):
        raise ValueError("not a valid host name or address")
    return value


def stamped(ts, line):
    """Zeile mit gedimmter Uhrzeit davor (HH:MM; bei aelteren Tagen mit Datum). Text, damit '[...]' im Chat kein Markup wird."""
    t = time.localtime(ts)
    fmt = "%H:%M" if time.strftime("%Y%m%d", t) == time.strftime("%Y%m%d") else "%d.%m. %H:%M"
    return Text.assemble((time.strftime(fmt, t) + " ", "dim"), line)


def short(host):
    """Vergleichsform: Hostname ohne Domain (WAP1.corp.local -> wap1), IPv4 unveraendert."""
    host = host.lower()
    return host if IPV4_RE.fullmatch(host) else host.split(".")[0]


def open_file(path):
    """Mit dem Standardprogramm oeffnen. False, wenn das nicht geht."""
    try:
        if sys.platform == "win32":
            os.startfile(path)
        else:
            subprocess.Popen(["xdg-open", path], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except OSError:
        return False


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

    def on_group_message(self, gid, author, name, seq, ts, text, live):
        self.app.call_from_thread(self.app.group_message, gid, author, name, seq, ts, text, live)

    def on_group_synced(self, gid, n):
        self.app.call_from_thread(self.app.group_synced, gid, n)

    def on_image(self, pid, name, path):
        self.app.call_from_thread(self.app.image_received, pid, self.peers[pid]["name"], name, path)

    def on_group_image(self, pid, gid, name, path):
        self.app.call_from_thread(self.app.image_received, "g:" + gid, self.peers[pid]["name"], name, path)

    def on_error(self, text):
        self.app.call_from_thread(self.app.notify, text, severity="error", markup=False)


class AddChat(ModalScreen):
    BINDINGS = [("escape", "dismiss", "Cancel")]

    def compose(self) -> ComposeResult:
        with Vertical(id="box"):
            yield Label("Add chat")
            yield Input(placeholder="hostname / IP / MAC, e.g. WAP183445", id="target")
            yield Button("Connect", variant="primary")

    def submit(self):
        value = self.query_one("#target", Input).value.strip()
        if value:
            self.dismiss(value)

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
    #ver { width: 100%; color: $text-muted; text-align: center; }
    RichLog { height: 1fr; }
    AddChat, NewGroup, Verify { align: center middle; }
    #box { width: 60; height: auto; border: solid $primary; padding: 1; background: $surface; }
    SelectionList { height: 10; }
    """
    BINDINGS = [("ctrl+n", "add", "Add chat"), ("ctrl+g", "group", "New group"),
                ("ctrl+t", "verify", "Verify"), ("ctrl+o", "open", "Open photo"), ("ctrl+q", "quit", "Quit")]

    def __init__(self, name, folder, host=None, bell=True, popups="name"):
        super().__init__()
        self.args = (name, folder, host)
        self.bell_on, self.popups, self.unread = bell, popups, {}   # unread: Chat-Key -> Anzahl ungelesen
        self.last_popup = {}                                 # Chat-Key -> Zeitpunkt, gegen Popup-Flut
        self.contacts_file = folder / "contacts.json"
        self.history, self.pending, self.current = {}, {}, None   # pending: Eingabe -> Host
        self.images = {}                                     # Chat-Key -> Pfade empfangener Bilder
        self.outbox = queue.Queue()                          # Sendungen, nacheinander im Hintergrund
        self.times = {}                                      # Direkt-Chat-Key -> Zeitpunkte parallel zu history
        self.gentries = {}                                   # Gruppen-Chat-Key -> sortierte (ts, autor, seq, zeile)
        self.gseen = {}                                      # Gruppen-Chat-Key -> {(autor, seq)}, gegen Doppelte
        self.local_n = 0                                     # Zaehler fuer lokale Zeilen (Fotos), sortiert nach Zeit
        self.syncing = False
        self.backoff = {}                                    # Host -> (naechster Versuch, Pause) beim Gruessen
        self.knocking = set()                                # Hosts, die gerade gegrueesst werden
        self.version = version()

    def compose(self) -> ComposeResult:
        with Horizontal():
            with Vertical(id="side"):
                yield Button("+ Add chat", id="add")
                yield Button("+ New group (ctrl+g)", id="group")
                yield Button("Verify (ctrl+t)", id="verify")
                yield ListView(id="chats")
                yield Label(f"LAN-Whisper v{self.version}", id="ver", markup=False)
                yield Button("Exit (ctrl+q)", id="exit", variant="error")
            with Vertical():
                yield Label("No chat selected", id="title", markup=False)
                yield RichLog(wrap=True)
                yield Input(placeholder="Message, or /img path, then Enter", id="msg")

    def on_mount(self):
        self.net = Net(self, *self.args)
        saved = json.loads(self.contacts_file.read_text()) if self.contacts_file.exists() else []
        seen = set()
        for _, value in saved:                               # Art (ip/dns/mac/pipe) ist egal, nur der Wert zaehlt
            if value not in seen:
                seen.add(value)
                self.connect(value)
        self.load_group_history()                            # gespeicherte Gruppen-Nachrichten, still
        self.refresh_list()                                  # gespeicherte Gruppen sofort anzeigen
        for target in (self.net.listen_pipe, self.knock, self.outbox_worker):
            threading.Thread(target=target, daemon=True).start()
        self.set_interval(30, self.sync_groups)              # Gruppen regelmaessig mit allen Online-Peers abgleichen

    def on_unmount(self):
        if hasattr(self, "net"):
            self.net.close()                                 # temporaere Bilder loeschen

    def outbox_worker(self):
        """Sendungen der Reihe nach; Fehler landen als Meldung, nie als haengende Oberflaeche."""
        while True:
            job = self.outbox.get()
            try:
                job()
            except Exception as e:
                self.call_from_thread(self.notify, str(e), severity="error", markup=False)

    def sync_groups(self):
        """Periodisch Gruppen-Zusammenfassungen verschicken, in eigenem Thread: der Abgleich darf nie vor einer
        getippten Nachricht in der Sendeschlange stehen. Hoechstens ein Lauf gleichzeitig."""
        if self.syncing:
            return
        self.syncing = True

        def run():
            try:
                self.net.sync_all()
            finally:
                self.syncing = False
        threading.Thread(target=run, daemon=True).start()

    def knock(self):
        """Keep greeting manually added hosts and group members (also reconnects after they restart)."""
        while True:
            self.knock_once()
            time.sleep(5)

    def knock_once(self):
        """Jeden Host einmal grueessen, der gerade nicht in Pause ist. Kehrt sofort zurueck."""
        now = time.time()
        fresh = {p["addr"] for p in list(self.net.peers.values()) if now - p["ts"] < 30 and not p.get("down")}
        # von Gruppenmitgliedern, von denen man gerade gehoert hat, braucht es keinen Gruss (weniger SMB-Verbindungen)
        for host in set(self.pending.values()) | (self.net.known_hosts() - fresh):
            if host in self.knocking or self.backoff.get(host, (0, 0))[0] > now:
                continue
            self.knocking.add(host)
            threading.Thread(target=self._knock_host, args=(host,), daemon=True).start()

    def _knock_host(self, host):
        """Ein Host: Erfolg setzt die Pause zurueck, Fehler verdoppelt sie (max. 5 Minuten)."""
        try:
            self.net.hello(host, ask=True)
            self.backoff.pop(host, None)
        except OSError:
            delay = min(self.backoff.get(host, (0, 5))[1] * 2, 300)
            self.backoff[host] = (time.time() + delay, delay)
        finally:
            self.knocking.discard(host)

    def connect(self, value):
        """Resolve in a background thread so a slow lookup does not freeze the UI."""
        self.notify(f"Looking up {value} ...", markup=False)
        threading.Thread(target=self.lookup, args=(value,), daemon=True).start()

    def lookup(self, value):
        start = time.time()
        try:
            host = resolve(value)
            self.net.hello(host, ask=True)
        except (OSError, ValueError) as e:
            self.call_from_thread(self.notify, f"{value}: {e}", severity="error", markup=False)
            return
        self.call_from_thread(self.added, value, host, time.time() - start)

    def added(self, value, host, seconds):
        self.pending[value] = host
        self.contacts_file.write_text(json.dumps([["pipe", v] for v in self.pending]))
        self.notify(f"{value} -> {addr_label(host)} ({seconds:.1f}s)", markup=False)
        self.refresh_list()

    def refresh_list(self):
        online = {short(p["addr"]) for p in list(self.net.peers.values())}
        rows = [(pid, self.net.label(pid)) for pid in list(self.net.peers)]
        rows += [("g:" + gid, f"# {g['name']} ({len(g['members'])})") for gid, g in list(self.net.groups.items())]
        for gid in list(self.net.groups):
            self.history.setdefault("g:" + gid, [])          # jede Gruppe hat einen (ggf. leeren) Verlauf
        rows += [(None, f"{v} (waiting)") for v, h in self.pending.items() if short(h) not in online]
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
        self.notify_incoming(key, name, text)

    def notify_incoming(self, key, name, text):
        """Ungelesen-Zaehler, Ton und Popup, wenn der Chat nicht gerade gelesen wird."""
        if key != self.current or not self.app_focus:
            self.unread[key] = self.unread.get(key, 0) + 1
            self.refresh_badges()
            if self.bell_on:
                self.bell()                                  # Windows Terminal: Ton + blinkende Taskleiste
            self.desktop_popup(key, name, text)

    def image_received(self, key, sender, name, path):
        """Empfangenes Bild: merken und wie eine Nachricht mit Ungelesen-Markierung melden."""
        self.images.setdefault(key, []).append(path)
        kb = max(1, os.path.getsize(path) // 1024)
        self.incoming(key, sender, f"[photo] {name} ({kb} KB) - Ctrl+O to open")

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
        if key.startswith("g:"):                              # Gruppen: lokale Zeile, nach Zeit sortiert
            self.local_n += 1
            self._group_entry(key, time.time(), "", self.local_n, line)
        else:
            now = time.time()
            self.history.setdefault(key, []).append(line)
            self.times.setdefault(key, []).append(now)
            if key == self.current:
                self.query_one(RichLog).write(stamped(now, line))
        if key != self.current:
            self.toast(key, line)

    def toast(self, key, line):
        where = f"[{self.net.groups[key[2:]]['name']}] " if key.startswith("g:") else ""
        self.notify(where + line[:80], markup=False)

    def _group_entry(self, key, ts, author, seq, line):
        """Gruppenzeile an der richtigen Stelle einsortieren; offene Anzeige nachziehen."""
        entries = self.gentries.setdefault(key, [])
        item = (ts, author, seq, line)
        i = bisect.bisect(entries, item)
        entries.insert(i, item)
        self.history[key] = [e[3] for e in entries]
        if key == self.current:
            log = self.query_one(RichLog)
            if i == len(entries) - 1:
                log.write(stamped(ts, line))
            else:                                            # RichLog kann nur anhaengen: neu schreiben
                log.clear()
                for e in entries:
                    log.write(stamped(e[0], e[3]))

    @staticmethod
    def _gline(author, me, name, text):
        return f"me: {text}" if author == me else f"{name}: {text}"

    def load_group_history(self):
        """Gespeicherte Gruppen-Nachrichten beim Start einlesen, ohne Benachrichtigungen."""
        for gid in list(self.net.groups):
            key = "g:" + gid
            seen = self.gseen.setdefault(key, set())
            for r in self.net.group_history(gid):
                seen.add((r["a"], r["s"]))
                self._group_entry(key, r["ts"], r["a"], r["s"], self._gline(r["a"], self.net.me, r["name"], r["text"]))

    def group_message(self, gid, author, name, seq, ts, text, live):
        """Gruppen-Nachricht (live, eigene oder nachgeholt). Jede (Autor, Nummer) nur einmal anzeigen."""
        key = "g:" + gid
        seen = self.gseen.setdefault(key, set())
        if (author, seq) in seen:
            return
        seen.add((author, seq))
        line = self._gline(author, self.net.me, name, text)
        self._group_entry(key, ts, author, seq, line)
        if author == self.net.me:
            return
        if live:
            if key != self.current:
                self.toast(key, line)
            self.notify_incoming(key, name, text)
        elif key != self.current or not self.app_focus:      # nachgeholt: nur zaehlen, kein Ton, kein Popup
            self.unread[key] = self.unread.get(key, 0) + 1
            self.refresh_badges()

    def group_synced(self, gid, n):
        key = "g:" + gid
        self.notify(f"{n} older message(s) synced in {self.net.groups[gid]['name']}", markup=False)
        if self.bell_on and (key != self.current or not self.app_focus):
            self.bell()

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
        if key.startswith("g:"):
            stamps = [e[0] for e in self.gentries.get(key, [])]
        else:
            stamps = self.times.get(key, [])
        for ts, line in zip(stamps, self.history.get(key, [])):
            log.write(stamped(ts, line))
        self.query_one("#msg", Input).focus()

    def on_list_view_selected(self, event):
        if getattr(event.item, "key", None):
            self.show(event.item.key)

    def delivered(self, key, line, missed):
        """Im Hintergrund-Thread: Zeile anzeigen, und wer nicht erreicht wurde, melden."""
        self.call_from_thread(self.add_line, key, line)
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
        key = self.current
        if text == "/img" or text.startswith("/img "):
            path = text[4:].strip().strip("\"'")
            if not path:
                return self.notify("Usage: /img <path to a photo>")
            line = f"me: [photo] {Path(path).name}"
            if key.startswith("g:"):
                def job():
                    self.delivered(key, line, self.net.send_group_image(key[2:], path))
            else:
                def job():
                    self.net.send_image(key, path)
                    self.call_from_thread(self.add_line, key, line)
        else:
            if key.startswith("g:"):                       # die eigene Zeile kommt ueber group_message
                def job():
                    missed = self.net.send_group(key[2:], text)
                    if missed:
                        names = [self.net.peers[p]["name"] if p in self.net.peers else f"#{p[:4]}" for p in missed]
                        self.call_from_thread(self.notify, "Not reachable now: " + ", ".join(names)
                                              + " - they will get it when they are back online",
                                              severity="warning", markup=False)
            else:
                line = f"me: {text}"

                def job():
                    self.net.send(key, text)
                    self.call_from_thread(self.add_line, key, line)
        self.outbox.put(job)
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
                self.connect(result)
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

    def action_open(self):
        paths = self.images.get(self.current)
        if not paths:
            return self.notify("No photo in this chat")
        if not open_file(paths[-1]):
            self.notify(f"Saved at {paths[-1]}", markup=False)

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


def parse_args(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("name", nargs="?", help="Anzeigename (Standard: Hostname dieses Rechners)")
    ap.add_argument("--dir", default=str(Path.home() / ".lanwhisper"))
    ap.add_argument("--no-bell", action="store_true", help="kein Klingelzeichen bei neuen Nachrichten")
    ap.add_argument("--version", action="version", version=f"LAN-Whisper {version()}")
    ap.add_argument("--popups", choices=("off", "name", "text"), default="name",
                    help="Windows-Popups: off, name (nur Absender, Standard) oder text (mit Nachrichtentext)")
    a = ap.parse_args(argv)
    a.name = a.name or socket.gethostname()
    return a


if __name__ == "__main__":
    a = parse_args()
    ChatApp(a.name, Path(a.dir), bell=not a.no_bell, popups=a.popups).run()
