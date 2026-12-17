#!/usr/bin/env python3
"""LAN-Whisper: E2E-verschluesselter Direktchat, Gruppen und Bilder (Prototyp, nur Windows).

Transport: SMB Named Pipes (Windows-zu-Windows, auch ueber VLAN-Grenzen, dort wo nur SMB/RDP/PING
freigegeben sind). Keine Auto-Discovery: Peers werden per Hostname/IP hinzugefuegt (/add HOST).
Unter Linux laeuft nur der Protokollcode (Tests mit tests/fakenet.py).

Gruppen: kein Gruppenschluessel. Der Absender verschluesselt jede Nachricht einzeln fuer jedes
Mitglied (Fan-out). Die Gruppenbeschreibung (ID, Name, Mitglieder) ist vom Ersteller signiert.
Bilder (JPEG/PNG/GIF/WebP, max. 5 MB) gehen in Stuecken ueber die Pipe und werden beim Empfaenger
unabhaengig geprueft.
"""
import argparse, atexit, base64, hashlib, json, os, re, shutil, socket, sys, tempfile, threading, time
from pathlib import Path

from nacl.public import Box, PrivateKey, PublicKey
from nacl.secret import SecretBox
from nacl.signing import SigningKey, VerifyKey

VERSION = "0.2.0"


def version():
    """'0.2.0' oder '0.2.0 (abc1234)': der Commit, falls das ein Git-Checkout ist (zeigt, welcher Stand wirklich laeuft)."""
    try:
        import subprocess
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=Path(__file__).resolve().parent,
                             capture_output=True, text=True, timeout=3)
        rev = out.stdout.strip() if out.returncode == 0 else ""
    except Exception:
        rev = ""
    return f"{VERSION} ({rev})" if re.fullmatch(r"[0-9a-f]{4,40}", rev) else VERSION


PIPE_NAME = r"\\.\pipe\lanwhisper"
# Standard-ACL einer Named Pipe: Everyone nur LESEN -> entfernte Nutzer bekommen beim
# Schreiben "WinError 5 Access is denied". Hier: angemeldete Nutzer (AU) duerfen lesen/schreiben,
# SYSTEM (SY) und Administratoren (BA) alles. Anonyme Zugriffe (Null-Session) bleiben draussen.
PIPE_SDDL = "D:(A;;GRGW;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)"
MAX_WIRE = 100_000                                          # max. Bytes einer Pipe-Nachricht
MAX_IMAGE = 5 * 1024 * 1024
CHUNK = 32 * 1024                                           # Bild-Stueck vor Base64
DOWN_TTL = 60                                               # so lange wird ein Peer nach Sendefehler nicht erneut versucht
WINDOW = 1024                                               # Replay-Fenster pro Peer (Pakete duerfen sich ueberholen)
TRANSFER_TTL, MAX_TRANSFERS = 120, 4                        # Bild-Uebertragung: Lebensdauer / offene pro Peer
EXTS = {"jpeg": (".jpg", ".jpeg"), "png": (".png",), "gif": (".gif",), "webp": (".webp",)}
MIME = {"jpeg": "image/jpeg", "png": "image/png", "gif": "image/gif", "webp": "image/webp"}
HOST_RE = re.compile(r"[A-Za-z0-9._-]{1,255}")
LOG_MAX = 500                                               # Gruppen-Log: max. Nachrichten pro Gruppe
LOG_DAYS = 14                                               # Gruppen-Log: Aufbewahrung
BATCH_BYTES, BATCH_MAX = 40_000, 100                        # eine gb-Antwort: Rohbytes / Anzahl
SKEW = 86400                                                # Zeitstempel duerfen hoechstens so weit in der Zukunft liegen
SYNC_COOLDOWN = 10                                          # Sekunden zwischen zwei Zusammenfassungen an denselben Peer
b64 = lambda b: base64.b64encode(b).decode()
unb64 = base64.b64decode


def clean(s, limit):
    """Keine Steuerzeichen aus dem Netz ins Terminal lassen."""
    return "".join(c for c in str(s)[:limit] if c.isprintable())


def fingerprint(verify_key: bytes):
    h = hashlib.sha256(verify_key).hexdigest()[:32]
    return " ".join(h[i:i + 4] for i in range(0, 32, 4))


def _sniff(data):
    """Bildtyp aus den Magic Bytes -> (Familie, MIME) oder None."""
    if data[:3] == b"\xff\xd8\xff":
        return "jpeg", MIME["jpeg"]
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png", MIME["png"]
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif", MIME["gif"]
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp", MIME["webp"]
    return None


def _safe_name(name):
    """Nur der Basisname, nur harmlose Zeichen, keine fuehrenden Punkte, max. 60 Zeichen."""
    base = re.split(r"[\\/]", str(name))[-1]
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".")[:60]
    return base or "image"


def _open_pipe_listener(name):
    """multiprocessing-PipeListener, aber mit eigener ACL statt Standard-ACL (nur Windows)."""
    import ctypes
    from ctypes import wintypes
    from multiprocessing.connection import PipeListener

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)

    class SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                    ("bInheritHandle", wintypes.BOOL)]

    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    kernel.CreateNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                        wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                        ctypes.POINTER(SECURITY_ATTRIBUTES)]
    kernel.CreateNamedPipeW.restype = ctypes.c_void_p
    kernel.LocalFree.argtypes = [ctypes.c_void_p]

    PIPE_ACCESS_DUPLEX, FILE_FLAG_OVERLAPPED, FILE_FLAG_FIRST_PIPE_INSTANCE = 0x3, 0x40000000, 0x00080000
    PIPE_MODE = 0x4 | 0x2 | 0x0                              # TYPE_MESSAGE | READMODE_MESSAGE | WAIT
    INVALID = ctypes.c_void_p(-1).value

    class OpenPipeListener(PipeListener):
        def _new_handle(self, first=False):                  # wie CPython, nur mit eigenem Descriptor
            sd = ctypes.c_void_p()
            if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(PIPE_SDDL, 1, ctypes.byref(sd), None):
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), sd, False)
                flags = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (FILE_FLAG_FIRST_PIPE_INSTANCE if first else 0)
                h = kernel.CreateNamedPipeW(self._address, flags, PIPE_MODE, 255, 8192, 8192, 0, ctypes.byref(sa))
                if h in (None, INVALID):
                    raise ctypes.WinError(ctypes.get_last_error())
                return h
            finally:
                kernel.LocalFree(sd)

    return OpenPipeListener(name)



def addr_label(host):
    """Peer-Adresse (Hostname/IP) fuer die Anzeige."""
    return f"{host} (pipe)"


class Whisper:
    def __init__(self, name, folder, host=None):
        folder.mkdir(parents=True, exist_ok=True)
        keyfile = folder / "identity.key"
        if not keyfile.exists():
            keyfile.write_bytes(bytes(SigningKey.generate()))
            keyfile.chmod(0o600)
        self.identity = SigningKey(keyfile.read_bytes())   # dauerhafte Identitaet
        self.session = PrivateKey.generate()               # neu bei jedem Start
        self.started = time.time()
        self.name = clean(name, 32).replace(" ", "_")
        self.me = bytes(self.identity.verify_key).hex()
        self.host = host or socket.gethostname()           # so erreichen uns die Peers
        self.trustfile = folder / "verified.json"
        self.verified = set(json.loads(self.trustfile.read_text())) if self.trustfile.exists() else set()
        self.groupfile = folder / "groups.json"
        self.groups = json.loads(self.groupfile.read_text()) if self.groupfile.exists() else {}
        self.peers = {}
        self.counter = 0
        self.lock = threading.Lock()
        self.sendlocks = {}                                 # pro Peer: Zaehler + Senden am Stueck
        for old in Path(tempfile.gettempdir()).glob("lanwhisper-*"):   # Reste abgestuerzter Laeufe
            try:
                if time.time() - old.stat().st_mtime > 86400:
                    shutil.rmtree(old, ignore_errors=True)
            except OSError:
                pass
        self.imgdir = tempfile.mkdtemp(prefix="lanwhisper-")  # empfangene Bilder, wird bei close() geloescht
        self.transfers = {}                                 # (pid, transfer_id) -> Teil-Uebertragung
        self.tlock = threading.Lock()
        self.imgcount = 0
        self.folder = folder
        self.log_max = LOG_MAX                              # Tests senken das
        self.glog = {}                                      # gid -> {(author_hex, seq): rec}
        self.lastseq = {}                                   # gid -> letzte eigene Sequenznummer
        self.llock = threading.RLock()                      # schuetzt glog/lastseq (nie self.lock darunter nehmen)
        self.gs_sent = {}                                   # (pid, gid) -> Zeitpunkt der letzten Zusammenfassung
        self.gs_seen = {}                                   # (pid, gid) -> Hash der zuletzt gehoerten Liste
        self.known = {}                                     # pid -> {"name", "host"} (Peers aus gemeinsamen Gruppen)
        self._box = SecretBox(hashlib.sha256(b"lanwhisper-log-v1" + bytes(self.identity)).digest())
        self._last_save, self._timer, self._closed = 0.0, None, False
        atexit.register(self.close)
        self._load_log()
        self._load_known()

    def close(self):
        try:
            self.flush_log()
        except Exception:
            pass
        with self.llock:
            self._closed, t = True, self._timer
        if t:
            t.cancel()
        shutil.rmtree(self.imgdir, ignore_errors=True)

    # ---- Gruppen-Log: signiert, verschluesselt gespeichert --------------

    def _parse_msg(self, item):
        """Gespeicherte/empfangene Nachricht parsen und Signatur pruefen (ohne Gruppenmitgliedschaft). None bei Fehler."""
        try:
            if not (isinstance(item, dict) and isinstance(item.get("d"), str) and isinstance(item.get("sig"), str)):
                return None
            raw = unb64(item["d"])
            body = json.loads(raw)
            g, a, s, ts, name, text = (body[k] for k in ("gid", "a", "s", "ts", "name", "text"))
            if not (isinstance(g, str) and isinstance(a, str) and re.fullmatch(r"[0-9a-f]{64}", a)):
                return None
            VerifyKey(bytes.fromhex(a)).verify(raw, unb64(item["sig"]))
            isint = lambda x: isinstance(x, int) and not isinstance(x, bool)
            isnum = lambda x: isinstance(x, (int, float)) and not isinstance(x, bool)
            now = time.time()
            if not (isint(s) and s >= 1 and isnum(ts) and now - LOG_DAYS * 86400 <= ts <= now + SKEW):
                return None
            if not (isinstance(name, str) and isinstance(text, str) and len(text) <= 2000 and len(name) <= 64):
                return None
            return {"d": item["d"], "sig": item["sig"], "g": g, "a": a, "s": s, "ts": ts,
                    "name": clean(name, 64), "text": clean(text, 2000)}
        except Exception:
            return None

    def _check_msg(self, item, gid=None):
        """Wie _parse_msg, zusaetzlich: bekannte Gruppe (== gid, falls angegeben) und Autor ist Mitglied."""
        rec = self._parse_msg(item)
        if rec is None or rec["g"] not in self.groups or (gid is not None and rec["g"] != gid):
            return None
        if rec["a"] not in self.groups[rec["g"]]["members"]:
            return None
        return rec

    def _make_msg(self, gid, text, ts=None):
        """Eigene Nachricht signieren. Landet noch nicht im Log."""
        with self.llock:
            seq = max(self.lastseq.get(gid, 0) + 1, int(time.time() * 1000))
            self.lastseq[gid] = seq
        ts = time.time() if ts is None else ts
        raw = json.dumps({"gid": gid, "a": self.me, "s": seq, "ts": ts, "name": self.name,
                          "text": text[:2000]}).encode()
        sig = self.identity.sign(raw).signature
        return {"d": b64(raw), "sig": b64(sig), "g": gid, "a": self.me, "s": seq, "ts": ts,
                "name": self.name, "text": clean(text[:2000], 2000)}

    def _floor(self, gid):
        """Aelteste Zeit, ab der ich Nachrichten halte (Log voll: aelteste gespeicherte, sonst LOG_DAYS)."""
        recs = self.glog.get(gid, {})
        if recs and len(recs) >= self.log_max:
            return min(r["ts"] for r in recs.values())
        return time.time() - LOG_DAYS * 86400

    def _log_insert(self, gid, rec):
        """Nachricht ins Log. True, wenn sie neu gespeichert wurde (und nicht gleich wieder verdraengt)."""
        with self.llock:
            recs = self.glog.setdefault(gid, {})
            key = (rec["a"], rec["s"])
            if key in recs or rec["ts"] < self._floor(gid):
                return False
            recs[key] = rec
            if len(recs) > self.log_max:
                for k in sorted(recs, key=lambda k: (recs[k]["ts"], k[0], k[1]))[:len(recs) - self.log_max]:
                    del recs[k]
            self._save_log()
            return key in recs

    def group_history(self, gid):
        with self.llock:
            recs = [dict(r) for r in self.glog.get(gid, {}).values()]
        return sorted(recs, key=lambda r: (r["ts"], r["a"], r["s"]))

    def _load_log(self):
        """Verschluesseltes Log laden. Jeder Fehler (fehlend, kaputt, fremder Schluessel) -> leeres Log."""
        try:
            data = json.loads(self._box.decrypt((self.folder / "glog.bin").read_bytes()))
            logs, last = data["log"], data["last"]
            if not (isinstance(logs, dict) and isinstance(last, dict)):
                return
        except Exception:
            return
        with self.llock:
            for gid, items in logs.items():
                for item in items if isinstance(items, list) else []:
                    rec = self._parse_msg(item)
                    if rec and rec["g"] == gid:
                        self.glog.setdefault(gid, {})[(rec["a"], rec["s"])] = rec
                        if rec["a"] == self.me:
                            self.lastseq[gid] = max(self.lastseq.get(gid, 0), rec["s"])
            for gid, s in last.items():
                if isinstance(s, int) and not isinstance(s, bool):
                    self.lastseq[gid] = max(self.lastseq.get(gid, 0), s)

    def _write_log(self):
        with self.llock:
            data = {"log": {gid: [{"d": r["d"], "sig": r["sig"]} for r in recs.values()]
                            for gid, recs in self.glog.items()},
                    "last": dict(self.lastseq)}
            self._last_save = time.time()
            blob = self._box.encrypt(json.dumps(data).encode())
        try:
            fd, tmp = tempfile.mkstemp(dir=self.folder, prefix="glog-", suffix=".tmp")
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(blob)
                try:
                    os.chmod(tmp, 0o600)
                except OSError:
                    pass
                os.replace(tmp, self.folder / "glog.bin")
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        except OSError as e:
            self.on_error(f"Gruppen-Log konnte nicht gespeichert werden: {e}")

    def _save_log(self):
        """Gedrosselt schreiben (hoechstens einmal pro Sekunde); sonst genau ein Timer. Unter llock aufrufen."""
        if self._closed:
            return
        wait = self._last_save + 1.0 - time.time()
        if wait <= 0:
            self._write_log()
        elif self._timer is None:
            self._timer = threading.Timer(wait, self._timer_fire)
            self._timer.daemon = True
            self._timer.start()

    def _timer_fire(self):
        with self.llock:
            self._timer = None
            closed = self._closed
        if not closed:
            self._write_log()

    def flush_log(self):
        self._write_log()

    def _load_known(self):
        """known.json laden; ungueltige Eintraege verwerfen."""
        try:
            data = json.loads((self.folder / "known.json").read_text())
        except Exception:
            return
        if not isinstance(data, dict):
            return
        for pid, e in data.items():
            if (isinstance(pid, str) and re.fullmatch(r"[0-9a-f]{64}", pid) and isinstance(e, dict)
                    and isinstance(e.get("name"), str) and isinstance(e.get("host"), str)
                    and HOST_RE.fullmatch(e["host"])):
                self.known[pid] = {"name": e["name"], "host": e["host"]}

    def known_hosts(self):
        with self.llock:
            return {e["host"] for e in self.known.values()}

    def _remember(self, pid):
        """Peer merken, wenn er mit mir eine Gruppe teilt (fuer spaeteres Wiederfinden per Host)."""
        p = self.peers.get(pid)
        if not p or not any(pid in g["members"] for g in list(self.groups.values())):
            return
        entry = {"name": p["name"], "host": p["addr"]}
        with self.llock:
            if self.known.get(pid) == entry:
                return
            self.known[pid] = entry
            try:
                (self.folder / "known.json").write_text(json.dumps(self.known))
            except OSError as e:
                self.on_error(f"known.json konnte nicht gespeichert werden: {e}")

    def _remember_members(self, gid):
        for pid in list(self.groups[gid]["members"]):
            self._remember(pid)

    # ---- Transport: auf Draht bringen / entgegennehmen -------------------

    def _wire(self, pkt, host):
        self._pipe_send(host, json.dumps(pkt).encode())

    def _pipe_send(self, host, data):
        """Kurzlebige Verbindung zu \\\\host\\pipe\\lanwhisper, eine Verbindung pro Nachricht."""
        if sys.platform != "win32":
            raise OSError("Named Pipes nur unter Windows")
        from multiprocessing.connection import Client
        local = (host.lower() in ("localhost", "127.0.0.1", self.host.lower()))
        addr = PIPE_NAME if local else fr"\\{host}\pipe\lanwhisper"
        try:
            with Client(addr, family="AF_PIPE", authkey=None) as c:
                c.send_bytes(data)
        except OSError as e:
            hint = {5: "no permission on the pipe - is the peer running the current version, "
                       "and can you open \\\\HOST\\IPC$ with your login?",
                    2: "pipe not found - is LAN-Whisper running on the peer?",
                    53: "host not reachable via SMB (name or firewall)",
                    1326: "SMB login rejected by the peer"}.get(getattr(e, "winerror", None))
            raise OSError(f"{e} - {hint}" if hint else str(e)) from e

    def listen_pipe(self):
        if sys.platform != "win32":
            return                                          # Prototyp: Pipes nur unter Windows
        last = None
        while True:
            try:
                listener = _open_pipe_listener(PIPE_NAME)
                last = None
                while True:
                    conn = listener.accept()
                    threading.Thread(target=self._handle_pipe, args=(conn,), daemon=True).start()
            except OSError as e:
                msg = f"Pipe-Server fehlgeschlagen: {e}"
                if getattr(e, "winerror", None) == 5:       # FIRST_PIPE_INSTANCE: der Name ist schon vergeben
                    msg += (" - another LAN-Whisper is probably already running on this computer (other window, "
                            "other user account) and owns the pipe. Only one instance per computer can receive; "
                            "close the other one.")
                if msg != last:                              # nicht alle 5 s dieselbe Meldung zeigen
                    self.on_error(msg)
                    last = msg
                time.sleep(5)

    def _handle_pipe(self, conn):
        try:
            self._handle_raw(conn.recv_bytes(MAX_WIRE))
        except Exception:
            pass                                             # zu grosse Nachricht
        finally:
            conn.close()

    def _handle_raw(self, data: bytes):
        """Eine rohe Nachricht verarbeiten. Kaputte oder fremde Daten werfen nie eine Exception."""
        try:
            p = json.loads(data)
            if p["type"] == "hello":
                self.on_hello(p)
            elif p["type"] == "msg":
                self.on_msg(p)
        except Exception:
            pass

    # ---- Protokoll (unabhaengig vom Transport) ----------------------------

    def hello(self, host, ask=False):
        body = json.dumps({"v": 1, "name": self.name, "t": self.started, "ask": ask,
                           "host": self.host,
                           "eph": b64(bytes(self.session.public_key))}).encode()
        sig = self.identity.sign(body).signature
        pkt = {"type": "hello", "id": self.me, "body": b64(body), "sig": b64(sig)}
        self._wire(pkt, host)

    def on_hello(self, p):
        pid = p["id"]
        if pid == self.me:
            return
        body = unb64(p["body"])
        VerifyKey(bytes.fromhex(pid)).verify(body, unb64(p["sig"]))
        info = json.loads(body)
        host = info.get("host")
        if not (isinstance(host, str) and HOST_RE.fullmatch(host)):
            return                                          # ungueltiger Host: Hello verwerfen
        with self.lock:
            old = self.peers.get(pid)
            if old and info["t"] < old["t"]:
                return                                      # alte Ankuendigung (Replay)
            new = not old or info["t"] > old["t"]
            reappeared = new or bool(old and old.get("down"))   # wieder erreichbar -> Gruppen-Sync anstossen
            self.peers[pid] = {
                "name": clean(info["name"], 32), "t": info["t"], "addr": host,
                "box": Box(self.session, PublicKey(unb64(info["eph"]))),
                "seen": set() if new else old["seen"], "max": 0 if new else old["max"],
                "ts": time.time()}
        if new:
            self.on_peer(pid)
        if new or info.get("ask"):
            self.hello(host)                                # direkt antworten
        if new:
            self.reinvite(pid)                              # Gruppen nachreichen (Einladung evtl. verloren)
        self._remember(pid)
        if reappeared:
            try:
                self.sync_peer(pid)                         # was er verpasst hat / was ich verpasst habe
            except OSError:
                pass

    def on_peer(self, pid):
        print(f"* {self.label(pid)} ist online")

    def on_text(self, pid, text):
        print(f"[{self.label(pid)}] {text}")

    def on_group(self, gid):
        print(f"* Gruppe {self.groups[gid]['name']}")

    def on_group_message(self, gid, author, name, seq, ts, text, live):
        print(f"[{self.groups[gid]['name']}] {name}: {text}" + ("" if live else "  (synced)"))

    def on_group_synced(self, gid, n):
        print(f"* {self.groups[gid]['name']}: {n} message(s) synced")

    def on_image(self, pid, name, path):
        print(f"[{self.label(pid)}] Bild {name} -> {path}")

    def on_group_image(self, pid, gid, name, path):
        print(f"[{self.groups[gid]['name']}] {self.peers[pid]['name']}: Bild {name} -> {path}")

    def on_error(self, text):
        print(f"! {text}")

    def on_msg(self, p):
        pid = p["id"]
        with self.lock:
            peer = self.peers.get(pid)
            if not peer:
                return
            data = json.loads(peer["box"].decrypt(unb64(p["data"])))
            n = data["n"]
            if not isinstance(n, int) or data["from"] != pid or data["to"] != self.me:
                return                                      # gespiegelt oder fremd
            if n in peer["seen"] or n <= peer["max"] - WINDOW:
                return                                      # wiederholt oder viel zu alt
            peer["seen"].add(n)
            peer["max"] = max(peer["max"], n)
            peer["seen"] = {x for x in peer["seen"] if x > peer["max"] - WINDOW}
        if "ft" in data:                                    # Bild-Stueck
            self._on_chunk(pid, data.get("g"), data["ft"])
        elif "grp" in data:                                 # Gruppenbeschreibung (Einladung/Nachreichen)
            gid = self._accept_group(data["grp"]["d"], data["grp"]["sig"])
            if gid:
                self.on_group(gid)
                self.sync_peer(pid)                         # Gruppe ist neu: sofort nachsehen, was er hat
        elif "need" in data:                                # jemand kennt die Gruppe noch nicht
            g = self.groups.get(data["need"])
            if g and pid in g["members"]:
                self._send(pid, {"grp": {"d": g["blob"], "sig": g["sig"]}})
        elif "gm" in data:                                  # Live-Nachricht einer Gruppe
            self._on_live(pid, data["gm"])
        elif "gs" in data:                                  # Zusammenfassung: was hast du?
            if isinstance(data["gs"], dict):
                self._on_summary(pid, data["gs"])
        elif "gb" in data:                                  # Nachrichten zum Nachholen
            if isinstance(data["gb"], dict):
                self._on_batch(pid, data["gb"])
        elif "g" in data:
            pass                                            # altes Gruppenformat: ignorieren
        else:
            self.on_text(pid, clean(data["text"], 2000))

    def label(self, pid):
        mark = "OK" if pid in self.verified else "?"
        return f"{self.peers[pid]['name']}#{pid[:4]} {mark}"

    def find(self, who):
        hits = [i for i, p in list(self.peers.items())
                if who in (p["name"], f"{p['name']}#{i[:4]}")]
        if len(hits) == 1:
            return hits[0]
        print("! Unbekannt" if not hits else "! Mehrdeutig, nimm name#abcd (siehe /list)")

    def _send(self, pid, body):
        """Einen Body fuer genau einen Peer verschluesseln und senden."""
        if time.time() - self.peers[pid].get("down", 0) < DOWN_TTL:
            # Ein schlafender Rechner laesst jeden Verbindungsversuch ~20 s haengen und wuerde die ganze Sendeschlange blockieren.
            raise OSError("peer is offline (last send failed); it is retried when it reappears")
        with self.sendlocks.setdefault(pid, threading.Lock()):   # Zaehler pro Peer streng aufsteigend
            with self.lock:
                self.counter += 1
                n = self.counter
            peer = self.peers[pid]
            plain = json.dumps({"from": self.me, "to": pid, "n": n, **body})
            data = peer["box"].encrypt(plain.encode())
            try:
                self._wire({"type": "msg", "id": self.me, "data": b64(data)}, peer["addr"])
            except OSError:
                peer["down"] = time.time()                  # on_hello legt einen frischen Eintrag an und loescht das wieder
                raise

    def send(self, pid, text):
        self._send(pid, {"text": text[:2000]})

    # ---- Bilder -----------------------------------------------------------

    def _read_image(self, path):
        """Datei lesen und pruefen -> (sicherer Name, MIME, Bytes). ValueError bei ungueltigen Bildern."""
        path = path.strip()
        if len(path) >= 2 and path[0] == path[-1] and path[0] in "'\"":
            path = path[1:-1]                               # Windows Terminal setzt beim Ziehen Anfuehrungszeichen
        p = Path(path.strip())
        with open(p, "rb") as f:
            data = f.read(MAX_IMAGE + 1)
        if not data:
            raise ValueError("empty file")
        if len(data) > MAX_IMAGE:
            raise ValueError(f"image is larger than {MAX_IMAGE // (1024 * 1024)} MB")
        sniffed = _sniff(data)
        if not sniffed:
            raise ValueError("not a supported image (JPEG, PNG, GIF, WebP)")
        if p.suffix.lower() not in EXTS[sniffed[0]]:
            raise ValueError(f"file extension does not match the image type ({sniffed[0]})")
        return _safe_name(p.name), sniffed[1], data

    def _send_chunks(self, pid, name, mime, data, gid=None):
        tid, sha = os.urandom(8).hex(), hashlib.sha256(data).hexdigest()
        n = -(-len(data) // CHUNK)
        for i in range(n):
            ft = {"id": tid, "i": i, "n": n, "name": name, "mime": mime, "size": len(data), "sha": sha,
                  "d": b64(data[i * CHUNK:(i + 1) * CHUNK])}
            self._send(pid, {"ft": ft, **({"g": gid} if gid else {})})

    def send_image(self, pid, path):
        name, mime, data = self._read_image(path)
        self._send_chunks(pid, name, mime, data)

    def _on_chunk(self, pid, gid, ft):
        """Ein Bild-Stueck pruefen und einsortieren. Ist das Bild vollstaendig: pruefen, speichern, melden."""
        if gid is not None and not (isinstance(gid, str) and gid in self.groups
                                    and pid in self.groups[gid]["members"]):
            return
        isint = lambda x: isinstance(x, int) and not isinstance(x, bool)
        try:
            tid, i, n, size, name, sha, d = (ft[k] for k in ("id", "i", "n", "size", "name", "sha", "d"))
            if not (isinstance(tid, str) and re.fullmatch(r"[0-9a-f]{16}", tid)
                    and all(isint(x) for x in (i, n, size)) and 1 <= size <= MAX_IMAGE
                    and n == -(-size // CHUNK) and 0 <= i < n
                    and isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha)
                    and isinstance(name, str) and isinstance(d, str)):
                return
            chunk = unb64(d)
        except (KeyError, TypeError, ValueError):
            return
        if len(chunk) != (CHUNK if i < n - 1 else size - (n - 1) * CHUNK):
            return
        key, now = (pid, tid), time.time()
        with self.tlock:
            for k in [k for k, t in self.transfers.items() if now - t["t"] > TRANSFER_TTL]:
                del self.transfers[k]
            t = self.transfers.get(key)
            if t is None:
                if sum(1 for k in self.transfers if k[0] == pid) >= MAX_TRANSFERS:
                    return
                t = self.transfers[key] = {"t": now, "gid": gid, "n": n, "size": size, "sha": sha,
                                           "name": _safe_name(name), "chunks": {}}
            elif (t["gid"], t["n"], t["size"], t["sha"]) != (gid, n, size, sha):
                return
            t["chunks"].setdefault(i, chunk)                # doppelte Stuecke ignorieren
            if len(t["chunks"]) < n:
                return
            del self.transfers[key]
            data, name = b"".join(t["chunks"][k] for k in range(n)), t["name"]
            self.imgcount += 1
            count = self.imgcount
        sniffed = _sniff(data)
        if not sniffed or len(data) != size or hashlib.sha256(data).hexdigest() != sha:
            return
        family = sniffed[0]
        base = name if os.path.splitext(name)[1].lower() in EXTS[family] else name + EXTS[family][0]
        path = os.path.join(self.imgdir, f"{int(time.time())}-{count}-{base}")
        try:
            with open(path, "wb") as f:
                f.write(data)
        except OSError as e:
            self.on_error(f"Bild konnte nicht gespeichert werden: {e}")
            return
        if gid is None:
            self.on_image(pid, base, path)
        else:
            self.on_group_image(pid, gid, base, path)

    # ---- Gruppen ----------------------------------------------------------

    def _accept_group(self, blob, sig):
        """Signierte Gruppenbeschreibung pruefen und speichern. Gibt die ID zurueck, wenn neu/aktualisiert."""
        raw = unb64(blob)
        d = json.loads(raw)
        gid, owner, members = d["id"], d["owner"], d["members"]
        VerifyKey(bytes.fromhex(owner)).verify(raw, unb64(sig))       # muss vom Ersteller stammen
        isid = lambda x, n: isinstance(x, str) and re.fullmatch(r"[0-9a-f]{%d}" % n, x)
        if not (isid(gid, 32) and isid(owner, 64) and isinstance(members, list) and 2 <= len(members) <= 50
                and all(isid(m, 64) for m in members) and owner in members and self.me in members
                and isinstance(d["v"], int)):
            return None
        old = self.groups.get(gid)
        if old and (old["owner"] != owner or old["v"] >= d["v"]):
            return None                                     # fremder Ersteller oder nicht neuer
        self.groups[gid] = {"name": clean(d["name"], 32) or "group", "owner": owner,
                            "members": sorted(set(members)), "v": d["v"], "blob": blob, "sig": sig}
        self.groupfile.write_text(json.dumps(self.groups))
        self._remember_members(gid)
        return gid

    def new_group(self, name, members):
        """Gruppe anlegen (nur lokal, schnell). Danach invite_group() aufrufen."""
        members = sorted({self.me, *members})
        if not 2 <= len(members) <= 50:
            raise ValueError("a group needs 2-50 members")
        gid = os.urandom(16).hex()
        raw = json.dumps({"id": gid, "name": clean(name, 32), "owner": self.me, "members": members, "v": 1}).encode()
        sig = self.identity.sign(raw).signature
        self._accept_group(b64(raw), b64(sig))
        self._remember_members(gid)
        return gid

    # ---- Gruppen-Sync: Live-Nachrichten, Zusammenfassung, Nachholen --------

    def _on_live(self, pid, item):
        """Live-Nachricht: nur vom Autor selbst akzeptiert (wie bisher beim Direktweg)."""
        rec = self._parse_msg(item)
        if rec is None:
            return
        gid = rec["g"]
        if gid not in self.groups:
            self._send(pid, {"need": gid})                  # Gruppe unbekannt: Einladung nachfordern
            return
        rec = self._check_msg(item, gid)
        if rec is None or rec["a"] != pid or pid not in self.groups[gid]["members"]:
            return
        if self._log_insert(gid, rec):
            self.on_group_message(gid, rec["a"], rec["name"], rec["s"], rec["ts"], rec["text"], True)

    def _send_summary(self, pid, gid):
        with self.llock:
            have = {}
            for a, s in self.glog.get(gid, {}):
                have.setdefault(a, []).append(s)
            floor = self._floor(gid)
        self.gs_sent[(pid, gid)] = time.time()
        self._send(pid, {"gs": {"gid": gid, "have": have, "floor": floor}})

    def _on_summary(self, pid, gs):
        """Peer schickt seine Liste. Ich schicke ihm, was er nicht hat (neueste zuerst, in Batches)."""
        gid, have, floor = gs.get("gid"), gs.get("have"), gs.get("floor")
        if not (isinstance(gid, str) and gid in self.groups and pid in self.groups[gid]["members"]
                and self.me in self.groups[gid]["members"]):
            return
        isint = lambda x: isinstance(x, int) and not isinstance(x, bool)
        if not (isinstance(have, dict) and isinstance(floor, (int, float)) and not isinstance(floor, bool)):
            return
        seen, total = {}, 0
        for a, seqs in have.items():
            if not (isinstance(a, str) and re.fullmatch(r"[0-9a-f]{64}", a) and isinstance(seqs, list)
                    and all(isint(s) for s in seqs)):
                return
            total += len(seqs)
            if total > 5000:
                return
            seen[a] = set(seqs)
        # Hat sich seine Liste seit der letzten Zusammenfassung geaendert? Dann antworte ich (sonst bliebe
        # eine Nachholrunde nach dem Auftauchen aus, weil der Cooldown durch das Gruppen-Handshake belegt ist).
        digest = hashlib.sha256(json.dumps({a: sorted(v) for a, v in seen.items()}, sort_keys=True).encode()).hexdigest()
        changed = self.gs_seen.get((pid, gid)) != digest
        self.gs_seen[(pid, gid)] = digest
        with self.llock:
            recs = [r for r in self.glog.get(gid, {}).values()
                    if r["ts"] >= floor and r["s"] not in seen.get(r["a"], ())]
        recs.sort(key=lambda r: (r["ts"], r["a"], r["s"]), reverse=True)
        out, size = [], 0
        for r in recs:
            cost = len(unb64(r["d"])) + 64
            if size + cost > BATCH_BYTES or len(out) >= BATCH_MAX:
                break
            out.append(r)
            size += cost
        if out:
            self._send(pid, {"gb": {"gid": gid, "msgs": [{"d": r["d"], "sig": r["sig"]} for r in out],
                                    "more": len(recs) > len(out)}})
        if changed or time.time() - self.gs_sent.get((pid, gid), 0) > SYNC_COOLDOWN:   # Gegenseitigkeit, aber ohne Schleife
            try:
                self._send_summary(pid, gid)
            except OSError:
                pass

    def _on_batch(self, pid, gb):
        """Nachgeholte Nachrichten pruefen und einsortieren. Relais sind erlaubt (Autor != Absender)."""
        gid, msgs, more = gb.get("gid"), gb.get("msgs"), gb.get("more")
        if not (isinstance(gid, str) and gid in self.groups and pid in self.groups[gid]["members"]
                and isinstance(msgs, list) and len(msgs) <= 2 * BATCH_MAX and all(isinstance(m, dict) for m in msgs)):
            return
        new = []
        for item in msgs:
            rec = self._check_msg(item, gid)
            if rec and self._log_insert(gid, rec):
                new.append(rec)
        if not new:
            return
        for r in sorted(new, key=lambda r: (r["ts"], r["a"], r["s"])):
            self.on_group_message(gid, r["a"], r["name"], r["s"], r["ts"], r["text"], False)
        self.on_group_synced(gid, len(new))
        if more is True:
            try:
                self._send_summary(pid, gid)                # weitere Runde anfordern
            except OSError:
                pass

    def sync_peer(self, pid):
        """Zusammenfassung an einen Peer fuer jede gemeinsame Gruppe. Peers, an die ein Senden fehlschlug, werden
        im Hintergrund nicht versucht (jeder Versuch haengt ~20 s im SMB-Timeout); ihr naechstes Hello holt sie zurueck."""
        if self.peers.get(pid, {}).get("down"):
            return
        for gid, g in list(self.groups.items()):
            if pid in g["members"] and self.me in g["members"]:
                try:
                    self._send_summary(pid, gid)
                except (OSError, KeyError):
                    pass

    def sync_all(self):
        for pid in list(self.peers):
            try:
                self.sync_peer(pid)
            except Exception:
                pass

    def invite_group(self, gid):
        """Beschreibung an alle bekannten Mitglieder schicken (kann bei Pipes dauern, im Thread aufrufen)."""
        g = self.groups[gid]
        for pid in g["members"]:
            if pid != self.me and pid in self.peers:
                try:
                    self._send(pid, {"grp": {"d": g["blob"], "sig": g["sig"]}})
                except OSError as e:
                    self.on_error(f"Einladung an {pid[:4]}: {e}")

    def reinvite(self, pid):
        """Ein Peer taucht (wieder) auf: eigene Gruppen mit ihm erneut zustellen."""
        for gid, g in list(self.groups.items()):
            if g["owner"] == self.me and pid in g["members"]:
                try:
                    self._send(pid, {"grp": {"d": g["blob"], "sig": g["sig"]}})
                except OSError:
                    pass                                    # kommt beim naechsten Auftauchen wieder

    def _fanout(self, gid, send):
        """send(pid) an alle Mitglieder ausser mir. Gibt die IDs zurueck, die nicht erreicht wurden."""
        missed = []
        for pid in self.groups[gid]["members"]:
            if pid == self.me:
                continue
            try:
                if pid not in self.peers:
                    raise OSError("offline")
                send(pid)
            except OSError:
                missed.append(pid)
        return missed

    def send_group(self, gid, text):
        """Signieren, ins Log, lokal anzeigen, dann Fan-out. Gibt die IDs zurueck, die nicht erreicht wurden."""
        self.groups[gid]                                    # KeyError bei unbekannter Gruppe
        rec = self._make_msg(gid, text)
        self._log_insert(gid, rec)                          # auch wenn niemand erreichbar ist: Absender-Queue
        self.on_group_message(gid, self.me, rec["name"], rec["s"], rec["ts"], rec["text"], True)
        return self._fanout(gid, lambda pid: self._send(pid, {"gm": {"d": rec["d"], "sig": rec["sig"]}}))

    def send_group_image(self, gid, path):
        """Bild an alle Mitglieder. Gibt die IDs zurueck, die nicht erreicht wurden."""
        name, mime, data = self._read_image(path)
        return self._fanout(gid, lambda pid: self._send_chunks(pid, name, mime, data, gid=gid))

    def command(self, line):
        cmd, _, rest = line.partition(" ")
        if cmd == "/list":
            for pid, p in list(self.peers.items()):
                age = int(time.time() - p["ts"])
                print(f"  {self.label(pid)}  {addr_label(p['addr'])}  zuletzt vor {age}s")
        elif cmd == "/add":
            host = rest.strip()
            if not host:
                print("! Aufruf: /add HOST")
                return
            try:
                self.hello(host, ask=True)
            except OSError as e:
                print(f"! {e}")
        elif cmd == "/w":
            who, _, text = rest.partition(" ")
            pid = self.find(who)
            if pid and text:
                self.send(pid, text)
        elif cmd == "/img":
            who, _, path = rest.partition(" ")
            pid = self.find(who)
            if pid and path:
                try:
                    self.send_image(pid, path)
                except (OSError, ValueError) as e:
                    print(f"! {e}")
        elif cmd in ("/fp", "/verify"):
            if not rest:
                print(f"  Dein Fingerprint:  {fingerprint(bytes.fromhex(self.me))}")
                return
            pid = self.find(rest)
            if not pid:
                return
            print(f"  Fingerprint von {rest}:  {fingerprint(bytes.fromhex(pid))}")
            if cmd == "/verify" and input("  Stimmt er ueberein? (j/n) ").lower() == "j":
                self.verified.add(pid)
                self.trustfile.write_text(json.dumps(sorted(self.verified)))
        else:
            print("Befehle: /list  /add HOST  /w NAME TEXT  /img NAME PFAD  /fp [NAME]  /verify NAME  /quit")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("name", nargs="?", help="Anzeigename (Standard: Hostname dieses Rechners)")
    ap.add_argument("--version", action="version", version=f"LAN-Whisper {version()}")
    ap.add_argument("--host", help="eigener Hostname/IP, unter dem die Peers dich erreichen (Standard: Hostname)")
    ap.add_argument("--dir", default=str(Path.home() / ".lanwhisper"))
    a = ap.parse_args()
    w = Whisper(a.name or socket.gethostname(), Path(a.dir), a.host)
    threading.Thread(target=w.listen_pipe, daemon=True).start()
    w.command("/help")
    w.command("/fp")
    try:
        while (line := input().strip()) != "/quit":
            if line:
                w.command(line)
    except (EOFError, KeyboardInterrupt):
        pass


if __name__ == "__main__":
    main()
