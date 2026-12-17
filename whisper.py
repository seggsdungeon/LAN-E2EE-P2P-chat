#!/usr/bin/env python3
"""LAN-Whisper: E2E-verschluesselter Direktchat und Gruppen (Prototyp, Windows + Linux).

Zwei Transportwege, beide hinter derselben Verschluesselung:
  - udp:  gleiches Subnetz, Auto-Discovery per Multicast
  - pipe: SMB Named Pipes, Windows-zu-Windows, auch ueber VLAN-Grenzen
          (dort, wo nur SMB/RDP/PING zwischen VLANs freigegeben sind)

Gruppen: kein Gruppenschluessel. Der Absender verschluesselt jede Nachricht einzeln fuer jedes
Mitglied (Fan-out) und nutzt dafuer den Transport, den er zu diesem Mitglied ohnehin hat.
Die Gruppenbeschreibung (ID, Name, Mitglieder) ist vom Ersteller signiert.
"""
import argparse, base64, hashlib, json, os, re, socket, struct, sys, threading, time
from pathlib import Path

from nacl.public import Box, PrivateKey, PublicKey
from nacl.signing import SigningKey, VerifyKey

GROUP, PORT = "239.255.77.77", 47777
PIPE_NAME = r"\\.\pipe\lanwhisper"
# Standard-ACL einer Named Pipe: Everyone nur LESEN -> entfernte Nutzer bekommen beim
# Schreiben "WinError 5 Access is denied". Hier: angemeldete Nutzer (AU) duerfen lesen/schreiben,
# SYSTEM (SY) und Administratoren (BA) alles. Anonyme Zugriffe (Null-Session) bleiben draussen.
PIPE_SDDL = "D:(A;;GRGW;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)"
b64 = lambda b: base64.b64encode(b).decode()
unb64 = base64.b64decode


def clean(s, limit):
    """Keine Steuerzeichen aus dem Netz ins Terminal lassen."""
    return "".join(c for c in str(s)[:limit] if c.isprintable())


def fingerprint(verify_key: bytes):
    h = hashlib.sha256(verify_key).hexdigest()[:32]
    return " ".join(h[i:i + 4] for i in range(0, 32, 4))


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


def addr_label(addr):
    """('udp', (ip,port)) / ('pipe', host) -> fuer Anzeige."""
    kind, val = addr
    return val[0] if kind == "udp" else f"{val} (pipe)"


class Whisper:
    def __init__(self, name, folder, ip, port=47778):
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
        self.trustfile = folder / "verified.json"
        self.verified = set(json.loads(self.trustfile.read_text())) if self.trustfile.exists() else set()
        self.groupfile = folder / "groups.json"
        self.groups = json.loads(self.groupfile.read_text()) if self.groupfile.exists() else {}
        self.peers = {}
        self.counter = 0
        self.lock = threading.Lock()
        self.sendlocks = {}                                 # pro Peer: Zaehler + Senden am Stueck

        # Socket fuer Nachrichten (eigener Port) und zum Senden der Ankuendigungen
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((ip, port))                          # fester Port fuer Direktverbindungen
        self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)  # bleibt im LAN
        if ip != "0.0.0.0":
            self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))

        # Socket zum Mithoeren der Ankuendigungen
        self.disc = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.disc.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.disc.bind(("", PORT))
        mreq = struct.pack("4s4s", socket.inet_aton(GROUP), socket.inet_aton(ip))
        self.disc.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)

    # ---- Transport: auf Draht bringen / entgegennehmen -------------------

    def _wire(self, pkt, addr):
        kind, val = addr
        data = json.dumps(pkt).encode()
        if kind == "udp":
            self.sock.sendto(data, val)
        else:
            self._pipe_send(val, data)

    def _pipe_send(self, host, data):
        """Kurzlebige Verbindung zu \\\\host\\pipe\\lanwhisper, wie ein UDP-Datagramm."""
        if sys.platform != "win32":
            raise OSError("Named Pipes nur unter Windows")
        from multiprocessing.connection import Client
        addr = PIPE_NAME if host in ("localhost", "127.0.0.1", socket.gethostname()) else fr"\\{host}\pipe\lanwhisper"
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
        while True:
            try:
                listener = _open_pipe_listener(PIPE_NAME)
                while True:
                    conn = listener.accept()
                    threading.Thread(target=self._handle_pipe, args=(conn,), daemon=True).start()
            except OSError as e:
                self.on_error(f"Pipe-Server fehlgeschlagen: {e}")
                time.sleep(5)

    def _handle_pipe(self, conn):
        try:
            p = json.loads(conn.recv_bytes())
            if p["type"] == "hello":
                self.on_hello(p, ("pipe", None))             # Host kommt aus dem Hello-Body
            elif p["type"] == "msg":
                self.on_msg(p, None)
        except Exception:
            pass                                             # kaputte/fremde Daten ignorieren
        finally:
            conn.close()

    # ---- Protokoll (unabhaengig vom Transport) ----------------------------

    def hello(self, addr, ask=False):
        body = json.dumps({"v": 1, "name": self.name, "t": self.started, "ask": ask,
                           "host": socket.gethostname(),
                           "eph": b64(bytes(self.session.public_key))}).encode()
        sig = self.identity.sign(body).signature
        pkt = {"type": "hello", "id": self.me, "body": b64(body), "sig": b64(sig)}
        self._wire(pkt, addr)

    def on_hello(self, p, addr):
        pid = p["id"]
        if pid == self.me:
            return
        body = unb64(p["body"])
        VerifyKey(bytes.fromhex(pid)).verify(body, unb64(p["sig"]))
        info = json.loads(body)
        if addr[0] == "pipe":
            addr = ("pipe", info["host"])                   # Absenderadresse kommt aus dem Hello
        with self.lock:
            old = self.peers.get(pid)
            if old and info["t"] < old["t"]:
                return                                      # alte Ankuendigung (Replay)
            new = not old or info["t"] > old["t"]
            self.peers[pid] = {
                "name": clean(info["name"], 32), "t": info["t"], "addr": addr,
                "box": Box(self.session, PublicKey(unb64(info["eph"]))),
                "last": 0 if new else old["last"], "seen": time.time()}
        if new:
            self.on_peer(pid)
        if new or info.get("ask"):
            self.hello(addr)                                # direkt antworten
        if new:
            self.reinvite(pid)                              # Gruppen nachreichen (Einladung evtl. verloren)

    def on_peer(self, pid):
        print(f"* {self.label(pid)} ist online")

    def on_text(self, pid, text):
        print(f"[{self.label(pid)}] {text}")

    def on_group(self, gid):
        print(f"* Gruppe {self.groups[gid]['name']}")

    def on_group_text(self, pid, gid, text):
        print(f"[{self.groups[gid]['name']}] {self.peers[pid]['name']}: {text}")

    def on_error(self, text):
        print(f"! {text}")

    def on_msg(self, p, addr):
        pid = p["id"]
        peer = self.peers.get(pid)
        if not peer:
            return
        data = json.loads(peer["box"].decrypt(unb64(p["data"])))
        if data["from"] != pid or data["to"] != self.me or data["n"] <= peer["last"]:
            return                                          # gespiegelt oder wiederholt
        peer["last"] = data["n"]
        if "grp" in data:                                   # Gruppenbeschreibung (Einladung/Nachreichen)
            gid = self._accept_group(data["grp"]["d"], data["grp"]["sig"])
            if gid:
                self.on_group(gid)
        elif "need" in data:                                # jemand kennt die Gruppe noch nicht
            g = self.groups.get(data["need"])
            if g and pid in g["members"]:
                self._send(pid, {"grp": {"d": g["blob"], "sig": g["sig"]}})
        elif "g" in data:
            g = self.groups.get(data["g"])
            if g is None:
                self._send(pid, {"need": data["g"]})        # Einladung kam nicht an: anfordern
            elif pid in g["members"]:
                self.on_group_text(pid, data["g"], clean(data["text"], 2000))
        else:
            self.on_text(pid, clean(data["text"], 2000))

    def label(self, pid):
        mark = "OK" if pid in self.verified else "?"
        return f"{self.peers[pid]['name']}#{pid[:4]} {mark}"

    def listen(self, sock):
        while True:
            try:
                raw, addr = sock.recvfrom(65535)
                p = json.loads(raw)
                if p["type"] == "hello":
                    self.on_hello(p, ("udp", addr))
                elif p["type"] == "msg" and sock is self.sock:
                    self.on_msg(p, ("udp", addr))
            except Exception:
                continue                                    # kaputte/fremde Pakete ignorieren

    def announce(self):
        while True:
            try:
                self.hello(("udp", (GROUP, PORT)))
            except OSError as e:
                self.on_error(f"Ankuendigung fehlgeschlagen: {e} (ggf. --ip setzen)")
            time.sleep(5)

    def find(self, who):
        hits = [i for i, p in list(self.peers.items())
                if who in (p["name"], f"{p['name']}#{i[:4]}")]
        if len(hits) == 1:
            return hits[0]
        print("! Unbekannt" if not hits else "! Mehrdeutig, nimm name#abcd (siehe /list)")

    def _send(self, pid, body):
        """Einen Body fuer genau einen Peer verschluesseln und senden."""
        with self.sendlocks.setdefault(pid, threading.Lock()):   # Zaehler pro Peer streng aufsteigend
            with self.lock:
                self.counter += 1
                n = self.counter
            peer = self.peers[pid]
            plain = json.dumps({"from": self.me, "to": pid, "n": n, **body})
            data = peer["box"].encrypt(plain.encode())
            self._wire({"type": "msg", "id": self.me, "data": b64(data)}, peer["addr"])

    def send(self, pid, text):
        self._send(pid, {"text": text[:2000]})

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
        return gid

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

    def send_group(self, gid, text):
        """Fan-out an alle Mitglieder. Gibt die IDs zurueck, die nicht erreicht wurden."""
        missed = []
        for pid in self.groups[gid]["members"]:
            if pid == self.me:
                continue
            try:
                if pid not in self.peers:
                    raise OSError("offline")
                self._send(pid, {"g": gid, "text": text[:2000]})
            except OSError:
                missed.append(pid)
        return missed

    def command(self, line):
        cmd, _, rest = line.partition(" ")
        if cmd == "/list":
            for pid, p in list(self.peers.items()):
                age = int(time.time() - p["seen"])
                print(f"  {self.label(pid)}  {addr_label(p['addr'])}  zuletzt vor {age}s")
        elif cmd == "/w":
            who, _, text = rest.partition(" ")
            pid = self.find(who)
            if pid and text:
                self.send(pid, text)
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
            print("Befehle: /list  /w NAME TEXT  /fp [NAME]  /verify NAME  /quit")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("name")
    ap.add_argument("--ip", default="0.0.0.0", help="eigene LAN-IP (bei VPN/mehreren Adaptern)")
    ap.add_argument("--dir", default=str(Path.home() / ".lanwhisper"))
    a = ap.parse_args()
    w = Whisper(a.name, Path(a.dir), a.ip)
    for target, args in ((w.listen, (w.sock,)), (w.listen, (w.disc,)), (w.announce, ()), (w.listen_pipe, ())):
        threading.Thread(target=target, args=args, daemon=True).start()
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
