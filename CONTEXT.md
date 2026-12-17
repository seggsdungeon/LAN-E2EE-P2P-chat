# LAN-Whisper — Projektkontext

E2E-verschlüsselter Chat ausschließlich im lokalen Netzwerk (kein Server, kein Internet).
Ziel: TUI mit Chatliste links, Unterhaltung rechts, "Add chat" per IP/DNS/MAC/Named-Pipe.

## Dateien
- `whisper.py` — Kernlogik: Identität (Ed25519, persistent in `~/.lanwhisper/identity.key`),
  Schlüsseltausch pro Sitzung (X25519/NaCl Box), Discovery per UDP-Multicast (239.255.77.77:47777),
  Nachrichten per UDP (Port 47778) oder SMB Named Pipe (`\\host\pipe\lanwhisper`).
  Transport-Adressen sind getaggte Tupel: `("udp", (ip, port))` oder `("pipe", hostname)`.
- `tui.py` — Textual-Oberfläche. Chatliste links, Verlauf + Eingabe rechts.
  `Ctrl+N` Add chat (IP/DNS/MAC/Pipe), `Ctrl+T` Fingerprint verifizieren, `Ctrl+Q`/Exit-Button beenden.
  MAC-Auflösung nur über die ARP-Tabelle (`arp -a` / `ip neigh`), kein aktives Scannen.

## Warum zwei Transportwege
Im Firmennetz sind zwischen VLANs laut IT nur PING, SMB und RDP freigegeben, UDP wird geblockt
(python.exe hat sogar eine explizite Block-Regel in der Windows-Firewall). SMB/Named Pipes sind
dagegen freigegeben, daher läuft der Cross-VLAN-Fall darüber. Gleiches Subnetz nutzt weiterhin UDP
mit Auto-Discovery.

## Verschlüsselung (unabhängig vom Transport)
Jede Nachricht wird vor dem Versand mit NaCl `Box` (X25519 + XSalsa20-Poly1305) verschlüsselt;
der Transport sieht nur noch Ciphertext. Peer-Identität = Ed25519-Fingerprint, manuell verifizierbar
per `/fp`, `/verify` bzw. Strg+T in der TUI (Vergleich persönlich oder per Telefon).

## Gruppen
- Kein Gruppenschlüssel: Fan-out. Der Absender verschlüsselt jede Gruppennachricht einzeln für jedes
  Mitglied (bestehende NaCl-Box) und schickt sie über den Transport, den er zu diesem Mitglied hat.
  Dadurch auch cross-VLAN über Pipes, solange der Absender jedes Mitglied direkt erreicht.
- Gruppenbeschreibung (id, name, owner, members, v) ist vom Ersteller Ed25519-signiert; Mitglieder
  prüfen die Signatur, Änderungen nur vom Ersteller mit höherem `v`. Gespeichert in `groups.json`.
- Verlorene Einladung: der Ersteller reicht sie nach, wenn ein Mitglied (wieder) auftaucht; kennt ein
  Mitglied eine Gruppe nicht, schickt es `need` und jedes Mitglied reicht die signierte Beschreibung nach.
- TUI: `Ctrl+G` / "+ New group", Mitglieder nur aus aktuell bekannten Peers. Nicht erreichbare
  Mitglieder werden als "Not delivered to" gemeldet.
- Offen: keine UI zum Ändern der Mitglieder (Protokoll kann es), jeder bekannte Peer kann dich in eine
  Gruppe einladen (kein Opt-in), Gruppen-Fan-out ist unbestätigt wie UDP, Pipe-Pfad weiterhin ungetestet.

## Benachrichtigungen (TUI)
- Neue Nachricht in einem nicht geöffneten Chat (oder bei unfokussiertem Fenster): `* name [3]` in der
  Chatliste, Zähler im Fenstertitel `LAN-Whisper (3)`, Klingelzeichen (Windows Terminal: Ton + blinkende
  Taskleiste), dazu der bisherige Toast. Zähler verschwinden beim Öffnen des Chats bzw. bei Fokus.
- `--no-bell` schaltet das Klingelzeichen ab.
- Windows-Popups (Toast über `powershell -EncodedCommand`, Titel/Text per Umgebungsvariablen, höchstens
  einer pro Chat alle 3 s): `--popups name` (Standard, nur Absender/Gruppe, Inhalt bleibt im Terminal),
  `--popups text` (mit Nachrichtentext), `--popups off`. Unter Linux/macOS ohne Wirkung. Der Toast-Pfad
  ist nur mit gemocktem Popen getestet, nicht auf echtem Windows.
- Fokus-Erkennung braucht ein Terminal mit Focus-Reporting (Windows Terminal kann das).

## Bekannte Lücken / offen
- Named-Pipe-Transport ist nur Windows (per `multiprocessing.connection`, `family="AF_PIPE"`),
  in der Entwicklungs-Sandbox (Linux) nicht lauffähig getestet — nur der UDP-Pfad wurde
  automatisiert getestet (zwei lokale Instanzen, Senden/Empfangen/Verify liefen durch).
  Named-Pipe-Pfad braucht echten Windows-zu-Windows-Test, idealerweise auch über die VLAN-Grenze.
- Keine Forward Secrecy über einen Neustart hinaus (Sitzungsschlüssel wechselt erst beim Neustart).
- UDP ist unbestätigt (kein Ack/Retry), Nachrichten können still verloren gehen.
- Verlauf ist nur im Speicher, geht beim Beenden verloren. Kontakte (`contacts.json`) und
  Identität/Verified-Liste bleiben in `~/.lanwhisper/` erhalten.
- Kein Security-Audit; Prototyp-Stand.

## Nächste sinnvolle Schritte
- Named-Pipe-Transport auf zwei echten Windows-Rechnern testen, danach ggf. über VLAN-Grenze.
- Optional: Lokale Nachrichtenhistorie persistieren (verschlüsselt auf Platte).
- Optional: Bestätigungen/Zustellstatus für UDP-Nachrichten.
