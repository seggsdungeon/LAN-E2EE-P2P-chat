# LAN-Whisper — Projektkontext

E2E-verschlüsselter Chat ausschließlich im lokalen Netzwerk (kein Server, kein Internet).
Ziel: TUI mit Chatliste links, Unterhaltung rechts, "Add chat" per Hostname/IP/MAC.
Transport ist ausschließlich die SMB Named Pipe `\\host\pipe\lanwhisper`. Die App läuft daher nur
unter Windows; Linux/macOS können nicht chatten (die Tests laufen dort mit einem In-Memory-Ersatz).

## Dateien
- `whisper.py` — Kernlogik: Identität (Ed25519, persistent in `~/.lanwhisper/identity.key`),
  Schlüsseltausch pro Sitzung (X25519/NaCl Box), Nachrichten über die Named Pipe.
  Pipe wird mit expliziter ACL (SDDL `PIPE_SDDL`) erstellt, damit nicht-administrative Remote-Nutzer
  schreiben dürfen. Beide Seiten brauchen eine Version mit dieser ACL.
  Replay-Schutz ist ein Schiebefenster (1024) pro Peer, da jede Pipe-Verbindung in einem eigenen
  Thread verarbeitet wird. Bilder werden in 32-KB-Stücken übertragen (jede Pipe-Nachricht < 100 KB).
  Adressen sind einfache Host-Strings; `peers[pid]["addr"]` ist dieser String.
  CLI: `--host` (eigener Hostname/IP) und `--dir`; im Chat `/add HOST`.
- `tui.py` — Textual-Oberfläche. Chatliste links, Verlauf + Eingabe rechts.
  `Ctrl+N` Add chat (Hostname, IP oder MAC), `Ctrl+G` neue Gruppe, `Ctrl+T` Fingerprint verifizieren,
  `Ctrl+O` neuestes Foto des offenen Chats öffnen, `/img <Pfad>` Foto senden, `Ctrl+Q`/Exit-Button beenden.
  MAC-Auflösung nur über die ARP-Tabelle (`arp -a` unter Windows, `ip neigh` sonst), kein aktives Scannen.
  Eine MAC funktioniert nur für Hosts im selben Subnetz, die vorher angepingt wurden.
- `run.ps1` — Windows-Start: Branch aktualisieren, Abhängigkeiten installieren, `tui.py` starten.
- `run.sh` — gleicher Ablauf für Git Bash (Linux/macOS-Start ist nur zum Testen sinnvoll).
- `tests/` — `fakenet.py` (In-Memory-Ersatz für den Pipe-Transport, jede Nachricht in einem neuen
  Thread), `test_whisper.py` (Protokoll, Gruppen, Bilder), `test_tui.py` (TUI headless mit Textual Pilot).
- `.gitignore`, `CONTEXT.md`, `README.md`.

## Warum nur die Pipe
Im Firmennetz sind zwischen VLANs laut IT nur PING, SMB und RDP freigegeben. UDP wird geblockt, und
python.exe hat zusätzlich eine explizite Block-Regel in der Windows-Firewall. Der frühere UDP-Pfad
mit Multicast-Auto-Discovery wurde deshalb vollständig entfernt. Named Pipes laufen über SMB und
funktionieren daher auch über VLAN-Grenzen, sofern nur SMB/RDP/PING erlaubt ist.

## Verschlüsselung (unabhängig vom Transport)
Jede Nachricht wird vor dem Versand mit NaCl `Box` (X25519 + XSalsa20-Poly1305) verschlüsselt;
der Transport sieht nur noch Ciphertext. Peer-Identität = Ed25519-Fingerprint, manuell verifizierbar
per `/fp`, `/verify` bzw. Strg+T in der TUI (Vergleich persönlich oder per Telefon).

## Bilder
- Nur JPEG, PNG, GIF und WebP, maximal 5 MB. Der Absender prüft Typ und Größe, der Empfänger prüft
  alles unabhängig: Magic Bytes, SHA-256, Größe, bereinigter Dateiname.
- Maximal 4 offene Übertragungen pro Peer, Timeout 120 s.
- Empfangene Bilder liegen in einem Temp-Verzeichnis, das beim Beenden gelöscht wird.
- Ctrl+O öffnet das neueste Foto des offenen Chats mit dem Standardprogramm.
- Offen: keine EXIF-Entfernung, keine Vorschau im Terminal, keine Fortschrittsanzeige.
- Alte Clients verwerfen die neuen Chunk-Nachrichten stillschweigend.

## Gruppen
- Kein Gruppenschlüssel: Fan-out. Der Absender verschlüsselt jede Gruppennachricht einzeln für jedes
  Mitglied (bestehende NaCl-Box) und schickt sie über die Pipe an dieses Mitglied. Ein Gruppenfoto
  wird deshalb einmal pro Mitglied hochgeladen. Der Fan-out funktioniert cross-VLAN, solange der
  Absender jedes Mitglied direkt erreicht.
- Gruppenbeschreibung (id, name, owner, members, v) ist vom Ersteller Ed25519-signiert; Mitglieder
  prüfen die Signatur, Änderungen nur vom Ersteller mit höherem `v`. Gespeichert in `groups.json`.
- Verlorene Einladung: der Ersteller reicht sie nach, wenn ein Mitglied (wieder) auftaucht; kennt ein
  Mitglied eine Gruppe nicht, schickt es `need` und jedes Mitglied reicht die signierte Beschreibung nach.
- TUI: `Ctrl+G` / "+ New group", Mitglieder nur aus aktuell bekannten Peers. Nicht erreichbare
  Mitglieder werden als "Not delivered to" gemeldet.
- Gruppennachrichten haben keine Zustellbestätigung: "Not delivered" erkennt nur Verbindungsfehler
  beim Senden, nicht, ob die Nachricht angekommen ist.
- Offen: keine UI zum Ändern der Mitglieder (Protokoll kann es), jeder bekannte Peer kann dich in eine
  Gruppe einladen (kein Opt-in), der Pipe-Pfad ist nur mit dem Test-Ersatz geprüft.

## Benachrichtigungen (TUI)
- Neue Nachricht in einem nicht geöffneten Chat (oder bei unfokussiertem Fenster): `* name [3]` in der
  Chatliste, Zähler im Fenstertitel `LAN-Whisper (3)`, Klingelzeichen (Windows Terminal: Ton + blinkende
  Taskleiste), dazu der bisherige Toast. Zähler verschwinden beim Öffnen des Chats bzw. bei Fokus.
- Neue Fotos erscheinen als Zeile `[photo] name (N KB)`.
- `--no-bell` schaltet das Klingelzeichen ab.
- Windows-Popups (Toast über `powershell -EncodedCommand`, Titel/Text per Umgebungsvariablen, höchstens
  einer pro Chat alle 3 s): `--popups name` (Standard, nur Absender/Gruppe, Inhalt bleibt im Terminal),
  `--popups text` (mit Nachrichtentext), `--popups off`. Der Toast-Pfad ist nur mit gemocktem Popen
  getestet, nicht auf echtem Windows.
- Fokus-Erkennung braucht ein Terminal mit Focus-Reporting (Windows Terminal kann das).

## Bekannte Lücken / offen
- Der Named-Pipe-Transport (`multiprocessing.connection`, `family="AF_PIPE"`) und die Pipe-ACL sind
  nur Windows-Code und werden automatisiert nicht getestet. Alle automatisierten Tests laufen gegen
  `tests/fakenet.py`. Pipe-Pfad, Bilder und Benachrichtigungen müssen von Hand auf zwei echten
  Windows-Rechnern geprüft werden, idealerweise auch über die VLAN-Grenze.
- Keine Forward Secrecy über einen Neustart hinaus (Sitzungsschlüssel wechselt erst beim Neustart).
- Gruppen- und Direktnachrichten haben keine Zustellbestätigung (kein Ack/Retry), Nachrichten können
  still verloren gehen.
- Verlauf ist nur im Speicher, geht beim Beenden verloren. Kontakte (`contacts.json`), Gruppen
  (`groups.json`) und Identität/Verified-Liste bleiben in `~/.lanwhisper/` erhalten.
- Bilder: keine EXIF-Entfernung, keine Vorschau, keine Fortschrittsanzeige.
- Kein Security-Audit; Prototyp-Stand.

- Hinzufügen per IP/MAC: Antworten und alle weiteren Nachrichten gehen an den Hostnamen, den der Peer
  selbst im Hello meldet, nicht an die getippte IP. Die "(waiting)"-Zeile bleibt bei IP/MAC-Einträgen stehen
  (Name passt nie zur IP). SMB über IP nutzt NTLM statt Kerberos und scheitert in Domänen mit NTLM-Einschränkung.
- Sicherheit: Der `host` im signierten Hello bestimmt, wohin sich dieser Rechner automatisch verbindet
  (Hello-Antwort, Gruppeneinladungen). Wer die Pipe erreicht, kann ihn auf einen eigenen Host zeigen lassen;
  dann authentifiziert sich dieser Rechner per SMB/NTLM gegen den Angreifer (Hash abgreifbar/relaybar).
  Vor dem Einsatz in einem echten Firmennetz bewerten, ggf. nur bekannte Hosts erlauben.
- Offline-Peers: Nach einem fehlgeschlagenen Senden wird ein Peer 60 s lang nicht erneut versucht (sonst
  blockiert jeder schlafende Rechner die Sendeschlange ~20 s); ein neues Hello von ihm hebt das sofort auf.
- Fotos bleiben im Temp-Ordner (`%TEMP%\lanwhisper-*`), wenn das Fenster per X geschlossen wird oder ein
  Betrachter die Datei offen hält; Reste älter als 24 h werden beim nächsten Start gelöscht.
- Pipe mit großen Nachrichten (~59 KB pro Chunk, ~160 Verbindungen für ein 5-MB-Foto) ist nur gegen den
  Fake-Transport getestet, nie über echtes SMB.

## Nächste sinnvolle Schritte
- Pipe-Transport, Bildversand und Benachrichtigungen auf zwei echten Windows-Rechnern testen, danach
  ggf. über die VLAN-Grenze.
- Zustellbestätigungen (Acks) für Direkt- und Gruppennachrichten, mit Retry.
- EXIF-Metadaten beim Senden von Fotos entfernen.
- Fortschrittsanzeige für Bild-Übertragungen.
- Optional: Lokale Nachrichtenhistorie persistieren (verschlüsselt auf Platte).
