# Go380 – verschlüsselte IRC-Längenheuristik aus nDPI 4.6

Go380 portiert den paketlängenbasierten Fast-Detektor für verschlüsselte IRC-
Verbindungen aus `src/lib/protocols/irc.c` in die native Go-DPI-Engine.

## Portierungsänderungen

- Ergänzt die Flow-Zustände `ircStage2`, `ircDirection` und `irc0x1000Full`.
  Die Richtung wird über denselben kanonischen TCP-Endpunktvergleich wie die
  übrige Flow-State-Machine bestimmt.
- Führt den Fast-Detektor vor der Klartext-IRC-Zeilenprüfung aus. Ein
  Zwischenübergang konsumiert das aktuelle Payload-Paket genau wie der
  Upstream-Dissektor und verhindert, dass zufällige LF-/Textbytes im selben
  Paket den Klartextparser starten.
- Portiert die fünf Sequenzfamilien aus nDPI 4.6:
  1. `1460, 1460, 1176` in einer Richtung; Antwort `4096` oder `8192` in der
     Gegenrichtung.
  2. `1448, 1448, 1200`; Antwort `4096` oder `8192`.
  3. Einzelpakete `1380`, `1200`, `1024` und `1248`; Antwort jeweils die gleiche
     oder doppelte Länge (`1380/2760`, `1200/2400`, `1024/2048`, `1248/2496`).
  4. Fünf `1448`-Pakete, danach `952`; Antwort `8192`.
  5. `1024, 1448, 1448, 1200, 1448, 600`; Antwort `7168`, plus die alternative
     Folge `1024, 1380`; Antwort `2404`.
- Prüft das vier Byte lange Antwortpaket in der Gegenrichtung und liest den
  abschließenden 16-Bit-Wert in Network Byte Order wie `ntohs()` in nDPI.
- Klassifiziert einen vollständigen Fingerprint als `IRC`; die vorhandene
  Flow-State- und DPI-Map-Verarbeitung bleibt unverändert. Es werden keine
  zusätzlichen TLS-, DCC- oder Credential-Metadaten erfunden.

## Gezielte Abnahme

- Testet alle Sequenzfamilien einschließlich ihrer erwarteten Antwortlängen.
- Prüft negative Fälle: Antwort in derselben Richtung und abweichender
  Antwortwert klassifizieren nicht.
- Prüft, dass die Fast-Heuristik vor der Klartext-LF-Mindestlänge arbeitet und
  Zwischenpakete konsumiert.
- Ein Flow-Integrationstest bestätigt die IRC-Klassifizierung durch das
  Antwortpaket.
- Der fokussierte IRC-Testlauf besteht; `go vet` für DPI-Paket und Daemon ist
  erfolgreich; `CGO_ENABLED=0 go build ./cmd/trafficchartd` baut den Daemon.
- `go/scripts/verify-openwrt-package.sh` bestätigt die Paketdefinition für
  Go380. Das ist eine statische Rezeptprüfung, kein SDK-/IPK-Build.
- Es wurde **kein Routertest und keine Routerinstallation** ausgeführt.

## Verbleibende IRC-Portierungslücken

- Der IRC-DCC-Transfer-/Chat-Nachrichtenpfad und seine Metadatenbehandlung sind
  weiterhin nicht vollständig portiert.
- Die IRC-Erkennung basiert auf den nDPI-4.6-Fingerprints; weitere IRC-
  Dissektionseigenschaften und Adapter-/Extra-Packet-Semantik bleiben separat
  offen.
- Die Portierung dieser Heuristik ist kein allgemeiner TLS-Parser und keine
  vollständige IRC-Paritätsbehauptung.
