# Go416 – Slow-DoS, Discord-Call-Parität und Free Fire

Stand: 4. Dezember 2026.

## nDPI-6.0-Risikoerkennung

- Ergänzt das native Risiko `NDPI_SLOW_DOS` im nDPI-kompatiblen Risiko-Bitfeld.
- Erkennt verzögerte TCP-3-Wege-Handshakes: SYN→SYN/ACK und SYN/ACK→ACK mit einer Schwelle von mehr als 1,5 Sekunden.
- Erkennt Slowloris-artige HTTP-Anfragen, wenn ein vollständiger Handshake und eine erkannte HTTP-Anfragemethode vorliegen, mehr als 3 Sekunden vergangen sind und noch keine HTTP-Antwort empfangen wurde.
- Schreibt das Risiko in beide Flow-Richtungen und prüft sowohl zeitliche Grenzwerte als auch Antwortunterdrückung.
- Ordnet `NDPI_SLOW_DOS` keiner geratenen Netify-Risk-ID zu. Das nDPI-Risk-Bit bleibt als natives Risiko erhalten; nicht bekannte Netify-Mappings bleiben leer.

## Discord Call

- Verifiziertes Protokollmapping: Netify Protocol 448, nDPI-6.0-Detektor 489.
- Verifiziertes App-Mapping: Discord App 10287 (`netify.discord`).
- 74-Byte-Discovery-Antworten werden nur nach einer vorher beobachteten Anfrage aus der Gegenrichtung akzeptiert. Eine isolierte Serverantwort wird nicht mehr als Call klassifiziert.
- SNI-Zuordnung für `discord.gg` und `discord.media` mit DNS-Labelgrenzen.

## Free Fire

- UDP: Gameplay-Port 10011–10015 und mindestens acht Nutzdatenbytes; Byte 2 muss `0xa0`, `0xa5` oder `0xa7` sein.
- TCP: validierte 770-Byte-Setup-Nutzlast bei vollständig beobachtetem Flowbeginn; anschließend bekannte Payload-Marker. Bei Midstream-Captures bleiben nur die begrenzten Payload-Marker verfügbar.
- Exakte TCP-Wiederholungen werden pro Richtung über Sequenz, Länge und SHA-256-Payload-Fingerprint ignoriert. Der Prüfer hat ein hartes Paketlimit.
- Verifiziertes Netify-App-Mapping: 12213 (`netify.free-fire`, Games). Es wird keine nicht belegte Netify-Protokoll-ID erfunden.
- Neue Ende-zu-Ende-Regression veröffentlicht einen erkannten UDP-Flow in der DPI-Map und überprüft Vorwärts- und Rückwärts-Tupel.

## Erkennung und Konfiguration

- GitHub- und Discord-SNI-Zuordnungen werden auf aktuelle nDPI-Host-Suffixe erweitert. GitHub-Actions-spezifische Hosts behalten ihre spezifische Zuordnung.
- `ALL=exclude` und selektive Protokollrichtlinien bleiben wirksam.
- Alle Änderungen bleiben in der eigenständigen CGO-freien Go-DPI-Engine; `libndpi` wird nicht eingebunden.

## Prüfergebnisse

Bestanden: fokussierte Go415-/Go416-DPI-Regressionen, Slow-DoS-Grenztests, HTTP-Antwort-Negativtests, Free-Fire-TCP-/UDP-Signaturtests, Retransmission-Test, Discord-Call-Richtungstests, Free-Fire-Pipeline-/Reverse-Flow-Map-Test, `go build ./...` und `go vet ./...`.

Nicht bestanden bzw. offen: die vollständige Legacy-Testsuite. Ein zeitbegrenzter Volltest zeigte einen vorhandenen Fehler im Test `TestLoadCaptureConfigDefaultsToAllPortDPIAndHonorsOverrides` sowie einen Hänger im DNS-Seed/BusyBox-Paritätstest. Diese Probleme wurden nicht als Go416-Regressionen bewiesen oder behoben und der Volltest wird daher nicht als bestanden ausgewiesen. Live-Router-Test, echter OpenWrt SDK/IPK-Build und Prüfung mit einer echten Netify-v5-Community-Datendatei bleiben offen.
