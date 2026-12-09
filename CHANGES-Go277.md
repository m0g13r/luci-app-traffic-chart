# Go277 – eigenständiger DNS-Dissector für UDP/TCP und nDPI-DNS-Risiken

Go277 setzt den Ersatz von Netifyd/nDPI in unabhängigem Go fort. Es wird keine
`libndpi`-Bibliothek eingebunden, keine DPI-Bibliothek gelinkt und kein cgo
verwendet. Das Modul enthält keine Drittanbieter-Abhängigkeiten.

## Neu portiert: natives DNS auf Port 53

Der native DPI-Pfad klassifiziert jetzt klassisches DNS über UDP/53 und TCP/53.
Portnummern wählen nur den Kandidatenparser; ein Flow wird erst nach strikter
DNS-Wire-Validierung veröffentlicht.

- UDP-DNS wird mit dem vorhandenen DNS-Wire-Decoder validiert.
- DNS-over-TCP verwendet das zweibyte-Längenpräfix und den begrenzten
  richtungsspezifischen TCP-Reassembler. Abgeschnittene Frames, unmögliche
  Längen und ungültige DNS-Nachrichten werden nicht klassifiziert.
- Der Decoder hält zusätzlich RCODE, QTYPE-/Answer-RR-Typen und das
  EDNS0-UDP-Payload-Limit für die DPI-Risikoprüfung bereit.
- DNS-Flow-Zustand bleibt bidirektional; Antwortpakete werden nach der ersten
  Query-Klassifikation weiter ausgewertet.

## Neu portierte nDPI-4.6-DNS-Risiken

Der neue Go-Risikopfad übernimmt die folgenden deterministischen Prüfungen aus
`src/lib/protocols/dns.c`:

- `NDPI_ERROR_CODE_DETECTED`: DNS-Antworten mit RCODE ungleich null.
- `NDPI_DNS_SUSPICIOUS_TRAFFIC`: Antwort-RR-Typen aus der expliziten
  nDPI-4.6-Liste obsoleter DNS-Typen.
- `NDPI_DNS_LARGE_PACKET`: UDP-DNS-Payloads größer als 512 Bytes, wenn die
  Nachricht außerdem das im Flow bekannte EDNS0-UDP-Payload-Limit überschreitet.

Ein gültiger EDNS0-OPT-Record in einer Antwort aktualisiert den Flow-Grenzwert;
dieser wird bei späteren UDP-DNS-Paketen berücksichtigt. Die Risiken werden
über die nDPI-Risk-Bitmap und Netify-Risk-ID-Tabelle in `dpi.map` und die
Flow-Metadaten ausgegeben. Nachträglich erkannte DNS-Antwortrisiken werden auf
beide Tuple-Richtungen geschrieben.

Referenz: [nDPI 4.6 DNS-Dissector](https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/dns.c).
Die Implementierung in Go wurde unabhängig aus dem validierten Wire-Format und
den dokumentierten Regeln rekonstruiert; es wird kein C-Dissector übernommen.

## Geänderte Dateien

- `go/internal/traffic/dns_wire.go`: ergänzt Query-/Answer-Typen, RCODE und
  EDNS0-Größe im validierten DNS-Ergebnis.
- `go/internal/traffic/native_dpi_dns.go`: eigenständige DNS-Risikoauswertung
  und DNS-over-TCP-Framing.
- `go/internal/traffic/native_dpi.go`: DNS/UDP- und DNS/TCP-Klassifikation,
  EDNS0-Flow-Zustand und nachgelagerte Antwortauswertung.
- `go/internal/traffic/native_dpi_dns_test.go`: positive und negative
  Wire-Tests, UDP-/TCP-Reassembly, RCODE-/obsolete-RR-/Large-Packet-Risiken,
  EDNS0-Persistenz, Netify-Risk-IDs und Flow-Scores.

## Verifikation Go277

- Neue DNS-Wire-/Risk-Tests: **PASS**.
- DNS/UDP Klassifikation nur auf dem konfigurierten DNS-Port und mit gültiger
  DNS-Nachricht: **PASS**.
- DNS/TCP-Framing, Segment-Reassembly sowie nachträgliche Response-Risiken:
  **PASS**.
- EDNS0 Flow-Limit und spätere UDP-Großpaket-Prüfung: **PASS**.
- DNS-Risikoausgabe in beide Flow-Richtungen, Netify-Risk-IDs und
  Severity-/Client-/Server-Scores: **PASS**.
- Fokussierte DPI-/DNS-/HTTP-/QUIC-/TLS-Regressionsgruppen: **PASS**.
- Isolierter Race-Test für DNS-/Flow-State-Regeln: **PASS**.
- `go test ./... -run '^$'`, `go vet ./...`, `go build ./...` und
  `go mod verify`: **PASS**.
- Abhängigkeitsinventur: nur lokale Projektpakete; keine externen Module.
- OpenWrt-Rezeptvalidator: **PASS**.
- R7800-SDK-Orchestrierungsmock: **PASS**.
- OpenWrt `Build/Prepare`-/`Build/Compile`-Mock: **PASS** für Legacy-Go,
  versioniertes Go und R7800-ARMv7; ausdrücklich ohne IPK-Erzeugung.
- CGO-freie Cross-Builds: AMD64, ARM64, ARMv7 und MIPSLE-softfloat **PASS**;
  AMD64 ist statisch gelinkt (`ldd`: „not a dynamic executable“).
- Vollständige `go test ./... -count=1`, echte OpenWrt-SDK-/IPK-Erzeugung,
  Router-Installation und NSS/PPE-Hardwareabnahme bleiben offene Gates.

## Abgrenzung

Die Go-Implementierung bildet noch nicht die gesamte nDPI-DNS-Erkennung ab.
Nicht enthalten sind insbesondere fragmentierte DNS-Pakete, vollständige
DNS-TCP-/UDP-Erkennung auf beliebigen Ports, DGA-/Domain-Reputation,
Risk-/Category-Datenbankverwaltung und alle weiteren DNS-Regeln. Die native
Erkennung ist zudem durch die definierten Parser- und Flow-Budgets begrenzt.

Go277 ist weiterhin keine vollständige 1:1-Ersetzung von Netifyd/nDPI. Die
restlichen Protokolldissektoren, Signatur-/Kategorie-Datenbanken, nDPI Detection
API sowie das originale Netifyd Plugin-/Capture-/Conntrack-Eventmodell werden
schrittweise unabhängig in Go nachgebaut.
