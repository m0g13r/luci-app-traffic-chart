# Go284 – DNS-EDNS0 und Antwort-Risikopfad nach nDPI 4.6 korrigiert

Go284 setzt den eigenständigen Ersatz von Netifyd/nDPI in Go fort. In der
DNS-Implementierung wurden zwei Kontrollflussabweichungen zum nDPI-4.6-
Referenzdissector korrigiert: `DNS_LARGE_PACKET` und `DNS_FRAGMENTED` werden
erst im Response-/Extra-Packet-Pfad ausgewertet. Die EDNS(0)-Payloadgröße wird
wie im Referenzcode ausschließlich aus einem OPT-Record einer DNS-Response
gelernt; ein OPT-Record in einer Query aktualisiert den Flow-Wert nicht.

Die Änderung ist eigenständiger Go-Code. Es werden weder nDPI noch Netifyd
gelinkt oder gewrappt; `libndpi`, `libpcap`, cgo und Drittanbieter-Go-Module
bleiben außerhalb des Buildpfads.

## Referenzverhalten

Verhaltensreferenz ist der öffentliche nDPI-4.6-DNS-Dissector:

- https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/dns.c

Der Referenzparser liest den OPT-Record (Type 41) in der Additional-Sektion
innerhalb des gültigen DNS-Response-Zweigs und setzt dann
`flow->protos.dns.edns0_udp_payload_size`. Ein Query mit OPT-Record geht nicht
durch diesen Response-Zweig und aktualisiert den Flow-Wert deshalb nicht.

Ein gültiges DNS-Query setzt den Protokollverdict, installiert für DNS einen
begrenzten Extra-Packet-Callback und kehrt danach zurück. Die nachfolgenden
Prüfungen `DNS_LARGE_PACKET` und `DNS_FRAGMENTED` werden dadurch auf dem Query-
Paket nicht ausgeführt. Sie greifen im Response-/Extra-Packet-Pfad. Für
`DNS_LARGE_PACKET` prüft nDPI UDP, Paketlänge strikt größer als 512 Byte und
Paketlänge größer als die im Flow gespeicherte EDNS0-UDP-Payloadgröße. Für
`DNS_FRAGMENTED` wertet es das originale IP-Fragmentmerkmal aus; in Go muss
Information nach der IP-Reassembly erhalten bleiben.

## Go-Implementierung

`dns_wire.go` extrahiert Type-41-OPT-Records im Additional-Abschnitt nur bei
DNS-Responses. `dnsWireResult.edns0UDPPayloadSize` gibt den Wert an den nativen
DPI-Flow weiter, wo er bis zu späteren Paketen im bidirektionalen Flow-State
erhalten bleibt. Ein Query-OPT wird wie im Referenzdissector ignoriert.

`native_dpi_dns.go` beschränkt sowohl `DNS_LARGE_PACKET` als auch
`DNS_FRAGMENTED` auf DNS-Responses. Die vorherige Query-Verarbeitung bleibt
weiterhin für Risiken aktiv, die nDPI vor dem Query-Rücksprung tatsächlich
prüft, insbesondere `INVALID_CHARACTERS` und die dafür passende Wire-
Normalisierung.

Die Korrektur betrifft auch die bisherigen Fragmenttests: Positive
`DNS_FRAGMENTED`-Fälle verwenden nun echte DNS-Responses auf der Serverseite
(UDP/TCP, IPv4/IPv6 und IPv6 Atomic Fragments). Ein eigener Negativtest belegt,
dass eine große, als fragmentiert markierte DNS-Query weder
`DNS_LARGE_PACKET` noch `DNS_FRAGMENTED` erhält. Ein Query-OPT-Negativtest beweist, dass eine im Query angekündigte Größe von
1232 Byte nicht gespeichert wird und eine spätere über 512 Byte große Response
weiterhin `DNS_LARGE_PACKET` auslöst. Ein separater Response-OPT-Flow-Test
beweist, dass die aus einer Antwort gelernte Größe 1232 Byte spätere, innerhalb
dieses Limits liegende Responses schützt.

## Tests

`internal/traffic/native_dpi_dns_test.go` prüft:

- Große DNS-Queries mit und ohne OPT-Record erhalten kein
  `DNS_LARGE_PACKET`; Query-OPT aktualisiert das gespeicherte EDNS0-Limit nicht.
- DNS-Responses ohne ausreichende EDNS0-Größe erhalten
  `DNS_LARGE_PACKET`; Responses innerhalb des Limits nicht.
- Eine fragmentierte Query erzeugt keine der beiden Response-only-Risiken.
- Fragmentierte DNS-Responses über IPv4/IPv6 UDP und IPv4 TCP erhalten
  `DNS_FRAGMENTED`.
- IPv6 Atomic Fragments werden entsprechend dem festen IPv6-Header-Prädikat
  geprüft; ein Fragment-Header erst hinter Destination Options löst das
  nDPI-4.6-Risiko nicht aus.
- Eine fragmentierte Response nach bereits klassifiziertem Query aktualisiert
  Risiko-Bitmap, Netify-ID und Scores in beiden Tuple-Richtungen.
- Die zuvor portierten DNS-Fehler-, obsolete-RR- und QNAME-`INVALID_CHARACTERS`-
  Regeln bleiben erhalten.

## Dateien

- `go/internal/traffic/dns_wire.go`: EDNS0-OPT-Erkennung im Response-Zweig.
- `go/internal/traffic/native_dpi_dns.go`: response-only Auswertung von
  `DNS_LARGE_PACKET` und `DNS_FRAGMENTED`.
- `go/internal/traffic/native_dpi_dns_test.go`: Query-/Response-, EDNS0-,
  Fragment-, Negativ-, Flow- und Race-Tests.
- `VERSION`, OpenWrt-Paketrecipe, Prüfscripte, Build-Mocks und aktuelle
  Dokumentation: Go284 / Package-Version 284.

## Verifikation in diesem Lauf

- DNS-Risikotests einschließlich Query-OPT, Response-Large-Packet,
  fragmentierter Query-Negativtest und fragmentierter DNS-Response: **PASS**.
- Gezielte DNS-UDP-/TCP-/IPv4-/IPv6-/Atomic-Fragment- und Flow-Regressionen:
  **PASS**.
- Race-Tests der neuen DNS-Query-/Response-/EDNS0-/Fragment-Testgruppe:
  **PASS**.
- DPI-Registry-, TLS-ALPN-, QUIC- und DoQ-Regressionsgruppe:
  **PASS**.
- `go test ./... -run '^$'`, `go vet ./...`, `go build ./...` und
  `go mod verify`: **PASS**.
- OpenWrt-Rezeptvalidator: **PASS**.
- OpenWrt-Build/Prepare/Compile-Mocks (Legacy-Go, versionierter Compiler,
  R7800-ARMv7): **PASS** (keine IPK erzeugt).
- R7800-SDK-Orchestrierungsmock: **PASS** (kein echter SDK-Build).
- Statische CGO-freie Cross-Builds `linux/amd64`, `linux/arm64`,
  `linux/arm`/ARMv7 und `linux/mipsle`/softfloat: **PASS**.
- Release-ZIP-Integritätsprüfung (`unzip -t`) und SHA-256-Prüfung:
  **PASS**.
- Vollständige `go test ./... -count=1`-Suite: für Go284 nicht ausgeführt;
  vollständige Testsuite bleibt ein offenes Abnahme-Gate.
- Echter OpenWrt-SDK-/IPK-Build,
  Installation und NSS/PPE-Hardwareabnahme bleiben gesonderte Abnahme-Gates.

## Keine vollständige 1:1-Parität behauptet

Go284 ist eine eigenständige Go-Rekonstruktion ausgewählter nDPI-/Netifyd-
Verhaltensweisen. Die vollständige nDPI Detection API, alle Dissectoren,
Risiken, Kategorien und Protokolldatenbanken sowie das originale Netifyd-
Plugin-, Capture-, Conntrack-, Event- und vollständige Multi-Engine-Flowmodell
fehlen noch teilweise oder vollständig. Sie werden weiter in Go nachgebaut,
nicht über Linking oder Wrapper eingebunden.
