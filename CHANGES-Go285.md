# Go285 – DNS Zero-TTL Answer-Risiko nach nDPI 4.6

Go285 setzt die eigenständige Go-Portierung des Netifyd-/nDPI-Verhaltens fort.
Der DNS-Wire-Decoder erfasst jetzt TTL=0 in Resource Records der Answer-Sektion
und der native DNS-Dissector setzt dafür das nDPI-Risiko `MINOR_ISSUES` (nDPI Risk-Bit 49).

Die Regel folgt dem tatsächlichen nDPI-4.6-Kontrollfluss: geprüft werden
Answer-Records einer DNS-Response. Ein TTL=0 in einer Query, in der Authority-
Sektion oder in der Additional-Sektion setzt das Risiko nicht. Insbesondere
löst ein EDNS0-OPT-Record mit TTL-Feld 0 das Risiko nicht aus.

## Referenzverhalten

Verhaltensreferenz ist der öffentliche nDPI-4.6-DNS-Dissector:

- https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/dns.c
- https://github.com/ntop/nDPI/blob/4.6/src/include/ndpi_typedefs.h
- https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-risks.h

Beim Durchlaufen der Answer-Records liest nDPI das TTL-Feld und setzt bei
`rsp_ttl == 0` `NDPI_MINOR_ISSUES`. Diese Prüfung liegt im Response-Zweig.
Die anschließenden Authority-/Additional-Record-Schleifen setzen dieses Risiko
nicht.

Die Risk-Definition in nDPI 4.6 ordnet `MINOR_ISSUES` Low-Severity und 10 %
Client-Anteil zu. Netify Agent 4.5.13 bildet dies auf Netify-Risk-ID 50 ab.

## Go-Implementierung

`dns_wire.go` ergänzt `dnsWireResult.answerHasZeroTTL`. Das Flag wird nur für
Records gesetzt, deren Index innerhalb von `ANCOUNT` liegt; TTL=0 in NS- oder
AR-Records bleibt außen vor.

`native_dpi_dns.go` überträgt das Flag nur bei DNS-Responses auf das
nDPI-Risikobit `MINOR_ISSUES`. Dieselbe Response-Grenze wird jetzt auch für
`DNS_SUSPICIOUS_TRAFFIC` aus der Liste obsoleter Answer-RR-Typen erzwungen;
ein als Query markiertes Paket mit gesetztem `ANCOUNT` löst das Risiko nicht
aus. Der bereits vorhandene zentrale Risiko-Adapter
berechnet daraus Netify-Risk-ID 50 und den erwarteten Score 10 gesamt / 1 Client
/ 9 Server. Die vorhandene native DPI Flow-Verarbeitung schreibt die Werte in
beide Tuple-Richtungen.

Es wird weiterhin nichts von nDPI oder Netifyd eingebunden oder gelinkt.
Der Build bleibt CGO-frei und nutzt keine Drittanbieter-Go-Module.

## Tests

`internal/traffic/native_dpi_dns_test.go` prüft:

- Response-Answer-RR mit TTL=0 setzt `MINOR_ISSUES`.
- Response-Answer-RR mit TTL=60 setzt das Risiko nicht.
- Query mit synthetischem Answer-Record TTL=0 setzt das Response-Risiko nicht.
- TTL=0 in Authority-Records und im Additional-OPT-Record wird ignoriert.
- Obsolete Answer-RR-Typen setzen `DNS_SUSPICIOUS_TRAFFIC` auf Responses,
  nicht auf synthetischen Queries mit gesetztem `ANCOUNT`.
- Ein bereits erkannter DNS-Flow übernimmt das Risiko nach der Antwort in
  beide Richtungen.
- Netify-Risk-ID 50 und Score 10 / 1 / 9 werden ausgegeben.
- Die vorherigen DNS-EDNS0-, Response-only-, Fragmentierungs- und
  QNAME-`INVALID_CHARACTERS`-Tests bleiben erhalten.

## Dateien

- `go/internal/traffic/dns_wire.go`: Answer-RR-TTL-Metadatum.
- `go/internal/traffic/native_dpi_dns.go`: response-only `MINOR_ISSUES`.
- `go/internal/traffic/native_dpi_dns_test.go`: Zero-TTL-, Negativ-, Flow-,
  Netify-ID- und Score-Tests.
- `VERSION`, OpenWrt-Paketrecipe, Prüfscripte, Build-Mocks und aktuelle
  Dokumentation: Go285 / Package-Version 285.

## Verifikation in diesem Lauf

- Gezielte Zero-TTL-/DNS-Risikotests: **PASS**.
- Zero-TTL-Parser- und bidirektionale Flow-Race-Tests: **PASS**.
- Breitere DNS-/DPI-Regressionen (DNS, native DPI, Registry, TLS-ALPN,
  QUIC/DoQ): **PASS**.
- Paketkompilierung aller Pakete (`go test ./... -run '^$'`), `go vet`,
  `go build` und `go mod verify`: **PASS**.
- OpenWrt-Rezeptvalidator: **PASS**.
- OpenWrt-Build/Prepare/Compile-Mock: Legacy-Go und versionierter Compiler
  **PASS**; der dritte R7800-ARMv7-Mock wurde beim Paketbuild vom 300-s-Limit
  beendet. Kein IPK erzeugt.
- Separater statischer CGO-freier ARMv7-Build sowie AMD64, ARM64 und
  MIPSLE-softfloat: **PASS**.
- R7800-SDK-Orchestrierungsmock: **PASS** (kein echter SDK-Build).
- Vollständige `go test ./... -count=1`-Suite: **TIMEOUT nach 300 s**;
  `cmd/trafficchartd` bestand, `internal/traffic` wurde nicht vollständig
  abgeschlossen.
- Echter OpenWrt-SDK-/IPK-Build, Routerinstallation und NSS/PPE-
  Hardwareabnahme bleiben offene Abnahme-Gates.

## Keine vollständige 1:1-Parität behauptet

Go285 ist eine eigenständige Go-Rekonstruktion ausgewählter nDPI-/Netifyd-
Verhaltensweisen. Die vollständige nDPI Detection API, alle Dissectoren,
Risiken, Kategorien und Protokolldatenbanken sowie das originale Netifyd-
Plugin-, Capture-, Conntrack-, Event- und vollständige Multi-Engine-Flowmodell
fehlen noch teilweise oder vollständig. Sie werden weiter in Go nachgebaut,
nicht über Linking oder Wrapper eingebunden.
