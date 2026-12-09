# Go286 – DNS obsolete Answer-RR-Prüfung mit nDPI-found-Gate

Go286 setzt die eigenständige Go-Portierung des Netifyd-/nDPI-Verhaltens fort.
Der DNS-Dissector bildet jetzt auch die genaue Reihenfolge der nDPI-4.6-Prüfung
für obsolete Answer-Resource-Record-Typen nach.

## Referenzverhalten

Verhaltensreferenz ist der öffentliche nDPI-4.6-DNS-Dissector:

- https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/dns.c
- https://github.com/ntop/nDPI/blob/4.6/src/include/ndpi_typedefs.h
- https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-risks.h

In der Answer-Schleife ruft nDPI `ndpi_check_dns_type()` nur dann auf, wenn
sein lokaler `found`-Zustand noch false ist. Dieser Zustand wird beim ersten
verwertbaren PTR-Record, bei einem A-Record mit exakt vier RDATA-Bytes oder
bei einem AAAA-Record mit exakt 16 RDATA-Bytes gesetzt. CNAME setzt `found`
nicht. A/AAAA mit abweichender RDATA-Länge setzen `found` ebenfalls nicht.
Nach dem ersten gefundenen PTR/A/AAAA werden spätere Answer-Typen für diese
obsolete-Record-Risikoregel nicht mehr geprüft.

Das ist mehr als ein reiner Response-Guard: Ein Paket kann mehrere Answer-RRs
enthalten, und die Reihenfolge der Records beeinflusst, ob
`DNS_SUSPICIOUS_TRAFFIC` gesetzt wird.

## Go-Implementierung

`dns_wire.go` sammelt `answerTypesBeforeAddress`. Die Aufzeichnung erfolgt vor
der Verarbeitung des jeweiligen RR, weil auch nDPI den aktuellen Typ vor der
Prüfung seines RDATA gegen `found` prüft. Nach dem RR wird `found` entsprechend
der Referenzregeln gesetzt:

- PTR beendet die weitere Typprüfung, sobald RDLENGTH innerhalb der Nachricht
  liegt.
- A beendet sie bei exakt vier RDATA-Bytes.
- AAAA beendet sie bei exakt 16 RDATA-Bytes.
- CNAME sowie A/AAAA mit abweichender RDATA-Länge beenden sie nicht.

`native_dpi_dns.go` bewertet `DNS_SUSPICIOUS_TRAFFIC` nur anhand dieser
Teilsequenz. Die vorhandene Risiko-Abbildung, Netify-Risk-ID und
Severity-/Score-Berechnung bleiben unverändert; die Regel verhindert nur
Fehlalarme aus Answer-Records, die nDPI nach `found=true` nicht mehr prüft.

Es wird weiterhin nichts von nDPI oder Netifyd eingebunden oder gelinkt.
Der Build bleibt CGO-frei und nutzt keine Drittanbieter-Go-Module.

## Tests

`internal/traffic/native_dpi_dns_test.go` prüft:

- Obsolete RR vor einem späteren A-Record setzt das Risiko.
- Obsolete RR nach einem A-Record setzt das Risiko nicht.
- Dasselbe gilt nach einem AAAA-Record und einem PTR-Record.
- Obsolete RR nach CNAME wird weiter geprüft.
- A mit falscher RDATA-Länge setzt `found` nicht; ein folgendes obsolete RR
  wird daher noch geprüft.
- Bestehende DNS-RCODE-, Zero-TTL-, EDNS0-, Fragmentierungs-, QNAME- und
  bidirektionale Netify-Risiko-Tests bleiben erhalten.

## Dateien

- `go/internal/traffic/dns_wire.go`: exakte `found`-Gate-Metadatenfolge.
- `go/internal/traffic/native_dpi_dns.go`: obsolete Answer-RR-Risiko nur bis
  zum ersten gefundenen PTR/A/AAAA.
- `go/internal/traffic/native_dpi_dns_test.go`: RR-Reihenfolge-Positiv- und
  Negativtests.
- `VERSION`, OpenWrt-Paketrecipe, Prüfscripte und Build-Mocks: Go286 /
  Package-Version 286.

## Verifikation in diesem Lauf

- Gezielter RR-Reihenfolge-Test: **PASS**.
- DNS-/native-DNS-Risikotests: **PASS**.
- Breitere DNS-/DPI-Regressionen (DNS, native DPI, Registry, TLS-ALPN,
  QUIC/DoQ): **PASS**.
- Neue RR-Reihenfolge- und bestehende Zero-TTL-Flow-Race-Tests einzeln:
  **PASS**.
- Paketkompilierung aller Pakete (`go test ./... -run '^$'`), `go vet`,
  `go build` und `go mod verify`: **PASS**.
- OpenWrt-Rezeptvalidator: **PASS**.
- OpenWrt-Build/Prepare/Compile-Mock: Legacy-Go, versionierter Compiler und
  R7800-ARMv7 **PASS**; kein IPK erzeugt.
- R7800-SDK-Orchestrierungsmock: **PASS** (kein echter SDK-Build).
- Statische CGO-freie Linux-Builds: AMD64, ARM64, ARMv7 und MIPSLE-softfloat
  **PASS**.
- Vollständige `go test ./... -count=1`-Suite: in diesem Release-Lauf nicht
  vollständig ausgeführt.
- Echter OpenWrt-SDK-/IPK-Build, Routerinstallation und NSS/PPE-
  Hardwareabnahme bleiben offene Abnahme-Gates.

## Keine vollständige 1:1-Parität behauptet

Go286 ist eine eigenständige Go-Rekonstruktion ausgewählter nDPI-/Netifyd-
Verhaltensweisen. Die vollständige nDPI Detection API, alle Dissectoren,
Risiken, Kategorien und Protokolldatenbanken sowie das originale Netifyd-
Plugin-, Capture-, Conntrack-, Event- und vollständige Multi-Engine-Flowmodell
fehlen noch teilweise oder vollständig. Sie werden weiter in Go nachgebaut,
nicht über Linking oder Wrapper eingebunden.
