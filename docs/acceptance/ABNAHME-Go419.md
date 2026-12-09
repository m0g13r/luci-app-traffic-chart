# Abnahme Go419

## Inhalt

Go419 ergänzt die TLS-1.3-Risikokennung `NDPI_NON_PQC_FLOW` aus dem aktuellen nDPI-Entwicklungszweig. Das Risiko wird auf einen Flow begrenzt, für den sowohl ein ClientHello als auch ein finales ServerHello mit sichtbarer nicht-PQ Key-Share-Gruppe vorliegt. RFC-10024-Hybridgruppen werden ausdrücklich als PQ erkannt. HelloRetryRequest allein löst weder das Risiko noch das Ende der Extra-Packet-Inspektion aus.

## Verifizierte Prüfungen

- Gezielte TLS-Parser-/Risikoregressionen: **PASS**
- Bidirektionale Veröffentlichung von `NDPI_NON_PQC_FLOW`: **PASS**
- PQ-Hybrid-, TLS-1.2-, Server-only-, fehlende-Key-Share-, fehlerhafte-Key-Share- und HRR-Negativfälle: **PASS**

## Nicht abgenommen

- Vollständige `go test ./...`: in dieser Umgebung begonnen, vom Ausführungszeitlimit beendet; **kein PASS**
- `go build ./...`: **PASS**
- `go vet ./...`: **PASS**
- statischer Linux/ARMv7-EABI5-Cross-Build: **PASS** (Binary siehe `bin/trafficchartd-go419-armv7`)
- Compile-only aller Go-Testpakete (`go test ./... -run '^$'`): **PASS**
- OpenWrt-Paket- und Abhängigkeits-Verifierskripte: **PASS**
- SDK-Wrapper-Mocktest (`test-openwrt-sdk-script.sh`): **PASS**
- echter OpenWrt-SDK-/IPK-Build: nicht ausgeführt; **kein PASS**
- privilegierter Router-/Live-Capture-, NSS- und CPU-A/B-Test: offen
- vollständige nDPI-/Netify-Agent-Parität: weiterhin offen

Die Abnahme bezieht sich ausschließlich auf die in Go419 ergänzte TLS-Risikoregel und die dokumentierten gezielten Regressionen.
