# Abnahme Go420

## Inhalt

Go420 ergänzt die bisher nicht gesetzte nDPI-TLS-Risikokennung `NDPI_TLS_ALPN_SNI_MISMATCH`. Wenn die bestehende Missing-SNI-Prüfung greift, setzt ein angebotenes ALPN-Protokoll mit kleinem `h` als erstem Byte zusätzlich das Mismatch-Risiko. Die Tests decken die nDPI-case-sensitive-Regel, comma-getrennte ALPN-Tokens, die 255-Byte-Grenze, legacy ESNI ohne sichtbares SNI, die Unterscheidung zwischen fehlender und leerer ALPN-Extension und die bidirektionale Flow-Veröffentlichung ab. Go419s TLS-1.3-`NON_PQC_FLOW`-Erkennung bleibt enthalten.

## Verifizierte Prüfungen

- Gezielte ALPN/SNI-Parser- und Risikoregressionen: **PASS**
- Bidirektionale ALPN/SNI-Risikoveröffentlichung: **PASS**
- Gezielte TLS-1.3-`NON_PQC_FLOW`-, PQ-Hybrid-, HRR- und ServerHello-Regressionen: **PASS**
- `go build ./...`: **PASS**
- `go vet ./...`: **PASS**
- Compile-only aller Go-Testpakete (`go test ./... -run '^$'`): **PASS**
- Statischer Linux/ARMv7-EABI5-Cross-Build: **PASS** (Binary siehe `bin/trafficchartd-go420-armv7`)
- OpenWrt-Paket- und Abhängigkeits-Verifierskripte: **PASS**
- SDK-Wrapper-Mocktest: **PASS** (erstellt Mock-IPKs für die SDK-Zielarchitektur; kein echter OpenWrt-SDK-Build)

## Nicht abgenommen

- Vollständige `go test ./...`: vom Ausführungszeitlimit beendet; **kein PASS**
- vollständige 11-Architektur-Cross-Build-Matrix: vom Ausführungszeitlimit beendet; **kein PASS**
- echter OpenWrt-SDK-/IPK-Build: nicht ausgeführt; **kein PASS**
- privilegierter Router-/Live-Capture-, NSS- und CPU-A/B-Test: offen
- vollständige nDPI-/Netify-Agent-Parität: weiterhin offen

Die Abnahme bezieht sich ausschließlich auf die in Go420 ergänzte TLS-Risikoregel, den enthaltenen Go419-TLS-1.3-Schritt und die oben genannten Einzelprüfungen. Sie ist keine allgemeine DPI-Paritätsabnahme.
