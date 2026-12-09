# Portierungs- und Testaudit Go416

## Quelländerungen

- `native_dpi.go`: pro Flow beobachtete TCP-Handshakezeiten, HTTP-Antwortstatus und Integration von SlowDoS/Slowloris in die Risiko-Bits und beidseitige Flow-Publikation.
- `ndpi_risks.go`: nDPI-6.0-Risiko-Bitpositionen ergänzt; unverifizierte Netify-Risk-Mappings bleiben explizit ohne ID.
- `native_dpi_go416_freefire.go`: zustandsbehafteter TCP-Prüfer, UDP-Signatur, begrenzte TCP-Paketanzahl und separater Retransmission-Fingerprint-Cache.
- `native_dpi_go416_risks_test.go`: Positiv-/Negativtests für Risiko-Schwellen, HTTP-Response, Discord Mapping/SNI, Free Fire TCP/UDP und Flow-Map-Publikation.
- `native_dpi_go415_protocols.go`, `ndpi_compat.go`, `native_dpi_content_match.go`: Discord-Call-/Free-Fire-/Discord-/GitHub-Metadaten und Hostzuordnungen.
- `VERSION`, OpenWrt Makefile und Release-Verifier: auf Go416 / PKG_VERSION 416 synchronisiert.

## Testmatrix

| Prüfung | Status | Hinweis |
|---|---|---|
| `go test ./internal/traffic -run 'TestGo416|TestGo415|…' -count=1` | Bestanden | fokussierte neue und verwandte DPI-Regressionen |
| SlowDoS-Handover-Grenzen | Bestanden | >1,5 s, exakte Grenze, Out-of-Order |
| Slowloris | Bestanden | >3 s, vollständiger Handshake, HTTP-Methode, keine Antwort |
| HTTP-Response-Unterdrückung | Bestanden | erkannte Antwort blockiert Slowloris-Risiko |
| Discord Call | Bestanden | Request/Response-Richtung, unerwartete Antwort verworfen |
| Free Fire TCP/UDP | Bestanden | Marker, Ports, Setup, Midstream, Retransmission und Paketlimit |
| Free Fire Reverse-Tuple-Publikation | Bestanden | Flow-Map-Lookup in beiden Richtungen |
| `go build ./...` | Bestanden | CGO-freier nativer Build |
| `go vet ./...` | Bestanden | keine gemeldeten Vet-Fehler |
| `go test ./... -run '^$' -count=1` | Bestanden | alle Testdateien werden kompiliert; Testfunktionen nicht ausgeführt |
| statischer ARMv7-EABI5-Build | Bestanden | ELF 32-bit ARM, statisch gelinkt |
| OpenWrt-Paket-/Dependency-Verifiers | Bestanden | Rezept- und Abhängigkeitsprüfungen, kein SDK/IPK-Build |
| vollständige `go test ./...`-Suite | Offen | vorheriger begrenzter Lauf zeigte All-Port-Default-Testfehler und DNS-Seed/BusyBox-Testhänger |
| OpenWrt-Verifierskripte | Bestanden | Rezept- und Dependency-Verifier; kein SDK/IPK-Build |
| OpenWrt SDK/IPK, Router Live Capture | Offen | hier nicht durchführbar |
| echte Netify-v5-Community-Datei | Offen | keine installierte Datei in gelieferten Quellen |

## Abgrenzung

Go416 ist eine eigenständige Go-Implementierung mit ausgewählten nDPI-6.0-Regeln. Es ist weder ein vollständiger nDPI-6.0-Port noch eine komplette Netify-Agent-v5-Implementierung. Die Version wurde bewusst nicht als „1:1-Parität“ bezeichnet.
