# Abnahme Go432

## Produktionscode

- `GOPROXY=off GOSUMDB=off go build ./...` – bestanden.
- `GOPROXY=off GOSUMDB=off go vet ./...` – bestanden.
- Testpaket-Kompilierung (`go test -c ./internal/traffic`) – bestanden.
- Gezielte Netify-Regressionsgruppe über `go test ./internal/traffic` – bestanden. Enthalten sind die neue `network_category`-Destination-only-Regression, Soft-Dissector-Ausdrücke und First-Match/App-/Protokoll-Overrides, Source-/Destination- und Local-/Other-IP-/MAC-/Port-Kriterien, TLS-Version/Cipher/ECH/JA4, Adressgruppen, Signaturdatei-Reloads, Domain-/IP-Signaturen, Kategorieindex und Kategorie-Reloads sowie Netify-Event-Serialisierung.

## OpenWrt

- Paket-Rezept-Verifier – bestanden (VERSION und PKG_VERSION 432 ausgerichtet).
- Dependency-Verifier – bestanden.
- SDK-Wrapper-Mocktest – bestanden; Mock-IPKs für SDK-Testtarget erzeugt.
- Separater Paket-Build-Mocktest – durch äußeres Zeitlimit während des ersten Host-AMD64-Buildpfads beendet; nicht als bestanden gewertet.
- Kein echter OpenWrt-SDK-/IPK-Build und kein Router-Live-Test.

## ARMv7

- Statischer Linux/ARMv7-EABI5-Cross-Build mit `CGO_ENABLED=0` – bestanden.
- Dateigröße: 6.488.216 Byte.
- SHA-256: `2408fec70aca1c64abd3cb4f8b8ab03d7a7785346e3b8c234ede5ee97657bc21`.
- Die Größe ist gegenüber Go431 unverändert. Kein CPU- oder Laufzeitgewinn wird behauptet.

## Abnahmegrenzen

- Die vollständige Testsuite wurde in dieser Runde nicht ausgeführt und wird nicht als bestanden markiert.
- Der separate Paket-Build-Mocktest wurde nicht abgeschlossen.
- Ein echter OpenWrt-SDK-/IPK-Build und ein Router-Live-Test stehen aus.
