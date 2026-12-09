# Abnahme Go417

## Änderungen

- All-Port-Capture-Default bei leerem `NATIVE_DPI_ALL_PORTS` korrigiert; explizit ungültige nichtleere Overrides bleiben erkennbar.
- DNS/TCP-Seed-Fixture effizienter gebündelt, ohne die 40 deterministischen Seeds oder Modi zu entfernen.
- Domain-Updater-E2E-Tests vom externen GitHub-Netzwerk entkoppelt; der Produktionsendpunkt und der logische Quellenname bleiben unverändert.
- Risikobitmap-Negativtest auf nDPI-6.0-`NDPI_MAX_RISK` korrigiert.
- Versionen synchronisiert: `VERSION=Go417`, OpenWrt `PKG_VERSION=417`.

## Abnahmeergebnisse

| Prüfung | Ergebnis |
|---|---|
| `go test ./... -count=1 -timeout=160s` | PASS |
| `go build ./...` | PASS |
| `go vet ./...` | PASS |
| Compile-only-Testpakete | PASS |
| OpenWrt-Paketverifier | PASS |
| OpenWrt-Abhängigkeitsverifier | PASS |
| ARMv7 EABI5 statisch | PASS |
| Echter OpenWrt SDK/IPK-Build | Nicht ausgeführt |
| Privilegierter Router-Live-Capture | Nicht ausgeführt |
| Live-Netify-v5-Datensatztest | Nicht ausgeführt |

## Freigabestatus

Go417 ist ein vollständig getesteter Go-Quell- und Cross-Build-Stand. Er ist weiterhin keine vollständige nDPI-6.0-/Netify-Agent-v5-Parität und wurde nicht als OpenWrt-IPK auf einem Router installiert oder live getestet.
