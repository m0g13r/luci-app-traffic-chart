# Go408 – End-to-End-Audit und lokale Abnahme

## Gefundene Integrationsfehler in Go407

1. **Falsche Netify-Protokoll-IDs:** Go407 registrierte WorldOfWarcraft als 47 und Blizzard als 221. Der aktuelle offizielle Netify-Katalog führt World of Warcraft als 76, Blizzard als 433 und Xbox als 47. Die alten Werte wirkten sich auf Registry, numerische Policy-Selectoren und Fallback-Anzeigenamen aus.
2. **Warcraft-Rumble-UDP erreichte die DPI-Engine nicht:** Die Rumble-Erkennung war in Unit-Tests direkt auf `networkPacket` getestet, die zugehörigen Kandidatenports 1119/3724/8085 fehlten aber in der Produktions-UDP-Portliste des Classic-BPF-Filters.

## Umgesetzte Korrekturen

- Netify-Konstanten und Registry korrigiert: WorldOfWarcraft=76, Blizzard=433; beide bleiben auf nDPI-Detektor 213 abgebildet.
- Fallback-Anzeigenamen aktualisiert: 47=XBOX, 76=WORLDOFWARCRAFT, 433=BLIZZARD; die falsche Zuordnung 221=BLIZZARD entfernt.
- Alte numerische Selektoren 47/221 können die Blizzard/WoW-Erkennung nicht mehr einschalten.
- UDP-Capture-Kandidaten 1119/3724/8085 für IPv4 und IPv6 ergänzt; DPI-Signaturprüfung bleibt obligatorisch.
- BPF→Parser→DPI→Flow-Map-Integrationstests für WoW-TCP und Warcraft-Rumble-UDP ergänzt.
- Quell-/Paketversion auf Go408/408 angehoben; Versionsprüfer und Go408-Dokumentation aktualisiert.

## Lokale Prüfergebnisse

| Prüfung | Ergebnis |
|---|---|
| Gezielte Go408-/Registry-/Blizzard-/BPF-Tests | Bestanden |
| Kompilierung aller Go-Testpakete (`go test ./... -run '^$'`) | Bestanden |
| Build aller Go-Pakete (`go build ./...`) | Bestanden |
| Statischer Linux/ARM/GOARM=7-Daemon-Cross-Build | Bestanden |
| `scripts/verify-openwrt-package.sh` inkl. Abhängigkeitsprüfung | Bestanden |
| Vollständige Laufzeittestsuite (`go test ./... -count=1`) | Zeitlimit nach 300 Sekunden; nicht als bestanden gewertet |
| `scripts/test-openwrt-package-build.sh` | Zeitlimit während des isolierten Mock-Builds; nicht als bestanden gewertet |
| `go vet ./...` | In dieser Abnahme nicht abgeschlossen |
| Echter OpenWrt-SDK-/IPK-Build | Nicht durchgeführt |
| Privilegierter AF_PACKET-Live-Capture / Router-Hardwaretest | Nicht durchgeführt |

## Externe Referenz

Netify Protocol Catalog (abgerufen am 2026-12-03):

- https://www.netify.ai/documentation/agent/protocols/catalog/world-of-warcraft
- https://www.netify.ai/documentation/agent/protocols/catalog/blizzard
- https://www.netify.ai/documentation/agent/protocols/catalog

Die Go408-BPF-/DPI-Tests belegen die Paketverarbeitung in den lokalen Funktionen und die Veröffentlichung in der internen Flow-Map. Sie belegen keinen Kernel-Live-Capture auf dem Zielrouter.
