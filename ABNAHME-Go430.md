# Go430 – Abnahmeprotokoll

## Build und statische Prüfung

| Prüfung | Ergebnis |
|---|---|
| `GOPROXY=off GOSUMDB=off go build ./...` | Bestanden |
| `GOPROXY=off GOSUMDB=off go vet ./...` | Bestanden |
| Gezielt: FlowRow-Schema und Sortierung von `top_flows` | Bestanden |
| Gezielt: Poll-/Snapshot-Flow-Regressionen | Bestanden |
| BusyBox-Parität: Netify-gelabelte Flows | Bestanden – `TestAggregatorSeedTotalsWithNetifyLabelsMatchShippedTrafficchartAggUnderBusyBox` |
| Gezielt: Netify-Soft-Dissector-/Category-Regressionen | Bestanden |
| Gezielt: Netify-Event-NDJSON, NAT-/Flow-Felder | Bestanden |
| Gezielt: SSH-HASSH-/Host-Key- und GTP-Regressionen | Bestanden |
| Statischer Linux/ARMv7-EABI5-Build | Bestanden – statisch gelinkt, 6.488.216 Byte |
| OpenWrt-Paketverifier | Bestanden – Ausgabe und Erwartungsstand auf Go430 aktualisiert |
| OpenWrt-Dependency-Verifier | Bestanden |
| OpenWrt-SDK-Wrapper-Mocktest | Bestanden – SDK-Mock-IPKs für mipsel_24kc erzeugt, kein echter SDK-Build |
| OpenWrt-Paket-Build-Mocktest | Bestanden – legacy-/versionierter Host-Go-Pfad, amd64-/ARM-Zweig; kein IPK erzeugt |
| Shell-Syntax `sh -n scripts/*.sh` | Bestanden |

## Nicht vollständig abgenommen

- `go test ./... -run '^$'` wurde während der Testpaket-Kompilierung durch das
  äußere Laufzeitlimit beendet. Das ist kein erfolgreicher Compile-only-Lauf.
- Der vollständige Lauf `go test ./... -count=1` wurde nicht abgenommen.
- Ein vollständiger OpenWrt-SDK-/IPK-Build und ein Router-Live-Test wurden
  nicht durchgeführt.

## ARMv7-Artefakt

`bin/trafficchartd-go430-armv7` ist ein statisch gelinktes Linux/ARM-EABI5-
Binary mit 6.488.216 Byte. SHA-256:

`5780a3a6e2e630117edb825628f5c5c85504ba694c4bb874085c03f06a8f9203`

Die Dateigröße entspricht Go429; aus dieser Bereinigung wird kein Binary-
Größenvorteil abgeleitet.

## Schnittstellenänderung

`top_flows` enthält nur noch die elf vom TrafficChart-Frontend und CSV-Export
verwendeten Felder. Netify-/DPI-Metadaten bleiben im optionalen Netify-Event-
Stream erhalten. Externe Verbraucher undokumentierter `top_flows`-Felder sind
von der Schema-Reduktion betroffen.
