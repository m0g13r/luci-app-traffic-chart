# Go436 – Abnahmeprotokoll

## Ergebnis

Go436 reduziert den Producer-Speicher des Capture-MAC-Tracks, ohne die
Conntrack-/DPI-Erkennung, den Aggregator-Snapshotvertrag oder die
Kompatibilitätsformate zu ändern.

## Änderungen und Semantik

| Bereich | Ergebnis |
|---|---|
| Capture-MAC-Key | Typisierter `netip.Addr`-/VLAN-Key statt String-Key plus Neben-Cache |
| Capture-MAC-Value | 80 Byte auf 32 Byte reduziert; nur MAC-Bytes und Ablaufzeit |
| VLAN-Semantik | Scoped/Unscoped-Fallback unverändert |
| Legacy-Datei | IP, MAC, optional VLAN weiter wie zuvor serialisiert |
| TTL/Eviction | 10-Minuten-TTL, Halbzeit-Refresh und 2.048-Zeilenlimit beibehalten |
| Aggregator | Snapshot-Map wird weiter direkt referenziert, keine Poll-Kopie |
| DPI-Regeln | Unverändert |

## Tests und Builds

| Prüfung | Ergebnis |
|---|---|
| `go build -p=2 ./...` | Bestanden |
| `go vet -p=2 ./...` | Bestanden |
| Capture-MAC Typed-Key-/TTL-Test | Bestanden |
| Capture-MAC VLAN-Datei-/Lookup-Tests | Bestanden |
| Capture-Metadata-Snapshot-/Aggregator-Test | Bestanden |
| Vollständige `internal/traffic`-Suite, `-count=1 -timeout=20m -parallel=4` | Bestanden: 4.516 PASS, 6 SKIP, 0 FAIL; 227,937 s; Exitcode 0 |
| `cmd/trafficchartd`-Tests | Bestanden: `go test ./cmd/... -count=1 -timeout=5m`; separat und nach dem vollständigen `internal/traffic`-Lauf ausgeführt. Damit sind beide von `go list ./...` gelisteten Go-Pakete geprüft; ein einzelner kombinierter `go test ./...`-Aufruf ist nicht als erfolgreich behauptet. |
| Mikrobenchmark Capture-MAC V4/V6 | 5 Läufe vor/nach; Medianwerte siehe `CHANGES-Go436.md` |
| `go build ./...` und `go vet ./...` | Bestanden |
| OpenWrt-SDK-Wrapper-Mock | Bestanden; erzeugte Mock-IPKs für `mipsel_24kc`, ausdrücklich kein realer R7800-Build |
| OpenWrt-Package-Build-Mock | Bestanden; Legacy-Host-Go/amd64 und versionierter Host-Go/arm Buildpfad geprüft, erzeugt selbst kein IPK |
| OpenWrt-Zielmatrix-Selbsttest | Unvollständig; äußerer Zeitlimitabbruch während der Cross-Target-Matrix (zuletzt `loongarch64`), daher kein PASS-Status |
| Echter OpenWrt-SDK-/IPK-Build | Nicht als bestanden gewertet; passendes R7800-SDK und Toolchain müssen real verfügbar sein |
| ARMv7-Binary | Bestanden: statisch gelinkt, `GOOS=linux GOARCH=arm GOARM=7`, 6.488.216 Byte |
| Router-Live-Test | Nicht durchgeführt; kein freigegebener R7800-Zugang in dieser Umgebung |

## Speicher-Messung

Go-Layoutmessung: `captureMACEntry` 80 → 32 Byte. Der Inline-Datenumfang der
zwei bisherigen Map-Paare sank rechnerisch von rund 144 auf 64 Byte pro
Zuordnung (Map-Bucket-Overhead und dynamische String-Backing-Arrays nicht
enthalten). Dies ist keine direkte RSS-Messung.

## Zielplattform und Upgrade

Bekanntes Zielprofil: Netgear R7800, OpenWrt 24.10.6, `ipq806x/generic`,
Qualcomm IPQ8065 / Cortex-A15, ABI `arm_cortex-a15_neon-vfpv4`.
OpenWrt-Paketversion: **436**. Persistierte Map-Formate wurden nicht geändert;
eine Datenmigration ist nicht erforderlich.

## Go436 Release-Artefakt

- Binary: `bin/trafficchartd-go436-armv7`
- SHA-256: `bin/trafficchartd-go436-armv7.sha256`
- Buildziel: Linux ARMv7 (`GOARM=7`); das ist ein Cross-Build-Nachweis, kein Test auf dem R7800.
