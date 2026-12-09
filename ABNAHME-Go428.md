# Go428 – Abnahme Quellcode-Bereinigung

## Ergebnisübersicht

| Prüfung | Ergebnis |
|---|---|
| `gofmt` für Go-Quellen | Bestanden |
| `go build ./...` | Bestanden |
| `go vet ./...` | Bestanden |
| Gezielte Regressionstests | Bestanden (siehe unten) |
| OpenWrt-Paketverifier | Bestanden |
| OpenWrt-Dependency-Verifier | Bestanden |
| SDK-Wrapper-Mocktest | Bestanden; Mock erzeugte Paketartefakte |
| Statischer ARMv7-EABI5-Build | Bestanden |
| Vollständiges `go test ./...` | Nicht abgeschlossen: äußeres Ausführungszeitlimit nach 210 Sekunden |
| Echter OpenWrt-SDK-/IPK-Build | Nicht ausgeführt |
| Live-Router-Abnahme | Nicht ausgeführt |

## Gezielte Tests

Folgende gezielte Tests liefen erfolgreich:

- `TestPacketSocketTimestampUsesKernelTimespec`
- `TestQUICInitialKeysMatchRFCVectors`
- `TestBuildNFTDSCPSetExpressionsEncodeIPv4AndIPv6`
- `TestHistoryWritesOrderedOneBucketPerLine`
- `TestParseTCQdiscMessageAndStats`

Der CLI-Pakettest lief im vollständigen `go test ./...`-Aufruf erfolgreich (`traffic-chart-go/cmd/trafficchartd`). Das interne Paket `internal/traffic` lieferte im vollständigen Aufruf innerhalb des äußeren Zeitlimits kein abgeschlossenes Ergebnis. Daher wird die vollständige Testsuite nicht als bestanden ausgewiesen.

## Paketprüfungen

Erfolgreich ausgeführt:

- `./scripts/verify-openwrt-package.sh`
- `./scripts/verify-openwrt-dependencies.sh`
- `./scripts/test-openwrt-sdk-script.sh`

Der SDK-Skript-Test verwendet einen Mock und ersetzt keinen echten Build im OpenWrt-SDK.

## ARMv7-Binary

Datei: `bin/trafficchartd-go428-armv7`

- Format: statisch gelinkt, Linux ARM 32-bit EABI5, Go-Build ohne CGO
- Größe: 7.662.864 Byte
- SHA-256: `690270d495fa1e432c2d4f287307ac0f1efe970bd11ab046d21e7fc2bcc31c3b`

Die Größe ist identisch mit dem Go427-Binary. Die Bereinigung ist eine Quellcodewartung; es wird kein Binärgrößen- oder Laufzeitgewinn behauptet.

## Abnahmegrenzen

Go428 wurde lokal gebaut und mit gezielten Tests sowie OpenWrt-Verifierskripten geprüft. Die vollständige Go-Testsuite wurde durch das äußere Zeitlimit beendet und bleibt offen. Ein realer OpenWrt-SDK-/IPK-Build und ein Test auf einem Router wurden nicht durchgeführt.
