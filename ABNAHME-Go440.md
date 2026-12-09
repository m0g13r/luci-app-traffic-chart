# Go440 – Abnahmeprotokoll

## Ergebnis

Go440 ergänzt eine Hysterese zur Rückgabe von Map- und Slice-Kapazitäten nach
großen Conntrack-Spitzen. Nach einem vollständigen Dump wird die aktive Map bei
einem mindestens 4-fachen Rückgang ab mindestens 1.024 zuvor beobachteten
Einträgen neu aufgebaut; die alte Generation kann ihre überdimensionierten
Maps und Arrays vollständig abgeben. Bei normalen Schwankungen bleibt die
Wiederverwendung erhalten.

## Neue Speicher-/Kapazitätsregressionen

| Prüfung | Ergebnis |
|---|---|
| Cache-Spitze 4.096 → neuer Snapshot 32 | Bestanden |
| Aktive `values`-Kapazität danach | höchstens 40 |
| Aktive `replies`-Kapazität danach | höchstens 40 |
| Alte Spare-Generation nach Commit | Map und Backing-Arrays `nil` |
| Kleine Schwankung 512 → 400 | Kapazitäten bleiben erhalten |
| Vorherige Payload-/Arena-Referenztests | Bestanden |
| Fehlgeschlagene/unvollständige Dumps | bestehende Rollback-Regressionen enthalten |

Die Werte belegen Go-Objekt-/Cache-Kapazität, nicht unmittelbar den
Prozess-RSS. Die Go-Runtime kann freigegebene Heap-Seiten für spätere
Allokationen zurückhalten.

## Go-Verifikation

| Prüfung | Ergebnis |
|---|---|
| Vollständige Go-Suite | **4.558 PASS, 6 SKIP, 0 FAIL**, Exitcode 0 |
| `cmd/trafficchartd` Testereignisse | 27 PASS |
| `internal/traffic` Testereignisse | 4.531 PASS, 6 SKIP |
| Gezielte neue Cache-/Conntrack-Regressionen | Bestanden |
| `go build -p=1 ./...` | Bestanden |
| `go vet -p=1 ./...` | Bestanden |

Exakter Testaufruf:

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOMAXPROCS=4 \
  go test -json -p=1 ./... -count=1 -timeout=20m -parallel=4
```

## OpenWrt-Verifikation

| Prüfung | Ergebnis |
|---|---|
| Paketversion / `VERSION`-Abgleich | Bestanden, Go440 / 440 |
| OpenWrt-Paketrezept | Bestanden |
| Dependency-Graph | Bestanden |
| SDK-Wrapper-Mock | Bestanden; Mock-IPKs Version 440 für `mipsel_24kc` und `all` |
| Package-Build-Mock, Legacy Host/amd64 | Sublauf abgeschlossen |
| Package-Build-Mock, versionierter Host/ARM | Nicht abgeschlossen; äußerer Zeitlimitabbruch |
| Gesamter Package-Build-Mock | **Nicht als bestanden gewertet** |
| OpenWrt-Target-Matrix | Nicht ausgeführt |
| Echter OpenWrt-24.10.6-SDK-/R7800-IPK-Build | Nicht ausgeführt |
| Router-Live-Test | Nicht ausgeführt |

Die SDK-Wrapper-Mock-IPKs sind keine echten SDK-Builds und kein Nachweis für
einen R7800-Installationslauf.

## Binary und Zielprofil

Zielprofil bleibt Netgear R7800, OpenWrt 24.10.6, `ipq806x/generic`, Qualcomm
IPQ8065 / Cortex-A15, ABI `arm_cortex-a15_neon-vfpv4`. Paketversion: **440**.

Gebaut wurde ein statisches Linux-ARMv7-Binary mit `CGO_ENABLED=0`,
`GOOS=linux`, `GOARCH=arm`, `GOARM=7`: ELF32 ARM EABI5, 6.488.216 Byte.
SHA-256:

`03b1aa3a2af45baf49178416db118cb30b47d44b2cad09fdac68d360540cf318`

Der ARM-Cross-Build ersetzt keinen echten OpenWrt-SDK-/IPK-Build oder
Router-Live-Test.
