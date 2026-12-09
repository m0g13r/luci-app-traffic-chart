# Go439 – Abnahmeprotokoll

## Ergebnis

Go439 verbessert die Lebensdauerverwaltung und die Größenwahl der gemeinsam
genutzten Conntrack-Payload-Arena. Cache-Commit, öffentliche `Flow`-Struktur,
NAT-/Reply-Semantik, DPI-Regeln, persistierte Map-Formate und Aggregator-
Schnittstellen bleiben unverändert.

## Retention und Speicher

| Prüfung | Ergebnis |
|---|---|
| Alte Generation nach erfolgreichem Commit von Payload-/Stringreferenzen lösen | Bestanden |
| Unveränderte Flows behalten weiterhin ihre benötigten alten Blöcke | Bestanden |
| Geänderte Flows halten keine veralteten Blöcke über den Spare-Cache fest | Bestanden |
| 64 aufeinanderfolgende einzelne Flow-Änderungen | 16.384 B Blockkapazität / 13.568 B Live-Payload |
| Fester 4-KiB-Vergleich für dasselbe Sparse-Muster | 262.144 B; 93,75 % mehr reserviert als Go439 |
| Große Payloads über 4 KiB | Exakt dimensionierte Einzelallokation, bestanden |
| Digest-Kollision und exakte Byteprüfung | Bestanden |
| Unvollständiger Dump / Commit-Rollback | Bestanden |
| NAT-/asymmetrische Reply-Tuples | Bestehende Regressionen bestanden |

## Go-Verifikation

| Prüfung | Ergebnis |
|---|---|
| Vollständige Go-Suite | 4.554 PASS, 6 SKIP, 0 FAIL; Exitcode 0 |
| `cmd/trafficchartd` | 26 PASS |
| `internal/traffic` | 4.528 PASS, 6 SKIP |
| `go build -p=1 ./...` | Bestanden |
| `go vet -p=1 ./...` | Bestanden |
| Conntrack-Regressionen | Bestanden |
| Arena-/Sparse-Churn-Regressionen | Bestanden |

Exakter Testaufruf:

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOMAXPROCS=4 \
  go test -json -p=1 ./... -count=1 -timeout=20m -parallel=4
```

## OpenWrt-Verifikation

| Prüfung | Ergebnis |
|---|---|
| OpenWrt-Paketrezept | Bestanden |
| OpenWrt-Dependency-Graph | Bestanden |
| SDK-Wrapper-Mock | Bestanden; Mock-IPKs mit Version 439 für `mipsel_24kc` |
| Package-Build-Mock | Bestanden; Legacy- und versionierter Host-Go-Pfad |
| Echter OpenWrt-24.10.6-SDK-/R7800-IPK-Build | Nicht ausgeführt |
| Router-Live-Test | Nicht ausgeführt |

Mock-IPKs und SDK-Skript-Mocks sind ausdrücklich kein Nachweis für ein echtes
R7800-IPK oder einen Lauf auf dem Gerät.

## Zielplattform und Binary

Zielprofil: Netgear R7800, OpenWrt 24.10.6, `ipq806x/generic`, Qualcomm
IPQ8065 / Cortex-A15, ABI `arm_cortex-a15_neon-vfpv4`. Paketversion: **439**.

ARMv7-Cross-Build: `GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0`, statisch
verlinktes ELF32 ARM EABI5, 6.488.216 Byte. SHA-256:
`8d3b660c8049d21fc677a9fa9079b80bd11e3f2a0990ae816c7633ac0574028a`.
Der Cross-Build ersetzt keinen SDK/IPK-Build oder Router-Live-Test.
