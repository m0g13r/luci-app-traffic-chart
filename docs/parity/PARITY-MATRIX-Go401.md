# Go401 – Router-Buildstatus

| Bereich | Status | Nachweis / Grenze |
|---|---|---|
| Go-Quellstand | Go401 | SACK-Typdefinitionen für Parser und Deferred-Reset-Pfad ergänzt |
| Zielplattform | gebaut | Linux/ARM EABI5, `GOARCH=arm`, `GOARM=7`, CGO aus |
| Router-Ziel | passt zur gemeldeten Plattform | Netgear R7800, OpenWrt 24.10.6, ipq806x/generic, `arm_cortex-a15_neon-vfpv4` |
| Drittanbieter-Go-Modul | lokal/offline vorbereitet | `libinjection-go` v0.2.2 aus lokalem Proxy geladen, go.sum geprüft, SQLi-Hardening-Patch angewandt |
| Binärformat | geprüft | ELF32 ARM, statisch gelinkt, kein ELF-Interpreter |
| OpenWrt SDK/IPK | offen | SDK-Build nicht ausgeführt; das ausgelieferte Artefakt ist zunächst nur das Test-Binary |
| Router-Konfigurationstest | ausstehend | `trafficchartd --check-config` ist der nächste sichere Schritt |
| Live-Capture / Dauerbetrieb | ausstehend | Noch kein zweiter Daemon neben dem laufenden Dienst starten |
| Vollständige nDPI-/Netify-Parität | offen | Siehe `PARITY-MATRIX.md` und `PORTIERUNGS-AUDIT-Go400.md` |

Die Kompilierung ist ein echter ARMv7-Cross-Build mit Go 1.23.2, aber kein
OpenWrt-SDK-/IPK-Build und kein Hardwaretest.
