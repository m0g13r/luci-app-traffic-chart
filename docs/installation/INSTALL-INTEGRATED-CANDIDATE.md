# Installation des Go405 Single-Path-/CPU-Hotpath-Kandidaten

Die aktuelle ARMv7-Binärdatei und die Voraussetzungen stehen in
`INSTALL-Go405-CPU-HOTPATH.md`.

Wichtig:

- Läuft auf dem Router bereits der Go405-Single-Path-Service aus diesem Quellstand, wird für das CPU-Hotpath-Update nur `/usr/bin/trafficchartd` ersetzt. Das init-Skript wird dafür nicht geändert.
- Läuft dort noch die klassische Variante mit separatem Capture-Prozess, muss zuerst die passende Single-Path-Konfiguration einschließlich `openwrt/trafficchart` aus diesem Paket installiert werden. Nicht nur die Binärdatei austauschen.
- Das Update ist ein Testkandidat, kein OpenWrt-IPK und keine produktiv abgenommene R7800-Version.

Für die Messmethodik und die ehrliche Einordnung der Resultate siehe
`BENCHMARK-Go405-HOTPATH.md` und `VALIDATION-Go405-CPU-HOTPATH.md`.
