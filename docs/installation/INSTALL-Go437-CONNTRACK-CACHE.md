# Go437 – Installation und Upgrade

## Zielgerät

Netgear R7800 mit OpenWrt 24.10.6 (`ipq806x/generic`, Cortex-A15).
Das Binary `bin/trafficchartd-go437-armv7` ist für Linux ARMv7 (`GOARM=7`)
gebaut und statisch gelinkt.

## Vor dem Austausch

1. Bestehende Traffic-Chart-Konfiguration und persistierte Daten sichern.
2. Laufenden Dienst beenden.
3. Das bisherige Binary sichern und die SHA-256-Prüfsumme des neuen Binaries
   lokal prüfen.

## Installation

Das Go437-Binary ersetzt ausschließlich den Daemon. Persistierte Map-Dateien
und die öffentliche `Flow`-Schnittstelle ändern sich nicht. Es ist keine
Datenmigration erforderlich.

Das konkrete OpenWrt-IPK wurde in dieser Umgebung nicht mit dem echten
R7800-SDK gebaut; die SDK- und Paket-Skriptprüfungen waren Mocktests. Für eine
IPK-Installation muss Go437 durch das echte OpenWrt-24.10.6-SDK für
`ipq806x/generic` mit der Geräte-ABI gebaut werden.

## Nach dem Austausch

1. Dienst starten.
2. `logread` auf Start-/Conntrack-Fehler prüfen.
3. Live-Flow-Zähler, NAT-Verbindungen und DNS-/DPI-Erkennung kontrollieren.
4. Bei Auffälligkeiten Binary zurücksetzen und gesicherte Konfiguration
   wiederherstellen.

Die lokal bestandenen Softwaretests sind in `ABNAHME-Go437.md` dokumentiert.
Ein Router-Live-Test wurde nicht ausgeführt.
