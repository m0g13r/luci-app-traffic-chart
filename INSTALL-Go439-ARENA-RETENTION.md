# Go439 – Installation und Upgrade

## Zielplattform

Netgear R7800 mit OpenWrt 24.10.6 (`ipq806x/generic`, Cortex-A15). Das lokale
ARMv7-Binary `bin/trafficchartd-go439-armv7` ist statisch gelinkt und für
`GOARM=7` erstellt.

## Vor dem Austausch

1. Traffic-Chart-Konfiguration und persistierte Daten sichern.
2. Laufenden Dienst beenden.
3. Bisheriges Daemon-Binary sichern.
4. SHA-256 von `bin/trafficchartd-go439-armv7` gegen die mitgelieferte
   `bin/trafficchartd-go439-armv7.sha256` prüfen.

## Laufzeit-/Datenformat

Go439 ändert ausschließlich interne Retention- und Blockgrößenverwaltung des
Conntrack-FASTPATH-Caches. Persistierte Map-Dateien, öffentliche `Flow`-Felder,
DPI-Erkennungsregeln, NAT-/Reply-Semantik und Aggregator-Schnittstellen ändern
sich nicht. Eine Datenmigration ist nicht erforderlich.

Das Binary ist ein ARMv7-Cross-Build, kein echter OpenWrt-SDK-Build. Für ein
R7800-IPK muss das Paket mit dem echten OpenWrt-24.10.6-SDK für
`ipq806x/generic` und die Geräte-ABI gebaut werden.

## Nach dem Austausch

1. Daemon starten und `logread` auf Start-/Conntrack-Fehler prüfen.
2. Live-Flow-Zähler, NAT-Verbindungen und DNS-/DPI-Erkennung kontrollieren.
3. Über mehrere Poll-Zyklen Cache-Stabilität und Speicherverhalten beobachten.
4. Bei Auffälligkeiten das gesicherte Binary zurückspielen.

Die lokale Softwareabnahme steht in `ABNAHME-Go439.md`. Ein echter SDK/IPK-
Build und ein Router-Live-Test wurden in dieser Umgebung nicht ausgeführt.
