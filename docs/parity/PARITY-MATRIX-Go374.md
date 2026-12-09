# Go374 – Runtime-Ersatz / Paritätsmatrix

| Bereich | Go374-Verhalten | Grenze / Abnahme |
|---|---|---|
| Prozessmodell | Aggregator, nativer Go-Capture, optional Reverse-DNS und Domain-Updater unter procd | Kein separater Netifyd-/Apps-Leser |
| Paketaufnahme | Ein `trafficchartd capture` verarbeitet App-, DNS- und TLS/SNI-Beobachtung | Erfordert sichtbaren Verkehr auf dem konfigurierten Capture-Interface; verschlüsselte/verborgene Metadaten bleiben unerkennbar |
| DPI | Eigene Go-Engine und portierte nDPI-inspirierte Detektoren | Kein `libndpi`-Link; keine vollständige nDPI-Parität behauptet |
| Startup-Vertrag | 6 Felder, ohne Netify-Verfügbarkeits- oder Socket-Feld | Init-Skript erwartet genau sechs Felder |
| Netifyd-Sockets | Keine Erkennung, kein Verbindungsaufbau, kein Start/Restart | Ausgehender optionaler Netify-kompatibler Flow-Socket bleibt Export-Adapter |
| Capture-Filter | Traffic Chart ändert keine Netifyd-UCI-Optionen | Traffic Chart filtert seinen eigenen AF_PACKET-Capture-Pfad |
| Legacy `apps.map` | Alte Snapshots werden beim Start entfernt; keine aktive Netifyd-Streamversorgung | Read-only Parser-/Parity-Code bleibt erhalten |
| Kataloge | Netify-kompatible Textformate unter `/etc/trafficchart/...` | Optionale importierte Signaturdaten; keine Laufzeitabhängigkeit vom Netify-Agent |
| Tests | Fokussierte Service- und Startpfadtests | Vollsuite/echtes SQLi-Verhalten, SDK-/IPK-Build und Router-Hardwaretest nicht bestätigt |
| Mindestplattform | OpenWrt 24.10, Go-Modul `go 1.22` | Unverändert |

Siehe `CHANGES-Go374.md`.
