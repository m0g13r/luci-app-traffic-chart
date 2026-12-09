# Paritätsmatrix Go409

| Bereich | Go409-Stand | Grenze |
|---|---|---|
| Blizzard TCP-Heuristik | Ausführung nach spezifischeren generischen TCP-Erkennern verschoben | Breite Hearthstone-Längenfeldheuristik bleibt eine Signaturheuristik |
| OpenFlow-Fehlklassifizierung | Testvektor `06 01 00 08 00 00 00 00` wird als OpenFlow klassifiziert | Keine vollständige OpenFlow-v1.5-Zustandsmaschine |
| Go408 Netify-ID-Fix | WoW 76, Blizzard 433, Xbox 47; ID 221 nicht mehr Blizzard | Aktueller Netify-Katalog wurde für diese IDs herangezogen; keine vollständige automatische Katalogsynchronisierung |
| Blizzard UDP BPF | Ports 1119/3724/8085 als IPv4-/IPv6-UDP-Kandidaten | Kein allgemeines UDP-Port-Opening |
| BPF→DPI→Flow-Map | Go408-Regressionen verfolgen WoW-TCP und Rumble-UDP bis in die Flow-Map | Kein privilegierter AF_PACKET-Live-Test |
| Tests | Fokussierte Gruppe mit 676 Top-Level-Funktionen bestanden; 2.203 Pass-Ereignisse, keine Fehler; Domain-Updater-SIGTERM- und SIGKILL-Unterfälle separat bestanden | Vollständige `go test ./...`-Suite nicht abgeschlossen |
| Build-/Paketprüfung | `go build ./...`, `go vet ./...`, statischer ARMv7-Daemonbuild und OpenWrt-Rezeptprüfer bestanden | OpenWrt-Mock-Build wurde durch Zeitlimit beendet; kein echter SDK-/IPK-Build |
| Zielhardware | Keine Aussage | R7800-Livebetrieb, NSS-/Kernelintegration, Capture-Drops und CPU unter Last noch zu testen |

Die Matrix unterscheidet implementierte Parser-/Policy-Funktionen von echter
Protokollparität. Die Native-DPI-Engine ist eine eigenständige Go-Implementierung
und kein vollständiger nDPI- oder Netify-Agent-Ersatz.
