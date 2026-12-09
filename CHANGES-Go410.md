# Go410 – Netify-Protokollnamen an den veröffentlichten Katalog angleichen

Go410 korrigiert die Soft-Dissector-Fallback-Tabelle für Netify-Protokollnamen.
Die bisherige Tabelle enthielt zahlreiche falsch zugeordnete IDs. Dadurch
konnten Netify-Flow-Events bzw. Soft-Dissector-Metadaten einen falschen
Protokollnamen erhalten, obwohl die numerische Protokoll-ID aus dem Event
unverändert blieb.

## Korrekturen

Die Fallback-Tabelle enthält nun nur noch veröffentlichte Katalog-IDs, die
nicht bereits durch die native DPI-Registry benannt werden. Nicht gelistete,
freie oder unbekannte IDs werden nicht mehr mit einem geratenen Namen
versehen. Beispiele:

| Netify-ID | Go409-Fallback | Go410 |
|---:|---|---|
| 15 | AFP | X-Windows Display |
| 22 | PPTP | Direct Download Link |
| 28 | VNC | VMware |
| 114 | Postgres | Microsoft SQL Server |
| 115 | MySQL | PPTP |
| 174 | XBOX | Real Time Messaging |
| 226 | Riot Games | Git |
| 235 | Pinterest | CSGO |
| 244 | DNP3 | DTLS |
| 225 | EpicGames | kein Katalogeintrag / unbekannt |
| 432 | kein Eintrag | Nexon |

Die interne XDMCP-Erkennung bleibt erhalten. Der Detektor ordnet Netify-ID 15
nun mit dem aktuellen Kataloglabel `X-Windows Display` zu. Die bisherigen
`XDMCP`-Policy-Angaben bleiben als Alias erhalten; zusätzlich werden
`X-WINDOWS_DISPLAY` und `X-Windows-Display` angenommen.

Die IDs 433 (Blizzard), 434 (LagoFast) und 435 (GearUP) werden bereits von der
nativen Registry abgedeckt; die redundanten Fallback-Zuordnungen wurden
entfernt. World of Warcraft 76 und Xbox 47 behalten ihre Registry-/Fallback-
Zuordnungen zum korrekten Label.

## Regressionen

`netify_catalog_go410_test.go` prüft repräsentative Protokollnamen über die
Soft-Dissector-Displayfunktion, die korrekten X-Windows-Display-Aliase und eine
Reihe nicht gelisteter IDs, die keinen Legacy-Fantasienamen mehr erhalten
müssen. Die bisherige Testannahme `225 = EPICGAMES` wurde entfernt.

## Prüfungen

Die vollständige `go test ./... -count=1`-Suite besteht (196,353 Sekunden,
Exit-Code 0). `go build ./...`, `go vet ./...`, der statische ARMv7-Daemon-
Cross-Build sowie `verify-openwrt-package.sh` und
`verify-openwrt-dependencies.sh` bestehen ebenfalls.

## Release-Metadaten

`VERSION` und OpenWrt `PKG_VERSION` stehen auf **Go410 / 410**. Der
OpenWrt-Rezeptprüfer kontrolliert diese Bindung weiterhin explizit.

## Grenzen

Die Zuordnung folgt dem aktuell veröffentlichten Netify-Protokollkatalog und
ist keine automatische Live-Synchronisierung der Netify Protocol API. Die
öffentliche API-Dokumentation beschreibt einen versionsbezogenen API-Filter,
setzt für den API-Zugriff jedoch einen Schlüssel voraus. Für abweichende
Netify-Agent-Versionen ist daher ein versionsspezifischer Katalogabgleich
weiterhin erforderlich. Ein vollständiger SDK-/IPK-Build und ein Live-Test auf
der Zielhardware bleiben außerhalb dieser lokalen Quellcodeprüfung.
