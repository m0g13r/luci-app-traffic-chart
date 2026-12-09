# Go409 – OpenFlow-Vorrang vor breiter Blizzard-Heuristik

Go409 behebt eine Fehlklassifizierung, die in der erweiterten DPI-Testgruppe
aufgetreten ist: Ein gültiger OpenFlow-TCP-Header konnte als Blizzard erkannt
werden. Die Ursache ist eine bewusst einfache Hearthstone-Heuristik aus der
nDPI-4.14-Blizzard-Referenz, die ein 32-Bit-Längenfeld an Offset 4 mit
`payload length - 8` vergleicht. Beim 8-Byte-OpenFlow-Header
`06 01 00 08 00 00 00 00` gilt dieselbe Arithmetik zufällig ebenfalls.

## Änderung

Der Blizzard-TCP-Aufruf wurde innerhalb von `detectTCPWithRisk` hinter die
spezifischeren generischen TCP-Erkenner verschoben. Dadurch können OpenFlow und
andere zuvor erkannte gerahmte Protokolle ihr konkretes Label behalten. Die
Blizzard-Erkennung, ihr Policy-Gate und ihr bestehender Flow-Zustand bleiben
ansonsten unverändert; die bestehenden World-of-Warcraft-/Hearthstone-/Overwatch-
und Go408-Rumble-UDP-Regeln wurden nicht entfernt.

## Regression

`TestGo409BlizzardTCPHeuristicDoesNotOverrideOpenFlow` führt den konkreten
8-Byte-OpenFlow-Header über den normalen TCP-Erkennungsdispatcher und verlangt
das Label `OpenFlow`. Zusätzlich wurden die breiten Native-DPI-, Capture-,
Parser-, Aggregator-, Go- und Netify-Tests sowie beide isolierten
Domain-Updater-Abbruchfälle (SIGTERM und SIGKILL) ausgeführt.

## Release-Metadaten

`VERSION` und das OpenWrt-Paket `PKG_VERSION` stehen auf **Go409 / 409**.
Der OpenWrt-Paketprüfer prüft dieselbe Versionsbindung.

## Grenzen

Die Änderung verbessert die Erkennungspriorität, führt aber keinen vollständigen
OpenFlow-/Blizzard-Parser ein. Eine vollständige DPI-Testsuite wurde in dieser
Umgebung nicht abgeschlossen; die lange Domain-Updater-Abbruch-/Chroot-Gruppe
lief innerhalb des verfügbaren Zeitfensters nicht vollständig durch. Live-
Capture, realer OpenWrt-SDK-/IPK-Build und Router-Hardwaretest bleiben offen.
