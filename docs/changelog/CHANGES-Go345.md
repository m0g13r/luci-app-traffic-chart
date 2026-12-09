# Go345 – Live-Reload der Netify-Konfiguration

Go345 erweitert die Address-Group- und Category-Konfiguration außerhalb der
DPI-Detektoren: `trafficchartd` prüft vor jedem Poll, ob sich relevante
`address-groups.d`-, `categories.d`-, `custom-categories.json`- oder
`netify-categories.json`-Dateien geändert haben, und lädt bei Änderungen beide
Tabellen neu.

Die Änderungserkennung verwendet Dateiname, Datei-Metadaten und Inhalts-Hashes;
auch gleich große Dateien mit beibehaltener Änderungszeit werden erkannt.
Der Netify-App-Signatur-Reload prüft ebenfalls Datei-Inhalte, damit solche
Änderungen nicht an der 3-Sekunden-Dateiüberwachung vorbeigehen.
Ein fehlerhafter neuer Stand ersetzt die aktive Generation nicht; sein Fehler
bleibt über `NetifyConfigurationError()` sichtbar. Identische ungültige
Dateistände werden nicht bei jedem Poll erneut geparst. Nach einer Korrektur
erkennt der nächste Poll den geänderten Dateistand und versucht den Reload
erneut. Die explizite `ReloadNetifyConfiguration()`-API bleibt erhalten.
Address Groups und Category Lists werden gemeinsam veröffentlicht, und
Flow-Expressions lesen einen konsistenten Konfigurations-Snapshot. Die
`top_flows`-Ausgabe enthält außerdem `category.application`, `.protocol` und
`.domain` mit den zugehörigen Kategorie-IDs.
`netify-categories.json` wird im aktuellen und im Legacy-Format gelesen:
Application- und Protocol-IDs erhalten ihre Netify-Kategoriezuordnung;
`app_category`, `protocol_category` und die übergreifende `category`-Semantik
stehen damit ebenfalls in Flow-Expressions zur Verfügung. Die ungewöhnliche
Referenzsemantik von `category !=` bleibt erhalten.

Gezielte Regressionen für Poll-Reload, App-Signatur-Reload, App-/Protokoll-
Kategorienindizes, Kategorie-Expressions sowie Munin-/collectd-Metadaten
bestanden. `go test ./... -run '^$'` kompiliert alle Go-Pakete. Die vollständige
Testsuite wurde nicht ausgeführt.

Diese Erweiterung portiert keinen Netify Local-Socket-Endpunkt und portiert
noch nicht alle Felder und Serializer des Netify-Flow-Events. Ein vollständiger
Abgleich der Netify-v5-Konfigurations- und Event-Semantik bleibt offen.
