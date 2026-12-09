# Installation / Upgrade auf Go433

Go433 folgt auf Go432; die OpenWrt-Paketversion ist `433`.

Die Bereinigung ändert weder UCI-/Environment-Schlüssel noch `dpi.map`,
`netify-apps.dat`, `netify-apps.conf`, `categories.d`, `address-groups.d` oder
die optionale Netify-Event-Schnittstelle. Eine Migration ist nicht notwendig.

Ein reguläres Upgrade erfolgt über das bestehende OpenWrt-Paket. Die neue
Protokoll-Selector-Auflösung wird nur beim Einlesen der Konfiguration verwendet;
die Paketverarbeitung und die aktiven Erkennungsregeln bleiben unverändert.
Ein echter OpenWrt-SDK-/IPK-Build und ein Router-Live-Test müssen separat auf
der Zielplattform ausgeführt werden; siehe `ABNAHME-Go433.md`.
