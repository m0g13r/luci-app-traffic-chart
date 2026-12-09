# Installation / Upgrade auf Go432

Go432 ist der nächste Quell- und OpenWrt-Paketstand nach Go431. Die OpenWrt-
Paketversion ist auf `432` synchronisiert.

Die Bereinigung ändert keine Konfigurationsdateien, keine Signaturdateien und
kein persistiertes Dateiformat. Vorhandene `netify-apps.dat`-/`netify-apps.conf`-
Dateien, `categories.d`, `address-groups.d`, benutzerdefinierte Kategorien und
alte `dpi.map`-Dateien benötigen keine Migration.

Der dynamische Netify-Soft-Dissector bleibt aktiv. Die entfernten Felder waren
lediglich redundante Kopien bzw. ein abgeleiteter Cache im Arbeitsspeicher.

Für ein reguläres Upgrade wird das Go432-OpenWrt-Paket über den bestehenden
Paketmanager installiert. Ein echter SDK-/IPK-Build und ein Router-Live-Test
sind nicht Bestandteil einer reinen Quellcode-Abnahme; siehe `ABNAHME-Go432.md`.
