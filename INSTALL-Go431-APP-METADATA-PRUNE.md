# Installation / Upgrade auf Go431

Go431 ist der nächste Quell- und OpenWrt-Paketstand nach Go430. Das Paket ist
auf Version 431 synchronisiert. Die reguläre OpenWrt-Installation bzw. das
Upgrade-Paketverfahren bleibt unverändert.

## DPI-Map-Kompatibilität

Eine manuelle Löschung der bestehenden `dpi.map` ist nicht erforderlich. Der
Go431-Parser akzeptiert ältere Go429-Zeilen mit Kerberos-, FastCGI-, Munin- und
Collectd-Zusatzmetadaten sowie ältere Go428-Zeilen mit der früheren Risk-Spalte.
Diese zusätzlichen Werte werden beim Einlesen verworfen. Die grundlegende
Flow-/App-/Protokollzuordnung bleibt erhalten; neu geschriebene Zeilen enthalten
die entfernten Identitäts-/Detailmetadaten nicht mehr.

## Funktionsumfang

Kerberos-, FastCGI-, Munin- und Collectd-App-Erkennung bleiben aktiv. Entfernt
wurden nur die zusätzlichen Identitäts-/Detailauswertungen und deren temporäre
sowie persistierte Felder. DNS-Namen, TLS-Fingerprints/-Metadaten,
SSH-HASSH/Host-Key-Fingerprints und der optionale Netify-Event-Export bleiben
bestehen. Go430s reduziertes `top_flows`-Schema bleibt ebenfalls enthalten.

## Validierungsgrenzen

Siehe `ABNAHME-Go431.md`. Ein echter OpenWrt-SDK-/IPK-Build sowie ein
Router-Live-Test sind nicht Bestandteil dieser Abnahme.
