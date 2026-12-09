# Paritaetsmatrix Go221 – Proxy-Paketpools, WLAN-Attribution & OpenWrt-Resilienz

> **Audit-Nachtrag Go222:** Archivvergleich mit Go220: keine geänderten
> Go-Produktivdateien; geändert wurden nur `config_test.go`,
> `domains_update_test.go` und `history_persist_attach_parity_test.go`. Die
> nachfolgend dokumentierten Proxy-Felder und der 400-Szenarien-Test waren
> bereits in Go220 vorhanden. Go221 enthält hierfür keine neue
> Produktivportierung.


| Originalverhalten | Go221-Portierung | Nachweis / Grenze |
|---|---|---|
| `qrp[dir, n, a]` Paketzähler in `router_attribute()` | `st.qrpVal` führt persistente Paketpools; Skalierung mit `f = 1 - cr/ra` und Löschung unter 0,5 Byte | 400 Szenarien in `TestAttrMatchTiesAndPoolOrderMatchBusyBoxAWK` bitgenau gegen BusyBox AWK |
| `qvwifi[dir, n, d]` WLAN-Marker pro Poll | `st.qvWifi` trackt `wifiActive` je Poll-Schlüssel; Steuerung der `wifi_x` / `wired_x` Abzüge | Differentialtest verifiziert `QVW` Zeile für Zeile gegen BusyBox AWK |
| Fractional Packet Drift | `syncSamplesToPool` synchronisiert neben Bytes auch Sample-Pakete gegen den AWK-Poolwert | Bitgenauer Abgleich von `samplePktSums` und `st.qrpVal` |
| `persist_attach1` Archiv-Kopie | native AWK-Schleife `getline < a` / `print > b` statt externem `system("cp")` | `TestPersistenceAttachPreservesPendingConflictCompactionLikeShippedAWK` autark unter BusyBox AWK |
| Standard-Zielverzeichnis `/var/run/trafficchart` | Konfigurationsauflösung behält OpenWrt-Pfad bei; Erstellung toleriert unprivilegierte Testläufe | `TestLoadConfigOutputDirUsesOnlyRawShellEnvironmentOverride` |
| Legacy Domain Lock Check | POSIX-/Linux-Rechteabgleich für `kill -0` bei gepolsterten PIDs | `TestVerifyLegacyDomainLockMatchesBusyBoxShell` |
