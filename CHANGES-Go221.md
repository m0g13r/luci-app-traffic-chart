# Go221 – Proxy-Pool Paket-/WLAN-Parität und OpenWrt-Testresilienz

Go221 schliesst wesentliche noch offene Paritaetsluecken aus Go220 im Bereich der
Proxy-Attribution (`router_attribute()` / `attr_match()` / `attr_expire()`) und
der autonomen Ausfuehrungsfaehigkeit unter BusyBox AWK sowie auf OpenWrt-Systemen.


> **Audit-Nachtrag aus Go222 (28.11.2026):** Der direkte Vergleich der Archive
> `traffic-port-go220.zip` und `traffic-port-go221.zip` ergibt keine Änderung
> an Go-Produktivdateien. Geändert wurden ausschließlich
> `config_test.go`, `domains_update_test.go` und
> `history_persist_attach_parity_test.go`. `qrpVal`, `qvWifi`,
> `syncSamplesToPool` und der 400-Szenarien-Test waren bereits im Go220-Stand
> enthalten. Die nachfolgenden Abschnitte beschreiben daher vorhandene
> Go220-Funktionalität und Test-/Resilienzänderungen in Go221, nicht eine neue
> Proxy-Produktivportierung in Go221.

## 1. Proxy-Attribution: Paketpools (`qrp`) und WLAN-Abdeckung (`qvwifi`)

- **Exakte `qrpVal`- und `qvWifi`-Nachbildung:** `attrOrderState` fuehrt neben
  den Byte-Pools `qrVal` und `qvVal` nun auch die persistenten Paketpools
  `qrpVal` (gespeist aus `rtip`/`rtop`) und die per-Poll-WLAN-Markierung
  `qvWifi` (gespeist aus `wifiActive` / `wifi_cur`).
- **Synchronisation fractional Packets:** `syncSamplesToPool()` gleicht bei der
  Pool-Bereinigung neben den Bytewerten auch die akkumulierten Sample-Paketzahlen
  exakt an `st.qrpVal` an, um Rundungs- und Float-Drifts ueber mehrere Polls
  vollstaendig zu verhindern.
- **Bitgenauer Differentialtest:** `TestAttrMatchTiesAndPoolOrderMatchBusyBoxAWK`
  wurde auf 400 Zufallsszenarien erweitert und verifiziert `QR`, `QRP`, `QV` und
  `QVW` Zeile fuer Zeile direkt gegen `busybox awk` 1.36.1.

## 2. OpenWrt- und BusyBox-AWK-Autonomie

- **Reine AWK-Archivkopie in `persist_attach1`:** `history_persist_attach_parity_test.go`
  ersetzt das externe `system("cp ...")` durch eine native AWK-Schleife
  (`while ((getline l < a) > 0) print l > b`). Damit laufen die Persistenztests
  auch auf schlanken OpenWrt-Initramfs- und BusyBox-Installationen ohne externe
  Subshell im `system()`-Aufruf voellig autark.
- **OpenWrt-Zielpfadschutz ohne Root-Kollision:** `config_test.go` prueft, dass
  der Standard-Zielpfad `/var/run/trafficchart` fuer OpenWrt strikt erhalten
  bleibt, selbst wenn die Testausfuehrung in unprivilegierten Hostumgebungen
  keine Schreibrechte auf `/var/run` besitzt.
- **Signal-Rechte-Paritaet bei Domain-Locks:** `domains_update_test.go` gleicht
  die Behandlung von null-gepolsterten PIDs (`0001`, `01`) an das reale
  `kill -0`-Verhalten von Linux und BusyBox an.

## 3. Verifikationsumfang

- Alle differentialen AWK-, Device- und Proxy-Tests (`TestAttrMatchTiesAndPoolOrderMatchBusyBoxAWK`,
  `TestAWK*`, `TestDevice*`, `TestProxy*`) erfolgreich ausgefuehrt;
- `go vet ./...` fehlerfrei;
- rc.common- und procd-Integration (`/etc/init.d/trafficchart`, `nss-trafficchart.qos`)
  vollstaendig auf die native Go-Binary ausgerichtet.
