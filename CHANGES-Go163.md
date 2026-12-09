# Go163 – `ATTR_*`-Attribution und Original-Resolver-Scope

Go163 korrigiert zwei zusammenhängende Paritätsabweichungen im verspäteten
Proxy-Match (`attr_match()`). Die Änderungen wurden gegen das unveränderte
`trafficchart-agg` unter BusyBox geprüft.

## 1. Nur die im AWK vorgesehene Tooltip-Beziehung wird verschoben

Das Original ruft in `attr_match()` ausschließlich `pair_xfer()` auf. Damit
wird die Geräte→App-Beziehung (device×application) angepasst. Die Host→Gerät-
Matrix wird dagegen bereits beim ursprünglichen Router-WAN-Accounting über
`host_add()` geschrieben und bleibt beim `Router`.

Go verschob zuvor zusätzlich die Host→Gerät-Beziehung auf das gefundene LAN-
Gerät. Dadurch waren Summen identisch, aber `hosts[].top` wich vom Original ab.
Diese zusätzliche Umbuchung wurde entfernt.

## 2. Resolver-Scope wird nicht nachträglich auf den LAN-Client umgestellt

Das AWK löst einen Router-WAN-Flow in `app_account()` mit dessen ursprünglichem
Conntrack-Tupel auf (`clientip = lan ? src : dst`). Bei einem router-originated
WAN-Flow ist `src` die Router-Adresse. Eine DNS-Antwort, die nur für den später
per Volumen-Match erkannten LAN-Client gespeichert wurde, darf daher nicht
rückwirkend Host-Gesamtsummen, History, Rate-Snapshots, App→Destination-Tooltip
oder den Hostnamen des Live-Flows ändern.

Go entfernte die zusätzliche `reassignProxyHost()`-Strecke vollständig.
Eine DNS-Antwort für andere Clients bleibt nur über die normale
`DNS_ANY_CLIENT`-Regel verwendbar: bei deaktivierter Option gar nicht, bei
aktivierter Option nur dann, wenn die globale Zuordnung eindeutig ist. Das gilt
für router-originated WAN-Flows in Download- wie Upload-Richtung.
Die verspätete Attribution verändert weiterhin Geräte-Zähler, Geräte-Raten,
History-Geräte und Geräte→App-Tooltips wie `attr_match()`/`pair_xfer()`.

## Differentialabdeckung

`aggregator_seed_attr_parity_test.go` führt Mehr-Poll-Sequenzen mit
Router-WAN-App-Pools und LAN→Router-Proxy-Volumen gegen das unveränderte
BusyBox-AWK aus. Verglichen werden Apps, Devices, Hosts einschließlich `top`
und Flow-Anzahlen nach jedem Poll.

Sieben `ATTR_*`-Varianten bestehen:

- Standardauswahl mit `ATTR_MIN`, `ATTR_SHARE` und `ATTR_TOL`;
- `ATTR_PORTS` zusammen mit `ATTR_TOPAPPS=1`;
- `ATTR_SKIP_PORTS`;
- Allow-Liste ohne passenden Listener-Port;
- `ATTR_MAX_APPS=1` und `ATTR_MAX_DEVICES=1`;
- `ATTR_TOL=0`;
- `ATTR_TOTALS=0`.

Drei weitere DNS-/Attribution-Varianten bestehen end-to-end:

- `DNS_ANY_CLIENT=0`: LAN-Client-DNS wird nicht auf den Router-Upstream übertragen;
- `DNS_ANY_CLIENT=1` mit einer eindeutigen DNS-Antwort: normale globale Auflösung;
- `DNS_ANY_CLIENT=1` mit mehreren widersprüchlichen Client-Antworten: globale
  Auflösung bleibt mehrdeutig und wird nicht rückwirkend durch den Proxy-Match
  erzwungen.

## Verifikation

Bestanden:

- fokussierte `internal/traffic`-Tests einschließlich aller sieben ATTR- und
  drei DNS-Varianten gegen BusyBox-AWK;
- Router-WAN-Download und -Upload: client-scoped DNS bleibt bei Host-, History-,
  Rate-Snapshot- und Tooltip-Zuordnungen im ursprünglichen Router-Scope;
- fokussierte Race-Tests für Proxy-Attribution, Historien und Poll-Lebenszyklus;
- `go vet ./...`;
- `make verify-layout`;
- `make cross` für Linux amd64, arm64 und armv7.

Nicht abgeschlossen:

- `go test -short -p 1 ./...` überschritt das äußere 260-Sekunden-Limit
  (das `cmd/trafficchartd`-Paket hatte zuvor erfolgreich abgeschlossen);
- die vollständige `internal/traffic`-Suite und ein vollständiger Race-Lauf
  sind nicht als bestanden ausgewiesen.

Go163 belegt die beschriebenen `ATTR_*`-/Resolver-Fälle, nicht die vollständige
funktionale 1:1-Parität des gesamten Systems und keine reale OpenWrt-/NSS-
Hardwareabnahme.
