# Go181 – DNS-/SNI-Mapmarker nach erfolgreichem Host-Refresh invalidieren

Der direkte Vergleich von `refresh_hosts()` im ausgelieferten
`trafficchart-agg` zeigte einen Lifecycle-Unterschied: Nach jedem erfolgreichen
Host-Refresh setzt das AWK-Original `dns_map_ver`, `dns_old_ver` und
`sni_map_ver` bedingungslos auf leer. Damit werden die drei Map-Dateien beim
naechsten Loader-Durchlauf erneut gelesen, auch wenn ihre `.ver`-Dateien den
gleichen Inhalt haben und die aktuelle IP->MAC-Tabelle unveraendert blieb.

Go180 invalidierte die DNS-Maps vor allem anhand einer Signatur der MAC-Quellen.
Das deckte Identitaetsaenderungen ab, aber nicht den expliziten AWK-Vertrag,
bei jedem erfolgreichen Host-Refresh alle drei Commitmarker zurueckzusetzen.
Eine erneute Publikation der Map-Datei mit unveraendertem Marker konnte deshalb
in Go einen alten Snapshot aktiv lassen.

Go181 setzt nach erfolgreichem `refreshHosts()` jetzt
`dnsMapVersion`, `dnsOldMapVersion` und `sniMapVersion` auf leer. Das gilt nur
nach einem erfolgreich gelesenen Host-Inventar; ein fehlgeschlagener Refresh
laesst die Marker unveraendert. Die bestehenden DNS-MAC-Signaturen bleiben als
zusaetzliche Invalidation fuer In-Memory-Aenderungen bestehen.

## Differential- und Regressionstest

`TestSuccessfulHostRefreshInvalidatesDNSAndSNIMapsLikeBusyBoxAWK`:

- fuehrt die echte `refresh_hosts()`-Funktion aus `trafficchart-agg` unter
  BusyBox-AWK aus und bestaetigt den Reset aller drei Marker;
- initialisiert Go mit unveraendertem Neighbor-/MAC-Inventar und laedt DNS,
  `dns.old` sowie SNI anhand der gleichen `.ver`-Marker;
- aendert danach alle drei Map-Dateien, laesst die Marker aber identisch und
  fuehrt einen erfolgreichen `refreshHosts()` aus;
- bestaetigt, dass alle drei Loader die neuen Inhalte lesen und ihre Lookup-
  Generationen vorantreiben;
- bestaetigt im AWK- und Go-Fehlerpfad, dass ein fehlgeschlagener Host-Refresh
  die Marker nicht leert.

## Verifikation in dieser Revision

- neuer BusyBox-AWK-/Go-Differentialtest: bestanden;
- DNS-/SNI-/RDNS-Regressionstestfilter im `internal/traffic`-Paket: bestanden;
- neuer Differentialtest separat mit `-race`: bestanden;
- `go vet ./...`: bestanden;
- `go test ./... -run '^$'`: alle Projektpakete/Tests kompilieren;
- statischer Linux/amd64-Build: bestanden;
- `make verify-layout`: bestanden;
- `sh -n openwrt/trafficchart`: bestanden.

Der gemeinsame Race-Lauf des breiten DNS-/SNI-/RDNS-Filters ueberschritt das
aeussere Ausfuehrungszeitlimit und ist nicht als bestanden ausgewiesen. Auch
`go test -p 1 ./... -count=1 -timeout=180s` wurde versucht, ueberschritt aber
das aeussere Ausfuehrungszeitlimit nach dem `cmd/trafficchartd`-Paket; das
`internal/traffic`-Paket und die vollstaendige Projekttestsuite sind damit
nicht abgenommen. Reale OpenWrt-/NSS-/PPE-Hardwareparitaet bleibt offen.
