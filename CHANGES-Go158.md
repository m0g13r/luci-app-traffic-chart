# Go158 – IPv6-Seed-Differential und `inb_noreply`

Go158 erweitert die Aggregator-Seed-Harness aus Go157 um IPv6 und behebt die
dabei gefundene Abweichung.

## Korrigiert

**Unbeantwortete eingehende IPv6-Probes (`aggregate.go`, `classify`).** Das
Original (`dev_key()` mit `inb_noreply`) bucht einen eingehenden Flow ohne
bisherige Reply-Bytes/-Pakete auf eine lokale IPv6-Adresse ohne bekannte MAC
auf den **Router**; es entsteht kein Geraet, und die Adresse wird nicht als
`v6seen`/unresolved gemerkt. Go legte ein Geraet mit der rohen, expandierten
IPv6-Adresse als Schluessel an und meldete sie als unresolved. Betroffen waren
Portscans/Pings auf Privacy-Adressen ohne Neighbour-Eintrag.

## Tests

- Neu: `aggregator_seed_v6_parity_test.go`,
  `TestAggregatorSeedIPv6TotalsMatchShippedTrafficchartAggUnderBusyBox`
  (4 feste Seeds x 6 Polls; `SEED_SWEEP=a-b` fuer explorative Laeufe).
  Eingabe: voll expandierte `%pI6`-Konntrack-Zeilen (tcp/udp/icmpv6),
  Neighbour-Inventar mit ULA/GUA/Alt-Praefix, GUA-Praefix ueber `V6HELPER`,
  IPv6-Router. Abgedeckte Faelle: Geraet per EUI-64-Interface-ID ohne
  Neighbour-Eintrag, Alt-Praefix nur im Neighbour-Table, Privacy-Adresse ohne
  Eintrag, unbekannter LAN-Host, ULA<->ULA, WAN-initiiert, unbeantwortete
  Probes, Router-Verkehr (GUA und ULA), Link-Local/Multicast/`::`.
- `compareGoWithShipped` nimmt optionale Setup-Hooks entgegen (IPv4-Aufrufer
  unveraendert).
- Gemessen: nach dem Fix stimmen `apps`, `devices`, `hosts` und `flows` in
  allen 4 festen Seeds und in einem Sweep ueber 24 weitere Seeds (100-123)
  nach jedem Poll mit dem ausgelieferten `trafficchart-agg` ueberein.

## Verifikation

`gofmt`, `go vet` (amd64, arm, mipsle, arm64), `go test -p 1 ./...` und ein
`-race`-Lauf ueber die betroffenen Bereiche sind gruen.

## Grenzen des Nachweises / Offen

Die Generatoren decken nur ab, was sie erzeugen. Weiterhin nicht verglichen:
DNS-/SNI-/RDNS-Maps, TC-/Link-Accounting, History-Buckets, Wi-Fi-Peer-
Zaehler, Router-Attribution (`ATTR_*`), Konfig-Varianten ausser `APP_MAX`,
IID-Mehrdeutigkeit (zwei MACs mit gleicher Interface-ID), IPv4-mapped IPv6 in
der Harness, Host-Refresh waehrend der Laufzeit, Raten (`*_bps`),
wanduhrabhaengiges Verhalten (APP_HOLD, GONE_GRACE) sowie aus Go156 das
`wall_refresh()`-Gating. Keine vollstaendige 1:1-Paritaet belegt.
