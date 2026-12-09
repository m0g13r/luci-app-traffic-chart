# Go189 – `rate`- und `top_flows`-Felder im Aggregator-Seed-Differential

Die Seed-Harness (Go157ff.) verglich bisher `apps`, `devices`, `hosts` und
`flows`. Go189 nimmt zwei weitere Teile von `classes.json` in den Vergleich
gegen den unveraenderten `trafficchart-agg` unter BusyBox auf und korrigiert die
dabei gefundenen Abweichungen.

## Neu verglichen (`compareSeedLiveFlowsAndRate`)

- `rate`: `skip_bytes`, `skip_top`, `nocount`, `tcpk`, `l2`, `l2_mode`, `l2_n`,
  `l2_min`, `l2_raw`, `hm`, `hm_n`, `un_rx_conf`, `un_tx_conf`, `un_rx_bytes`,
  `un_tx_bytes`. Die wanduhrabhaengigen `*_bps`-Felder bleiben ausgenommen.
- `top_flows`: als Menge aller Zeilen ohne `in_bps`/`out_bps`; die
  Raten-Sortierung wird nicht verglichen.
- Die Harness ruft wie der Daemon pro Poll `UpdateTC` auf (leeres Sample, da der
  TC-Helper im Referenzlauf fehlt).

## Korrigiert

1. **`un_rx_conf`/`un_tx_conf` ohne TC-Daten (`linkaccount.go`).** Im Original
   sind beide AWK-Globals und werden erst in `un_update()` auf 1 gesetzt; diese
   Funktion kehrt ohne `have_tc`/`rt_init` sofort zurueck, `rate_json()` gibt dann
   `0` aus. Go startete mit `1/1` (Konstruktor und `l == nil`-Zweig). Jetzt `0/0`
   bis zum ersten vollstaendigen `un_update()`; der Reset-Pfad setzte bereits 0.
2. **`port` bei portlosen Protokollen (`aggregate.go`, `liveFlowPortText`).**
   Das Original liest den Port aus dem `dport=N`-Text des Conntrack-Tupels; ICMP,
   ICMPv6, GRE, ESP usw. haben keinen, die Spalte bleibt `""`. Go schrieb `"0"`.
   Nur `tcp`, `udp`, `udplite`, `sctp`, `dccp` liefern jetzt eine Portzahl.

## Verifikation

- Alle `TestAggregatorSeed*` (Basis, Netify-Labels, IPv6, DNS, SNI, ATTR, Inbound-SNI):
  bestanden, mit den neuen Vergleichen.
- `gofmt`, `go vet ./...` (amd64, arm, mipsle, arm64): sauber.
- Gesamtsuite mit `-skip`: alles bestanden bis auf die beiden unten genannten Tests.

## Nicht bestanden / nicht abgenommen

`TestTCSampleMatchesShippedTrafficchartTC` und
`TestPPEWANFilterMatchingIsCaseSensitiveLikeBusyBoxGrep` scheitern in der
Pruefumgebung (Ubuntu BusyBox 1.36.1 static) identisch auf dem unveraenderten
Go188: Die Shell-Seite liefert leere Werte (`- - - …` bzw. `""`). Die Ursache ist
nicht geklaert und wurde nicht untersucht; vermutet wird die Applet-/PATH-Umgebung
(dieses BusyBox bringt u. a. ein eigenes `tc`-Applet mit). Diese Tests sind nicht
als bestanden ausgewiesen; ein Lauf mit einem OpenWrt-nahen BusyBox steht aus.

Weiter offen: Hardwareparitaet (OpenWrt/NSS/PPE), `persist` und `load` in
`classes.json` (nicht verglichen), wanduhrabhaengiges Verhalten (APP_HOLD,
GONE_GRACE). Keine vollstaendige 1:1-Paritaet behauptet.
