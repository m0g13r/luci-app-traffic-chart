# Go157 – Aggregator-Seed-Differential gegen das ausgelieferte `trafficchart-agg`

Go157 fuehrt erstmals einen End-to-End-Vergleich des unveraenderten
`trafficchart-agg` (BusyBox `sh`/`awk`) mit dem Go-Aggregator auf identischen,
seed-generierten `nf_conntrack`-Folgen ein. Er deckte drei Abweichungen auf, die
die bisherigen Einzeltests nicht sahen (zwei davon waren in Go-eigenen Tests als
"Original-Verhalten" festgeschrieben, ohne am Original gemessen worden zu sein).

## Korrigiert

1. **Tooltip-Tupel (`history.go`, `liveTooltipRows`).** Go haengte bei App- und
   Geraete-Tooltips immer `0, key` an (5 Elemente). Das Original tut das nur im
   `lab=1`-Fall (Host -> Geraete). App-/Geraete-Tooltips sind `[name,in,out]`.
   Verdeckt wurde das durch `row[:3]` in `tooltip_slot_parity_test.go` und
   `history_fractional_test.go`; das Abschneiden ist entfernt.
2. **`resolve_only`-Semantik (`labelengine.go`, `accountFlowLabels`).** Im Original
   ruft `parse_pass()` fuer einen Flow ohne Delta und ohne Pending-Eintrag
   `app_account(..., resolve_only=1)` auf, das vor `acct()` zurueckkehrt. Go buchte
   dagegen auch Nulldeltas: Es legte App-/Host-Zeilen (Warm-up-Poll und jeder
   Idle-Poll), `APP_MAX`-Slots und Pending-Eintraege an. Letztere starteten das
   APP_HOLD-Fenster zu frueh (ab erster Sicht statt ab erstem Delta). Jetzt wird
   nur aufgeloest. Gemessen am Original: `apps={}` nach dem Warm-up-Poll,
   `{YouTube,(other)}` erst nach dem ersten Poll mit Delta (`APP_MAX=1`).
3. **Praesenz von `top` (`aggregate.go`).** Das Original schreibt `top` fuer Apps
   und Hosts nur fuer Zeilen in `keepa`/`keeph` (dann auch `"top":[]`), sonst fehlt
   der Schluessel; die `(other)`-Hostzeile hat nie eines. Go schrieb bei Hosts immer
   `"top":[]`, und `omitempty` unterdrueckte leere Listen bei Apps. `Counts`,
   `DeviceRow` und `HostRow` haben jetzt `MarshalJSON` mit Semantik
   `nil` = Schluessel fehlt, nicht-nil-leer = `[]`. Host-Zeilen starten mit
   `Top == nil`; `applyLiveTooltipRows` setzt `nil` fuer nicht behaltene Hosts.

## Tests

- Neu: `aggregator_seed_parity_test.go`
  - `TestAggregatorSeedTotalsMatchShippedTrafficchartAggUnderBusyBox`
    (3 Seeds x 7 Polls): NAT-Flows, Router-Flows, LAN<->LAN, Port-Forwards,
    neue und endende Flows, Host-Inventur mit Namen.
  - `TestAggregatorSeedTotalsWithNetifyLabelsMatch...` (4 Seeds x 6 Polls, teils
    `APP_MAX` 2-4): `apps.map`-Labels mit Hostnamen, `(other)`-Bucket.
  - Verglichen werden nach jedem Poll `apps`, `devices`, `hosts` (inkl. `top`) und
    `flows`. Die wanduhrabhaengigen Felder `in_bps`/`out_bps` sind ausgenommen.
  - Die Go-Seite laeuft ueber `LoadConfig()` mit denselben Umgebungswerten.
  - `SEED_DUMP=1|all` gibt Eingabe und beide Ausgaben aus. Bei `-short` uebersprungen.
- Angepasst (kodierten die falsche Annahme): `TestPollUsesPerFlowDeltasAndSkipsLANLocal`,
  `TestAppMaxAppliesToAccountingButNotTopFlows`, `TestSnapshotPopulatesLiveTooltipRows`,
  `TestHistoryRelationsRoundFractionalValuesOnlyAtJSONBoundary`.

## Verifikation

`gofmt`, `go vet` (linux/amd64, arm, mipsle), `go test -p 1 ./...` und
`go test -race` ueber die betroffenen Bereiche sind gruen.
`GOARCH=386 go vet` scheitert an `capture_packet_linux.go` (`syscall.SYS_SETSOCKOPT`);
das war schon in Go155 so und ist nicht Teil dieser Aenderung.

## Grenzen des Nachweises / Offen

Die Seed-Harness belegt nur, was sie vergleicht. Nicht abgedeckt:

- IPv6, DNS-/SNI-/RDNS-Maps, TC-/Link-Accounting, History-Buckets,
  Wi-Fi-Peer-Zaehler, Router-Attribution (`ATTR_*`), Konfig-Varianten ausser `APP_MAX`.
- Wanduhrabhaengiges Verhalten: APP_HOLD-Freigabe (Flows ohne Label),
  GONE_GRACE-Sweep. Die Harness labelt deshalb alle Flows.
- Die Host-Inventur wird in Go direkt gesetzt (der Go-Helper liest das reale
  System); das Original bekommt dasselbe Inventar ueber einen Stub.
- Die Raten (`*_bps`) wurden nicht verglichen.
- Aus Go156 weiter offen: `wall_refresh()`-Gating, echte OpenWrt-/NSS-Hardwaretests.

Keine vollstaendige 1:1-Paritaet belegt.
