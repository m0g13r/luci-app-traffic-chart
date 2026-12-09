# Go174 – CAKE-MQ hascake-Gating und AWK-Fallbacks fuer abgeschnittene TC-Zeilen

Go174 portiert zwei weitere beobachtbare Details aus
`trafficchart-common::tc_dev_stats()`.

## CAKE-/CAKE-MQ-Metrikgenerationen

Die AWK-Referenz behandelt `cake`-Qdiscs nicht allein aufgrund ihres Qdisc-
Namens als Tin-Metrikquelle. `ncake` zaehlt nur Qdiscs, fuer die eine der
`hascake`-Zeilen beobachtet wurde: `memory used:`, eine Tin-`target`-Zeile oder
`sp_flows`. Headerwerte eines CAKE-MQ-Kinds duerfen deshalb ohne solche Zeilen
die Root-`target`-/`limit`-Werte nicht ersetzen.

Ausserdem haelt AWK getrennte Arrays fuer CAKE-Tin-Werte und fq_codel-Xstats:

- `sp_flows` setzt `hasfl` und liefert `csp`; `bk_flows` liefert `cbk`, setzt
  `hasfl` aber nicht selbst.
- `max_len` liefert `cml`/`hasml`; `maxpacket` liefert separat `mp`/`hasmp`.
- `new_flows_len` liefert `nfl`/`ofl` und darf CAKE-Tin-Werte nicht
  ueberschreiben.
- Ein fehlendes `bk_flows` wird bei gesetztem `hasfl` durch AWK als Null
  koerziert. Ohne `sp_flows` bleiben `flows_new` und `flows_old` dagegen null.
- CAKE-`target` und `memory used ... of ...` stammen aus den Tin-Metrikzeilen,
  nicht aus den Qdisc-Headerfeldern.

Go haelt diese Marker und Zahlen jetzt getrennt. Die Health-Aggregation ueber
CAKE-MQ-Kinder bleibt weiterhin an der separaten Kind-/Health-Logik orientiert;
`hascake` steuert nur Tin-Anzeige-, Flow- und Max-Length-Metriken.

Ein neuer BusyBox-Differentialfall reproduziert den Fehler: Bei einem
`cake_mq`-Root mit `target=7ms`, `limit=123p` und einem Kind mit
`target=99ms`, `limit=999p`, aber ohne CAKE-Metrikzeilen, gab Go173 die
Kind-Headerwerte aus. BusyBox-AWK behaelt die Root-Werte. Weitere Faelle
pruefen `sp_flows` ohne `bk_flows`, die getrennten `max_len`-/`maxpacket`-
Felder sowie `bk_flows`/`max_len` ohne `hascake`.

## Fehlende Operanden in abgeschnittenen TC-Zeilen

Im `Sent`-AWK-Block wird `$(i+1)` auch dann ausgewertet, wenn ein
`dropped`- oder `overlimits`-Token am Zeilenende steht; der fehlende Operand
koerziert zu Null. Go greift jetzt ueber eine begrenzte Feldabfrage darauf zu,
anstatt bei solchen Zeilen zu paniken.

Die separate AWK-Regel fuer `/maxpacket/` iteriert dagegen nur bis `i < NF`.
Ein letztes `ecn_mark`-Token ohne Folgefeld wird deshalb ignoriert. Go behaelt
diese Schleifengrenze bei. Neue BusyBox-Faelle decken beide Verhaltensweisen ab.

## Verifikation

- Vollstaendiger `TestTCDevStatsMatchesShippedAWK`: bestanden.
- Breiter TC-/PPE-/NSS-/History-/Wi-Fi-/Link-/Reset-/RateSync-Testfilter:
  bestanden.
- Derselbe breite Filter mit `-race`: bestanden.
- Projektweiter Test-Compile (`go test -run '^$' ./...`): bestanden.
- `go test ./cmd/trafficchartd`: bestanden.
- `go vet ./...`: bestanden.
- OpenWrt-Layout und Init-Script-Shellsyntax: bestanden.
- Statische Linux-Builds amd64, arm64 und armv7: bestanden.
- Die uneingeschraenkte `go test -p 1 ./... -count=1`-Gesamtsuite wurde in
  diesem Schritt nicht vollstaendig ausgefuehrt; keine Gesamtsuite-Abnahme.
- Reale OpenWrt-/Qualcomm-NSS-/PPE-/WLAN-Hardwareparitaet bleibt offen.

Go174 schliesst die beschriebenen TC-Parser-/CAKE-Faelle, nicht die
vollstaendige funktionale 1:1-Paritaet des Gesamtsystems.
