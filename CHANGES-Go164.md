# Go164 – Reset-Zustand von Live-Flows, WLAN und TC-Linkzaehlern

Go164 gleicht weitere Seiteneffekte von `hist_reset()` im ausgelieferten
`trafficchart-agg` an. Entscheidend ist die explizite Reset-Reihenfolge:
AWK setzt die kumulativen Anzeige-Tabellen zurueck, laesst aber Teile des
laufenden Conntrack-/TC-Zustands bestehen und publiziert unmittelbar danach
einen neuen `classes.json`-Snapshot.

## 1. Geraeteidentitaet und WLAN-Baselines

`hist_reset()` leert `dname[]` und `dvip[]`, behaelt aber Host-Inventar
(`hname[]`/`hmac[]`) sowie `wifi_prev[]` und `wifi_cur[]`. Go leert deshalb
beim Reset `deviceDisplay`, behaelt `macName`/`macIPv4`, `wifiPrev` und
`wifiActive`. Ein naechster erfolgreicher WLAN-Sample baut die Namen wieder
auf; ein fehlgeschlagener WLAN-Sample veraendert die Baselines und das aktive
Set nicht.

## 2. Live-Flows bleiben im Reset-Snapshot sichtbar

AWK `hist_reset()` loescht `fact[]`, `fei[]`, `feo[]`, `ftot[]` und `fdev[]`
nicht. `emit(uptime())` laeuft direkt nach `hist_reset()`, also bleiben die
bisherigen `top_flows` samt Rate, Bytevolumen, App-/Host-Label und
BusyBox-Hashreihenfolge im unmittelbaren Reset-Snapshot erhalten. Nur die
Geraete-Display-Caches sind bereits geloescht: `dev_label(fdev[k])` faellt
bis zum naechsten normalen Flow-Pass auf den Device-Key zurueck und die IP
ist leer.

Go behaelt daher `flows`, `flowKeys`, `flowIDs` und `flowAWKOrder`. Die
bereits publizierbaren `FlowRow`-Eintraege bekommen beim Reset lediglich
`Dev = deviceKey` und `IP = ""`. Der Conntrack-Baseline-/Labelzustand bleibt
bestehen; nur noch nicht gebuchte Pending-Deltas werden verworfen.

## 3. TC-/Unaccounted-Linkzustand beim Reset

Das Original setzt in `hist_reset()` `un_init = 0`, `un_rx_rate = 0` und
`un_tx_rate = 0` und leert die `unh_*`-Ratenfenster. Es setzt dabei **nicht**
sofort `un_cum_rx`, `un_cum_tx`, `un_rx_conf`, `un_tx_conf`, `tcpk_ok` oder
das aeussere `dtp` zurueck. Diese Werte bleiben im direkt danach erzeugten
Reset-Snapshot sichtbar. Erst das erste vollstaendige TC-Update, in dem
`un_update()` den `!un_init`-Zweig ausfuehrt, setzt `un_cum_*` auf null,
Konfidenz auf 1 und etabliert die neuen `up_*`-Baselines.

Go bildet das jetzt in `linkAccounting.resetRuntime()` und im ersten
gepaarten TC-Update nach:

- unmittelbarer Snapshot behaelt `un_rx_bytes`/`un_tx_bytes`, `un_*_conf`,
  `tcpk` und die Poll-Startzeit; die Unaccounted-Raten und Ratenfenster sind
  bereits zurueckgesetzt;
- qdisc-Byte-/Paket-Baselines, kumulative TC-Zaehler und die TC-Ratering-History
  bleiben erhalten;
- die TC-Shaper-History (Drop/ECN/Backlog) und die CT-/Unaccounted-Baselines
  beginnen wie im Original eine neue Generation;
- beim ersten vollstaendigen Post-Reset-TC-Sample werden die Unaccounted-Bytes
  auf null gesetzt, ohne die dazwischenliegenden Counter-Deltas in die neue
  Generation zu uebernehmen.

## Differential- und Regressionstests

Neue/erweiterte Tests extrahieren `hist_reset()` und `pend_clear()` aus dem
unveraenderten `trafficchart-agg`, fuehren sie unter BusyBox-AWK aus und
vergleichen die relevanten Zustandswerte mit Go. Abgedeckt sind:

- geloeschte `dname[]`/`dvip[]` gegen erhaltenes `hname[]`, WLAN-Counter-
  Baselines und aktives WLAN-Set;
- erhaltene `fact[]`-/Rate-/Volumen-/Geraetezuordnung und der direkte
  `dev_label()`-Fallback fuer `top_flows`;
- erhaltene Flowlabels, Hostlabels, `giveup`, `nflows` und `nocount`, aber
  geloeschte Pending-Deltas;
- erhaltene `un_cum_*`, Konfidenz, `tcpk_ok` und `dtp` im Reset-Snapshot,
  geloeschte Unaccounted-Ratenfenster und neue Baseline beim ersten gepaarten
  TC-Update;
- erhaltene qdisc-Baselines und TC-Ratering-History bei geloeschter
  Shaper-History.

## Verifikation

Bestanden:

- `go test ./internal/traffic -run 'Test.*(TC|WiFi|Reset|Wifi|SQM)' -count=1`;
- fokussierte BusyBox-AWK-/Go-Reset-Differentialtests;
- fokussierte Race-Tests fuer History-Reset, Linkaccount-Reset und
  Persistence-Reset;
- `go test ./cmd/trafficchartd -count=1`;
- `go vet ./...`;
- `make verify-layout`, `gofmt`-Pruefung und BusyBox-`ash -n` fuer die
  ausgelieferten Shellskripte;
- statische Linux-Builds fuer amd64, arm64 und armv7.

Nicht bestanden/nicht abgeschlossen:

- der breitere kombinierte Race-Lauf fuer alle TC-/Wi-Fi-/Reset-Tests
  ueberschritt das aeussere Zeitlimit;
- die vollstaendige `go test ./...`-Suite wurde in diesem Schritt nicht
  abgeschlossen;
- reale OpenWrt-/Qualcomm-NSS-Hardware- und SQM-Paketpfadtests sind nicht
  durchgefuehrt.

Go164 korrigiert die hier beschriebenen Reset-Zustaende. Vollstaendige
funktionale 1:1-Paritaet des Gesamtsystems ist weiterhin nicht nachgewiesen.
