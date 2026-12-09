# Go165 – BusyBox-AWK-Zahlenformat fuer TC- und Wi-Fi-Counter

Go165 korrigiert zwei numerische Paritaetsunterschiede im Link-/Wi-Fi-Pfad.
Das Original verwendet BusyBox-awk-Doubles und `printf("%.0f")`; Go darf
Counter deshalb nicht vor dem AWK-Ausgabezeitpunkt mit exakter `uint64`-
Arithmetik akkumulieren.

## 1. Unaccounted-Linkbytes

`rate_json()` formatiert `un_cum_rx` und `un_cum_tx` mit `%.0f`, nachdem
negative Werte auf null geklemmt wurden. Go serialisierte diese Felder zuvor
ueber `uint64`-Konvertierung mit Abschneiden. `busyBoxPrintfUint64()` bildet
jetzt die BusyBox-/C-Formatierung nach: round-to-nearest, ties-to-even,
mit Null-Clamp fuer negative Werte und Saettigung an der `uint64`-Grenze.
Der Produktionspfad `linkAccounting.output()` verwendet diesen Formatter.

`TestUnaccountedByteJSONRoundingMatchesBusyBoxAWK` vergleicht mehrere
Ganzzahlgrenzen und Halbwerte direkt mit BusyBox-awk und prueft anschliessend
die echten `linkAccounting.output()`-Felder. Beim Nacharbeiten wurde ein
fehlerhafter doppelter Prozent-Escaper im Test-`printf` entdeckt und korrigiert;
der Test wird jetzt tatsaechlich gegen neun AWK-Ausgabewerte ausgefuehrt.

## 2. Wi-Fi-Helper: zweistufige AWK-Arithmetik

`trafficchart-wifi` verwendet zwei AWK-Durchlaeufe:

1. Der erste Durchlauf formatiert jeden `Station`-Datensatz einzeln mit
   `%.0f`.
2. Der zweite Durchlauf summiert die bereits formatierten Zeilen pro MAC als
   AWK-Double und formatiert die Gesamtsumme erneut mit `%.0f`.

Go summierte die rohen nl80211-`uint64`-Werte zuvor exakt direkt zusammen.
Bei Werten oberhalb der IEEE-754-Integerpraezision (2^53) blieb damit
Information erhalten, die das Shell-Original bereits im ersten Durchlauf
verloren hatte. `aggregateNL80211WiFiRows()` rundet jetzt jede Station-Zeile
vor dem MAC-Merge und fuehrt auch die zweite Summe als `float64` aus.
Die BusyBox-Hash-Walk-Reihenfolge bleibt unveraendert.

`TestAggregateNL80211WiFiRowsMatchesBusyBoxAWKTwoStageCounterRounding`
reproduziert die zwei AWK-Formatierungs-/Summenstufen mit Werten um 2^53.
Der Test schlug vor dem Fix fehl (Go bewahrte die niedrigen Bits), danach
stimmt die Go-Ausgabe mit BusyBox ueberein.

## 3. Kumulative Wi-Fi-Geräte- und History-Zaehler

Auch `wifi_pass()` addiert die Wi-Fi-Deltas in den AWK-Arrays `dib`, `dob`,
`dipk` und `dopk` als Double bis zum JSON-Emit. Go verwendete dort direkte
`uint64`-Addition. `addWiFiCountDeltas()` fuehrt diese vier Additionen nun
ueber die vorhandene Half-even-/AWK-Restwertbuchhaltung aus und wird fuer
Live-Geraete, den aktiven 5-Minuten-Bucket sowie Stunden- und Tages-History
verwendet.

`TestWiFiCumulativeCountersUseBusyBoxAWKDoubleAccumulation` startet einen
Counter bei 2^53 und addiert ein Byte/Paket. BusyBox-awk behaelt wegen
Double-Praezision und Half-even-Rundung den Wert 2^53; Go tut dies nun auch
fuer Live- und alle drei History-Spiegel.

## Verifikation

Bestanden:

- `go test ./internal/traffic -run 'Test(LinkAccounting|Reset|UpdateTC|TC|WiFi|Wifi|NSSQoS|CalculateNSS|ParseNSSQdisc|ParseNSSSQM|HistoryReset|UnaccountedByteJSON|AggregateNL80211)' -count=1`;
- fokussierte Race-Tests fuer neue Zahlenregressionen und TC-/Wi-Fi-/Reset-
  Zustandsfaelle;
- `go vet ./...`;
- `go test ./cmd/trafficchartd -count=1`;
- `make verify-layout` und `sh -n openwrt/trafficchart`.

Nicht durchgefuehrt: vollstaendiger `go test ./...`-Lauf, komplette
Race-Suite und echte OpenWrt-/Qualcomm-NSS-Hardwaremessung. Go165 schliesst
die hier beschriebenen Counter-Rundungsabweichungen; die vollstaendige
funktionale 1:1-Paritaet des Gesamtsystems ist weiterhin nicht nachgewiesen.
