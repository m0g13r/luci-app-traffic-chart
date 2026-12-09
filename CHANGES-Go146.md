# Go146 – BusyBox-AWK-SUBSEP-Schlüssel im SNI-Capture-Map-Reader

Basis: Go145. Beim erneuten Vergleich des Startup-Readers in
`trafficchart-sni` mit dem unveränderten BusyBox-AWK-Block wurde eine noch
verbliebene Abweichung sichtbar: AWK bildet zusammengesetzte Array-Indizes durch
Verknüpfen der Felder mit `SUBSEP`. Enthält ein syntaktisch akzeptiertes
Adressfeld selbst dieses Trennzeichen (`0x1c`), können zwei unterschiedliche
Text-Tupel denselben AWK-Schlüssel ergeben. Go verwendete bisher den vierteiligen
`sniKey`-Struct als Map-Key und behielt beide Datensätze getrennt.

Änderung:

- Beim Einlesen wird der AWK-Verbundschlüssel aus den unveränderten vier
  Textfeldern gebildet.
- Kollidiert ein neuer Datensatz mit einem bereits gespeicherten AWK-Schlüssel,
  wird der ältere Struct-Eintrag entfernt; der zuletzt gelesene Datensatz
  überschreibt den Wert wie im Original-AWK.
- Der vorhandene BusyBox-Hashknoten bleibt an seiner bisherigen Bucket-/Chain-
  Position. Nur der Go-Seitenindex wird auf den letzten Struct-Key umgestellt;
  ein künstliches Delete/Insert mit geänderter Traversierungsreihenfolge entfällt.
- Die rohen Komponenten bleiben erhalten. Solche nichtkanonischen Zeilen werden
  deshalb nicht auf eine echte Paketadresse oder einen Paketport normalisiert.
- `mapCount` wird weiterhin pro akzeptierter Eingabezeile erhöht, auch wenn der
  Verbundschlüssel bereits existiert. Das entspricht `nmap++` im Original.
- Der Flush gibt die Komponenten des zuletzt gespeicherten Datensatzes aus.

Differential-/Regressionstests:

- `TestSNIReaderMapReloadValidationMatchesOriginalBusyBoxAWK` enthält zwei
  Zeilen mit unterschiedlichen Go-Struct-Tupeln, die im AWK-Original denselben
  `SUBSEP`-Index ergeben. Die komplette geladene Map und `nmap` werden gegen
  den extrahierten Original-Reader unter BusyBox-AWK verglichen.
- Vor der Korrektur reproduzierte der Test 15 Go-Struct-Einträge gegenüber
  14 AWK-Array-Einträgen; nach der Korrektur stimmen beide überein.
- `TestSNIReaderSubsepCollisionUsesLastAWKRowAndPreservesFlushFields` prüft
  gezielt Last-Row-Wins, `nmap=3`, Entfernung des älteren Struct-Keys,
  Erhalt der BusyBox-Bucket-/Chain-Reihenfolge und die bytegenaue Ausgabe der
  überlebenden Datensätze beim Flush.
- `TestSNIDuplicateRowsDriveEvictionCountLikeOriginalBusyBoxAWK` bleibt als
  zusätzlicher Nachweis erhalten, dass doppelte akzeptierte Zeilen den
  historischen AWK-Zähler und die Eviction-Semantik beeinflussen.

Verifikation in dieser Umgebung (Go 1.23.2, BusyBox v1.37.0; Modulziel Go 1.22):

- `go test -p 1 ./... -count=1 -timeout=120s`: PASS.
- `go vet ./...`: PASS; `gofmt`: sauber; `make verify-layout`: PASS;
  `sh -n openwrt/trafficchart`: PASS.
- Fokussierter Race-Lauf fuer SNI-Map-/Aggregator-SNI-Tests:
  `go test -race -p 1 ./internal/traffic -run '^(TestSNI|TestAggregatorSNI)'`
  PASS.
- Statische CGO-freie Linux-Cross-Builds einzeln PASS: amd64, arm64, armv7,
  mipsle/softfloat.

Go146 schließt diese konkrete AWK-Verbundschlüssel-Abweichung. Das ist keine
Gesamtabnahme der funktionalen 1:1-Parität. Externe vollständige Aggregator-
Referenz-Seeds, reale OpenWrt-/Qualcomm-NSS-Hardwaretests und vollständige
Kernel-/iproute2-/Qdisc-/NSS-Matrizen bleiben offen.
