# Go147 – SNI-TCP-Sequenzende folgt AWK-Zahlenarithmetik statt uint32-Wrap

Basis: Go146. Beim Vergleich des TCP-Stream-Reassemblers mit
`trafficchart-sni:process_packet()` wurde eine Abweichung an der 32-Bit-
Sequenzgrenze gefunden. Das Original liest die vier Sequenzbytes als AWK-Zahl
und berechnet `stream_next[flow] = seq + plen` ohne modulo-2^32-Arithmetik.
Go verwendete bisher `uint32` sowohl fuer `stream.next` als auch fuer die
Addition. Wenn ein Segment am Ende des Sequenzraums ueberlaeuft, konnte Go
anschliessende Bytes als direkt anschliessend akzeptieren, waehrend das
Original-AWK sie anhand der nicht umgebrochenen Zahl verwirft.

Aenderung:

- `sniTCPStream.next` ist jetzt `uint64`.
- Die vom TCP-Header gelesene 32-Bit-Sequenznummer wird vor Addition und
  Vergleich in `uint64` ueberfuehrt. Dadurch bleibt `seq + payload length`
  wie im AWK-Original groesser als `2^32`, statt auf null zurueckzuspringen.
- `tcpdumpSNIRecord()` gibt in den Referenzfixtures jetzt die tatsaechliche
  Sequenznummer aus dem TCP-Header aus, nicht mehr einen fest codierten Wert.
- Der neue Test teilt einen gueltigen ClientHello bei `seq=0xfffffff0` nach
  24 Bytes und sendet den Rest bei `seq=8`. BusyBox-AWK verwirft den zweiten
  Abschnitt, lernt keinen SNI-Eintrag und behaelt den ersten Stream-Prefix.
  Go bildet jetzt genau dieses Verhalten nach.

Differential-/Regressionstest:

- `TestSNIStreamSequenceWrapMatchesShippedBusyBoxAWK` fuehrt das unveraenderte
  `trafficchart-sni` unter BusyBox aus und vergleicht den Ergebniszustand mit
  dem Go-SNI-Reader.
- Vor dem Fix haette Go wegen des `uint32`-Wraps den ClientHello vervollstaendigt;
  nach dem Fix stimmen Learn-/Streamzustand und nicht umgebrochene Sequenzgrenze
  mit dem Original ueberein.

Verifikation in dieser Umgebung (Go 1.23.2, BusyBox v1.37.0; Modulziel Go 1.22):

- `go test -p 1 ./... -count=1 -timeout=600s`: PASS.
- Fokussierter Race-Lauf `go test -race -p 1 ./internal/traffic -run '^(TestSNI|TestAggregatorSNI)' -count=1`: PASS.
- `go vet ./...`: PASS; `gofmt`: sauber; `make verify-layout`: PASS;
  `sh -n ../openwrt/trafficchart`: PASS.
- Statische CGO-freie Linux-Cross-Builds einzeln PASS: amd64, arm64, armv7,
  mipsle/softfloat.

Go147 schliesst diese konkrete SNI-Sequenzgrenzen-Abweichung. Das ist keine
Gesamtabnahme der funktionalen 1:1-Paritaet. Reale OpenWrt-/Qualcomm-NSS-
Hardwaretests, vollstaendige externe Aggregator-Referenz-Seeds sowie vollstaendige
Kernel-/iproute2-/Qdisc-/NSS-Matrizen bleiben offen.
