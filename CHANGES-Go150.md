# Go150 – Multi-Question-DNS: erste unterstützte Frage wie im AWK-Original

Basis: Go149. `trafficchart-dns:handle_req()` scannt die vollständige
Question-Zeile aus tcpdump und verarbeitet das erste unterstützte Token
(`A?`, `AAAA?`, `HTTPS?` oder `SVCB?`). Der Go-Wire-Decoder übernahm dagegen
nur den ersten DNS-Question-Eintrag (`QDCOUNT`-Position 0). Wenn dieser einen
nicht unterstützten Typ enthielt, wurde die Anfrage nicht vorgemerkt, obwohl
ein späterer Question-Eintrag einen vom Original unterstützten Typ enthielt.
Die anschließende Antwort konnte deshalb keiner Domain zugeordnet werden.

Änderung:

- `decodeDNSMessage()` durchläuft weiterhin alle `QDCOUNT`-Einträge und wählt
dabei den ersten unterstützten Typ aus der gesamten Question-Sektion.
- Ein früherer nicht unterstützter Typ wie `TXT` blockiert einen späteren
unterstützten Typ wie `A` nicht mehr.
- Die Reihenfolge der unterstützten Fragen bleibt erhalten: Es wird nicht
irgendeine passende Frage, sondern die erste passende Frage verwendet.

Differential-/Regressionstest:

- `TestDNSMultiQuestionSelectsFirstSupportedQuestionLikeShippedAWK` baut eine
Wire-Anfrage mit drei Questions: `TXT ignored.example`, `A wanted.example`
und `AAAA later.example`. Damit wird sowohl das Überspringen des unbekannten
Typs als auch die Auswahl der ersten unter mehreren unterstützten Fragen
geprüft.
- Der unveränderte `trafficchart-dns`-Shellpfad wird mit der entsprechenden
synthetischen tcpdump-Zeile unter BusyBox-AWK ausgeführt. Er merkt
`wanted.example` vor (nicht das nachfolgende `later.example`) und erzeugt nach
der A-Antwort den erwarteten
`dns.map`-Datensatz.
- Vor dem Fix blieb Go ohne Eintrag; nach dem Fix stimmt der `dns.map`-Flush
bytegenau mit dem BusyBox-AWK-Original überein.

Verifikation in dieser Umgebung (Go 1.23.2, BusyBox v1.37.0; Modulziel Go 1.22):

- `go test -p 1 ./internal/traffic -run '^(TestDNS|TestDecodeDNS|TestNativeDNS|TestCaptureDNS)' -count=1 -timeout=240s`: PASS.
- Dieselbe DNS-/Wire-/Native-DNS-/Capture-Gruppe mit `-race`: PASS.
- `go test -p 1 ./... -count=1 -timeout=120s`: PASS.
- `go vet ./...`: PASS; gofmt ohne offene Dateien.
- `make verify-layout`: PASS; `sh -n ../openwrt/trafficchart`: PASS.
- Statische CGO-freie Linux-Cross-Builds einzeln PASS: amd64, arm64, armv7,
  mipsle/softfloat. Artefakte liegen unter `go/build-go150/`.

Go150 schließt diese konkrete Multi-Question-Abweichung. Es ist keine
Gesamtabnahme der funktionalen 1:1-Parität. Reale OpenWrt-/Qualcomm-NSS-
Hardwaretests, vollständige externe Aggregator-Referenz-Seeds sowie vollständige
Kernel-/iproute2-/Qdisc-/NSS-Matrizen bleiben offen.
