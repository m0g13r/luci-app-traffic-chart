# Go151 – DNS section counts are bounded by packet length, not arbitrary caps

## Änderung

`decodeDNSMessage()` verwirft nicht länger pauschal DNS-Nachrichten mit mehr
als 64 Questions oder mehr als 4.096 Resource Records. Diese festen Grenzen
waren eine Go-seitige Abweichung: `trafficchart-dns` scannt die vollständige
von tcpdump gelieferte Frage-/Antwortdarstellung, während die DNS-Zählfelder
16 Bit breit sind.

Die neue Vorprüfung verwendet stattdessen eine strukturelle Untergrenze der
Wire-Nachricht: mindestens 5 Bytes je Question (Root-Name plus QTYPE/QCLASS)
und mindestens 11 Bytes je Resource Record (Root-Owner plus fester RR-Header).
Damit werden unmögliche Zählerkombinationen vor dem Parsen abgewiesen, ohne
strukturell mögliche Nachrichten an willkürlichen Schwellen abzuschneiden.

## Regressionstests

- `TestDNSMultiQuestionCountBeyondLegacy64LimitMatchesShippedAWK`: 65 nicht
  unterstützte `TXT`-Questions gefolgt von einer unterstützten `A`-Question.
  Das ausgelieferte `trafficchart-dns` unter BusyBox-AWK wählt die A-Frage und
  schreibt den Host-IP-Eintrag; Go muss bytegenau denselben `dns.map`-Datensatz
  erzeugen.
- `TestDecodeDNSMessageAcceptsMoreThan4096StructurallyValidRecords`: eine
  strukturell gültige Antwort mit 4.097 unbekannten IN-Records wird vollständig
  durchlaufen und nicht mehr wegen eines festen RR-Limits verworfen.

## Verifikation in dieser Umgebung

- `go test ./... -count=1 -timeout=120s` – PASS
- `go test ./internal/traffic -run 'DNS|Dns|dns' -count=1 -timeout=90s` – PASS
- `go test -race ./internal/traffic -run 'DNS|Dns|dns' -count=1 -timeout=120s` – PASS
- `go vet ./...` – PASS
- `gofmt`-Prüfung – PASS
- `make verify-layout` – PASS
- BusyBox-Shell-Syntaxprüfung der OpenWrt- und Original-Shellskripte – PASS

Es wurden für Go151 keine Cross-Builds erzeugt. Das Go151-Projektarchiv ist
absichtlich quellcodebasiert und enthält keine kompilierten Binaries.

Diese Änderung schließt die genannten DNS-Zählergrenzen. Sie ist keine
Gesamtabnahme der funktionalen 1:1-Parität. Reale OpenWrt-/Qualcomm-NSS-
Hardwaretests und vollständige externe Aggregator-Referenz-Seeds bleiben offen.
