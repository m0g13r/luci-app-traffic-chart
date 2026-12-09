# Go149 – Reverse-CNAME-Propagation in BusyBox-AWK-Reihenfolge

Basis: Go148. `trafficchart-dns` speichert `alias_rev[client SUBSEP target]`
als geordnete, durch Leerzeichen getrennte AWK-Liste. `alias_set()` hängt neue
Elternnamen an; ein Austausch oder Löschen entfernt den bisherigen Namen,
ohne die Reihenfolge der übrigen Eltern zu verändern. `handle_resp()` läuft
anschließend exakt in dieser Reihenfolge über die Liste und propagiert die
gefundenen IP-Zuordnungen.

Go148 hielt dieselben Reverse-Eltern in `map[string]struct{}`. Die Go-
Mapiteration ist nicht stabil und bildet die AWK-Listenreihenfolge nicht ab.
Damit konnte die Reihenfolge der `put()`-Aufrufe abweichen. Bei Schlüsseln im
gleichen BusyBox-Hash-Bucket ändert das die Chain-Reihenfolge in `dns.map`;
unter Kapazitätsdruck kann es darüber hinaus die beobachtbare Eviction-Reihenfolge
beeinflussen.

Änderungen:

- `aliasReverse` verwendet jetzt pro Client/Ziel eine geordnete `[]string`.
- Neue Eltern werden wie in `alias_set()` hinten angefügt, bestehende Eltern
  werden nicht doppelt aufgenommen und das 16-Eltern-Limit bleibt erhalten.
- Alias-Ersetzen und -Löschen entfernen den Elternnamen positionsstabil; ein
  anschließendes erneutes Setzen hängt ihn wie AWK hinten an.
- `propagateAliases()` durchläuft die Eltern in derselben Reihenfolge wie das
  Original-AWK.

Differential-/Regressionstest:

- `TestDNSReverseAliasPropagationOrderMatchesShippedBusyBoxAWK` lässt das
  unveränderte `trafficchart-dns` unter BusyBox-AWK drei CNAME-Eltern auf ein
  gemeinsames Ziel setzen und anschließend dessen A-Antwort lernen. Die drei
  resultierenden Map-Schlüssel wurden gezielt so gewählt, dass sie denselben
  BusyBox-Hash-Bucket treffen. Go und Shell-Original erzeugen jetzt bytegenau
  dieselbe `dns.map`-Reihenfolge.
- Eine Negativkontrolle mit umgekehrter Go-Propagationsreihenfolge schlägt mit
  vertauschter Bucket-Chain fehl; der Test erkennt damit die konkrete
  Reihenfolgeabweichung.
- Die bestehenden Tests `TestDNSReverseAliasFanoutMatchesLegacyLimit` und
  `TestDNSReverseAliasIndexTracksReplacementAndDeletion` decken weiterhin die
  16-Eltern-Grenze sowie Ersetzen/Löschen ab.

Verifikation in dieser Umgebung (Go 1.23.2, BusyBox v1.37.0; Modulziel Go 1.22):

- `go test -p 1 ./... -count=1 -timeout=180s`: PASS.
- Fokussierte DNS-/DNS-Wire-/Native-DNS-Testgruppe:
  `go test -p 1 ./internal/traffic -run '^(TestDNS|TestDecodeDNS|TestNativeDNS|TestCaptureDNS)' -count=1 -timeout=240s`: PASS.
- DNS-/Capture-Race-Gruppe einschließlich Reverse-Alias-Reihenfolge:
  `go test -race -p 1 ./internal/traffic -run '^(TestDNS|TestDecodeDNS|TestNativeDNS|TestCaptureDNS)' -count=1 -timeout=240s`: PASS.
- `go vet ./...`: PASS; gofmt sauber; `make verify-layout`: PASS;
  `sh -n ../openwrt/trafficchart`: PASS.
- Statische CGO-freie Linux-Cross-Builds einzeln PASS: amd64, arm64, armv7,
  mipsle/softfloat. Binärdateien liegen unter `go/build-go149/`.

Go149 schließt diese konkrete Reverse-Alias-Reihenfolgeabweichung. Das ist
keine Gesamtabnahme der funktionalen 1:1-Parität. Reale OpenWrt-/Qualcomm-NSS-
Hardwaretests, vollständige externe Aggregator-Referenz-Seeds sowie vollständige
Kernel-/iproute2-/Qdisc-/NSS-Matrizen bleiben offen.
