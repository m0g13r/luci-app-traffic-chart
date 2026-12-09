# Go148 – DNS-Antworten ohne beobachtete Anfrage: CNAME-Host-Fallback wie im AWK-Original

Basis: Go147. Der Antwortpfad in `trafficchart-dns:handle_resp()` kann eine
Antwort auch dann noch einer Client-IP zuordnen, wenn der dazugehörige Query
nicht in `req_time` gefunden wird. In diesem Fall bleibt `q` leer; wenn die
Antwort einen gültigen CNAME-/SVCB-Alias enthält, verwendet das Original den
zuletzt erkannten Alias-Zielnamen `cn` als Hostnamen. Die A-/AAAA-Records
werden anschließend gegen den von `cn` ausgehenden relevanten Owner-Pfad
geprüft. Da kein Query-Metadatum vorliegt, bleibt `qtype` leer und der
Antwortpfad filtert nicht anhand eines gespeicherten A-/AAAA-Fragetyps.

Go verwarf Antworten ohne passenden `dnsPending`-Eintrag bisher vollständig.
Dadurch gingen gültige DNS-Namen verloren, wenn die Capture-Pipeline erst nach
der Anfrage gestartet wurde oder das Query-Paket anderweitig nicht beobachtet
wurde.

Änderungen:

- `processDNSMessage()` verarbeitet eine Antwort auf Port 53 auch ohne
  passenden Pending-Eintrag. Client-IP ist dann die Zieladresse des
  Antwortpakets; Query-Name und Query-Typ bleiben leer.
- Responses werden nicht mehr pauschal verworfen, nur weil die decodierte
  Question keinen von A/AAAA/HTTPS/SVCB unterstützten Typ enthält. Bei einem
  Pending-Eintrag kommt der Fragtyp weiterhin aus der ursprünglichen Anfrage;
  ohne Pending-Eintrag folgt die Verarbeitung dem leeren AWK-`qtype`.
- `processAnswers()` erlaubt einen leeren Query-Namen und hält wie AWK `cn`
  als letzten gültigen CNAME-/SVCB-Alias-Zielnamen fest. Dieser Name wird nur
  dann als Host-Fallback verwendet, wenn kein Query-Name vorhanden ist.
- Die Owner-Relevanz startet im Fallback-Fall beim Alias-Zielnamen. Antworten
  ohne Query und ohne gültigen Alias erfinden weiterhin keinen Hostnamen.

Differential-/Regressionstest:

- `TestDNSUnmatchedCNAMEResponseFallbackMatchesShippedBusyBoxAWK` führt das
  unveränderte `trafficchart-dns` mit einem synthetischen tcpdump-Record unter
  BusyBox-AWK aus und vergleicht den `dns.map`-Datensatz bytegenau mit Go.
- Abgedeckt sind ein normaler A-Query-Typ und ein nicht unterstützter
  Question-Typ bei fehlendem Pending-Eintrag. In beiden Fällen liefert das
  Original `bar.example` als Host-Fallback und Go denselben Eintrag.
- Ein Negativfall ohne CNAME bestätigt, dass weder BusyBox-AWK noch Go aus
  einer unmatched A-Antwort allein einen Hostnamen ableiten.

Verifikation in dieser Umgebung (Go 1.23.2, BusyBox aus PATH; Modulziel Go 1.22):

- Fokussierte DNS-/DNS-Wire-/Native-DNS-Testgruppe:
  `go test -p 1 ./internal/traffic -run '^(TestDNS|TestDecodeDNS|TestNativeDNS|TestCaptureDNS)' -count=1 -timeout=240s`: PASS.
- Race-Test des geänderten Differentialpfads:
  `go test -race -p 1 ./internal/traffic -run '^TestDNSUnmatchedCNAMEResponseFallbackMatchesShippedBusyBoxAWK$' -count=1`: PASS.
- `go vet ./...`: PASS; gofmt sauber; `make verify-layout`: PASS;
  `sh -n ../openwrt/trafficchart`: PASS.
- Statische CGO-freie Linux-Cross-Builds einzeln PASS: amd64, arm64, armv7,
  mipsle/softfloat.
- Der vollständige serielle Gesamttestlauf und die breitere DNS-Race-Gruppe
  überschritten in dieser Ausführung das äußere Zeitlimit. Sie werden deshalb
  nicht als PASS ausgewiesen.

Go148 schließt diese konkrete DNS-Antwort-Fallback-Abweichung. Das ist keine
Gesamtabnahme der funktionalen 1:1-Parität. Reale OpenWrt-/Qualcomm-NSS-
Hardwaretests, vollständige externe Aggregator-Referenz-Seeds sowie vollständige
Kernel-/iproute2-/Qdisc-/NSS-Matrizen bleiben offen.
