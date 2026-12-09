# Go152 – Nicht-IN-DNS-Resource-Records folgen der tcpdump/AWK-Textsemantik

## Gefundene Abweichung

`trafficchart-dns` verarbeitet die von tcpdump ausgegebene Textzeile. Bei einem
Resource Record mit einer DNS-Klasse ungleich `IN` steht das Klassenkürzel
(z. B. `CH`) unmittelbar vor dem RR-Typ. Der Legacy-Helper `rr_owner()` erkennt
in diesem Format das Klassenkürzel als Owner. `rrttl()` erkennt den TTL-Aufbau
mit Nicht-IN-Klasse nicht und verwendet den Fallback von 60 Sekunden.

Go hatte bisher alle Resource Records mit `class != IN` verworfen. Das war
nicht beobachtungsgleich mit dem Original. Go152 bildet jetzt genau die
Textparser-Semantik nach: Die unterstützten tcpdump-Klassenkürzel werden als
kleingeschriebener Legacy-Owner verwendet; die TTL ist 60 Sekunden. Der echte
Wire-Owner und die auf dem Wire gespeicherte TTL werden bei diesen Records
absichtlich nicht verwendet. Das ist eine Kompatibilitätskorrektur für das
bestehende AWK-Verhalten, keine Aussage über die gewünschte DNS-Semantik.

## QCLASS-/RRCLASS-Behandlung

- Question-QCLASS bleibt wie im Original unberücksichtigt: ein unterstütztes
  QTYPE-Token kann unabhängig von der Question-Klasse vorgemerkt werden.
- IN-Resource-Records behalten Wire-Owner und Wire-TTL.
- Nicht-IN-Resource-Records verwenden den tcpdump-Klassentoken als Legacy-Owner
  (`CS`, `CH`, `HS`, `NONE`, `ANY`; unbekannte Werte als `CLASS<number>`).
- Nicht-IN-Resource-Records verwenden den AWK-TTL-Fallback von 60 Sekunden.
- Owner- und Alias-Relevanzfilter bleiben anschließend unverändert aktiv.

## Differential- und Regressionstests

`TestDNSNonINClassOwnerAndTTLFallbackMatchShippedAWK` führt das unveränderte
`trafficchart-dns` unter BusyBox-AWK aus und vergleicht `dns.map` bytegenau.

1. QCLASS CH plus RRCLASS IN: Die Frage wird nicht wegen QCLASS gefiltert;
   eine normale IN-Antwort wird wie im Original zugeordnet.
2. QCLASS CH plus RRCLASS CH: Der Wire-Owner lautet absichtlich
   `unrelated.example`, tcpdump/AWK verwendet aber `CH` als Owner `ch`; die
   Abfrage `ch` erhält eine Zuordnung mit 60-Sekunden-TTL.
3. Dieselbe Nicht-IN-Antwort bei einer Abfrage für `unrelated.example`: Der
   Originalparser verwendet weiter `ch` als Owner und erzeugt keine Zuordnung.

`TestDNSLegacyClassTokenMatchesTcpdumpClassMnemonics` deckt zusätzlich die
Klassentokens CS, CH, HS, NONE, ANY und den numerischen Fallback ab.

Der Test war vor dem Fix reproduzierbar rot (Go-Ausgabe leer, BusyBox-AWK mit
Zuordnung) und besteht nach der Korrektur bytegenau.

## Verifikation in dieser Umgebung

- `go test ./... -count=1 -timeout=120s` – PASS.
- `go test -p 1 ./internal/traffic -run 'DNS|Dns|dns' -count=1 -timeout=120s` – PASS.
- `go test -race -p 1 ./internal/traffic -run '^TestDNSNonINClassOwnerAndTTLFallbackMatchShippedAWK$' -count=1 -timeout=90s` – PASS.
- `go vet ./...` – PASS.
- gofmt-Prüfung – PASS.
- `make verify-layout` – PASS.
- BusyBox-Shell-Syntaxprüfung der OpenWrt-/Original-Shellskripte – PASS.

Der vollständige DNS-Race-Lauf überschritt das äußere Ausführungslimit und wird
nicht als bestanden gewertet. Es wurden keine Cross-Builds oder Binaries
erzeugt bzw. dem Archiv hinzugefügt.

Go152 schließt diese konkrete QCLASS-/RRCLASS-Textparserabweichung. Die
vollständige DNS-/Capture- und Gesamtsystem-Parität ist damit nicht abgenommen.
Reale OpenWrt-/Qualcomm-NSS-Hardwaretests und vollständige externe Aggregator-
Referenz-Seeds bleiben offen.
