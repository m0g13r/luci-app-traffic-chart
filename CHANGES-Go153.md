# Go153 – SVCB-/HTTPS-Hints folgen dem Legacy-AWK-Parser

## Gefundene Abweichung

Der Go-Wire-Decoder hat SVCB-/HTTPS-Service-Parameter bisher strenger als das
Original behandelt: Er verlangte streng aufsteigende SvcParam-Keys und verwarf
AliasMode-Records mit Hint-Parametern vollständig.

`trafficchart-dns:handle_resp()` wertet dagegen die von tcpdump ausgegebene
Textdarstellung aus. Der zweite Antwortdurchlauf sucht innerhalb eines
HTTPS-/SVCB-RRs nach `ipv4hint` und `ipv6hint`, ohne die Parameterreihenfolge
zu prüfen. Der erste Durchlauf erkennt zusätzlich bei Priority `0` das
Alias-Ziel. Beide Verhaltensweisen können gleichzeitig wirksam werden.

Go153 bildet diesen Legacy-Vertrag nach:

- SvcParam-Keys dürfen in Wire-Reihenfolge verarbeitet werden, auch wenn sie
  nicht aufsteigend sortiert sind.
- Wiederholte Hint-Keys werden nicht allein wegen ihrer Wiederholung verworfen;
  alle längenkorrekten IPv4-/IPv6-Hint-Werte werden in Eingabereihenfolge
  übernommen.
- AliasMode erzeugt weiterhin den Alias-Eintrag, wenn das Ziel gültig und
  ungleich `.` ist.
- IPv4-/IPv6-Hints werden auch dann verarbeitet, wenn derselbe AliasMode-RR
  Hint-Parameter enthält.
- Ein AliasMode-RR mit Root-Ziel `.` erzeugt keinen Alias, seine gültigen Hints
  werden aber weiterhin verarbeitet.
- Strukturell abgeschnittene Parameter und Hint-Werte mit unpassender Länge
  werden weiterhin verworfen; frühere gültige Hints werden bei einem späteren
  Strukturfehler nicht teilweise veröffentlicht.

Das ist absichtlich Legacy-Kompatibilität. Die Tests enthalten Fälle, die
RFC-9460-Regeln zur Parameterreihenfolge bzw. AliasMode-Einschränkung verletzen.
Sie dokumentieren das beobachtete Verhalten des bestehenden Shell-Parsers und
sind keine Aussage, dass solche DNS-Nachrichten protokollkonform wären.

## Differential- und Regressionstests

`TestDNSSVCBHintOrderingAndAliasModeMatchShippedAWK` führt das unveränderte
`trafficchart-dns` mit BusyBox-AWK (`ONCE=1`) gegen synthetische, tcpdump-
normalisierte Textzeilen aus und vergleicht `dns.map` bytegenau mit Go. Die
Wire-Seite wird jeweils als echtes DNS-HTTPS-RR mit passender RDLENGTH und
SvcParam-Wire-Kodierung eingespielt.

Drei End-to-End-Fälle sind enthalten:

1. ServiceMode mit absteigender Hint-Key-Reihenfolge (`ipv6hint` vor
   `ipv4hint`): beide Adressen werden in derselben Reihenfolge gelernt.
2. AliasMode mit Ziel `edge.example` und beiden Hint-Typen: Alias-Beziehung
   und beide Hint-Adressen werden gelernt; die Hint-TTL wird durch die
   Alias-TTL begrenzt.
3. AliasMode mit Root-Ziel `.` und beiden Hint-Typen: kein Alias wird angelegt,
   die Hint-Adressen werden aber wie im Shell-Original verarbeitet.

`TestDecodeDNSHTTPSLegacyAcceptsRepeatedHintKeysAndAliasModeHints` prüft
zusätzlich wiederholte `ipv4hint`-Keys und die Kombination aus AliasMode und
Hint-Daten. Die strukturellen Negativtests bleiben für abgeschnittene Parameter,
Teilheader und ungültige Hint-Längen bestehen.

Vor dem Fix waren die Differentialfälle reproduzierbar rot: BusyBox-AWK
schrieb die beiden DNS-Map-Einträge, Go schrieb keinen. Nach dem Fix stimmen
die Go- und AWK-Ausgaben bytegenau überein.

## Verifikation in dieser Umgebung

- `go test -p 1 ./... -count=1 -timeout=90s` – PASS.
- `go test ./internal/traffic -run 'TestDNS|TestDecodeDNS|TestNativeDNS|TestDNSSVCB' -count=1 -timeout=120s` – PASS.
- Fokussierter Race-Lauf für SVCB-/HTTPS-Legacy-Verhalten und strukturelle Negativtests – PASS.
- `go vet ./...` – PASS.
- gofmt-Prüfung – PASS.
- `make verify-layout` – PASS.
- BusyBox-Shell-Syntaxprüfung der OpenWrt-/Original-Skripte – PASS.

Ein paralleler `go test ./...`-Aufruf ohne `-p 1` erreichte das äußere
Ausführungslimit; der kontrollierte serielle Gesamtlauf mit `-p 1` bestand.
Es wurden keine Cross-Builds oder Binaries erzeugt bzw. dem Projektarchiv
hinzugefügt.

Go153 schließt diese konkrete SVCB-/HTTPS-Textparserabweichung. Die vollständige
DNS-/Capture- und Gesamtsystem-Parität ist damit nicht abgenommen. Reale
OpenWrt-/Qualcomm-NSS-Hardwaretests und vollständige externe Aggregator-
Referenz-Seeds bleiben offen.
