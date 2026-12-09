# Go159 – Seed-Differential fuer DNS, SNI, rdns, IID-Mehrdeutigkeit und IPv4-mapped IPv6

Go159 erweitert die Aggregator-Seed-Harness (Go157/Go158) auf die
Hostnamen-Quellen und zwei bisher offene IPv6-Faelle. In dieser Runde ergab
sich **keine** Abweichung im Produktivcode: Der Go-Aggregator stimmt in allen
verglichenen Faellen mit dem ausgelieferten `trafficchart-agg` ueberein. Der
Wert liegt im Regressionsschutz.

## Neue Tests

- `aggregator_seed_dns_parity_test.go`
  - `TestAggregatorSeedDNSResolutionMatches...`: `dns.map`, `dns.old`,
    `rdns.map` (jeweils mit `.ver`). Szenarien: Client-Scope, MAC-Scope
    (zwei IPv4-Adressen einer MAC), Any-Client, mehrere Namen derselben
    registrierbaren Domain (-> Domain) und verschiedener Domains
    (mehrdeutig), App nur aus DNS, `dns.old` (abgelaufen, aber behalten),
    abgelaufene und fehlerhafte Zeilen, rdns mit `-` und abgelaufen.
  - `TestAggregatorSeedSNIAndDNSPriorities...`: zusaetzlich `sni.map`
    (exakter 4-Tupel, Client/Server-Fallback auch fuer QUIC, Mehrdeutigkeit,
    Any-Client, abgelaufen, fehlerhaft) und damit die Prioritaeten
    Netify/DNS/SNI/rdns.
- `aggregator_seed_v6_parity_test.go`: `v6Variant` mit
  - `ambiguous`: zweite MAC mit gleicher Interface-ID unter anderem
    ULA-Praefix (die IID darf nicht mehr aufloesen),
  - `mapped`: IPv4-mapped IPv6 (`::ffff:a.b.c.d`) fuer LAN- und WAN-Adressen.
- Festes Seed-Set je Test; `SEED_SWEEP=a-b` erweitert es fuer explorative
  Laeufe.

## Nachweis

Nach jedem Poll sind `apps`, `devices`, `hosts` (inkl. `top`) und `flows`
identisch. Sweeps ohne Abweichung: DNS 24 Seeds, SNI+DNS 20 Seeds, IPv6 28
Seeds (Go158). Negativkontrollen (Go-Seite ohne `dns.map`, ohne `dns.old`,
ohne rdns, ohne `sni.map`, ohne zweite MAC) lassen die Tests jeweils
anschlagen; die Eingaben beeinflussen das Ergebnis also nachweislich. Die
gemappten Seeds enthalten 51 gemappte von 186 Konntrack-Zeilen.

## Verifikation

`gofmt`, `go vet` (amd64, arm, mipsle, arm64) und `go test -p 1 ./...` sind
gruen (rund 167 s; die BusyBox-Seed-Tests entfallen mit `-short`).

## Grenzen des Nachweises / Offen

Weiterhin nicht verglichen: TC-/Link-Accounting, History-Buckets, Wi-Fi-Peer-
Zaehler, Router-Attribution (`ATTR_*`), `ALERT_GROUPS`/-Keywords und das
Gruppen-Feld der DNS-Map, `DNS_RESOLVERS`, Konfig-Varianten ausser `APP_MAX`,
Host-Refresh waehrend der Laufzeit, Raten (`*_bps`), wanduhrabhaengiges
Verhalten (APP_HOLD, GONE_GRACE, Ablauf waehrend des Laufs) sowie das
`wall_refresh()`-Gating aus Go156. Keine vollstaendige 1:1-Paritaet belegt.
