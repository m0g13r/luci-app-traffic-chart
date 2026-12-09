# Go180 – DNS-MAC-Scopes ueber gespeicherte IPv6-Identitaeten

Der ausgelieferte `trafficchart-agg` loest die Client-MAC fuer DNS nicht nur
ueber die aktuelle Nachbartabelle auf. `mac_of()` prueft in dieser Reihenfolge
`hmac`, die gespeicherte IPv6-Adresse-zu-MAC-Tabelle `amac` und anschliessend
die stabile Interface-ID-Tabelle `iidmac`. Das gilt sowohl beim Einlesen von
`dns.map`/`dns.old` als auch bei `dns_find()`.

Go hatte fuer beide Pfade bislang nur `ipMAC` (aktuelle Nachbareintraege)
verwendet. Sobald ein IPv6-NDP-Eintrag verschwand, verlor Go deshalb die
clientbezogene DNS-Zuordnung, obwohl das AWK-Original dieselbe Adresse ueber
`amac` oder eine andere IPv6-Praefixadresse ueber `iidmac` weiter aufloesen
konnte.

Go180 korrigiert alle betroffenen Stellen:

- `dnsClientMACMap()` erzeugt die MAC-Aliase beim Laden von `dns.map` und
  `dns.old` jetzt ueber `Aggregator.macOf()`.
- `dnsFind()` verwendet dieselbe `mac_of()`-Semantik fuer den Lookup.
- `dnsClientMACSignature()` beruecksichtigt aktuelle Nachbar-MACs, gespeicherte
  IPv6-Adress-MACs, IID-MACs und temporaere IID-Mehrdeutigkeiten. Aenderungen
  dieser Identitaetstabellen invalidieren die gecachten DNS-Aliase auch dann,
  wenn der Map-Commitmarker unveraendert bleibt.
- IPv4 bleibt auf die aktuelle Nachbartabelle beschraenkt; die zusaetzlichen
  Gedaechtnis-Lookups gelten fuer die IPv6-Identitaetsstufen wie im Original.

## Differential- und Regressionstests

- `TestDNSMACAliasesUseRememberedIPv6IdentityLikeBusyBoxAWK`: retained
  address-MAC (`amac`) und stable interface-ID (`iidmac`); vergleicht
  `iid_of()`/`mac_of()` aus dem ausgelieferten AWK-Quelltext unter BusyBox und
  prueft DNS-Aliasaufbau, Commitmarker-unabhaengige Invalidierung,
  `dnsLiveScopes` und anschliessenden Host-/App-Lookup.
- `TestDNSOldMapMACAliasUsesRememberedIPv6AddressLikeBusyBoxAWK`: prueft den
  entsprechenden `dns.old`-Pfad fuer gespeicherte IPv6-Adress-MACs.

## Verifikation in dieser Revision

- `go test ./internal/traffic -run '^TestDNS' -count=1`: bestanden.
- DNS-Seed-Differential gegen den ausgelieferten Aggregator: 4 Seeds bestanden.
- SNI/DNS-Prioritaets-Differential gegen den ausgelieferten Aggregator:
  4 Seeds bestanden.
- Neue MAC-Gedaechtnis-Tests mit `-race`: bestanden.
- `go vet ./...`: bestanden.
- `go test ./... -run '^$'`: Projektpakete und Tests kompilieren.
- Statischer Linux/amd64-Build: bestanden.
- `make verify-layout` und `sh -n openwrt/trafficchart`: bestanden.

Ein kombinierter Lauf mehrerer Aggregator-Seedgruppen ueberschritt das aeussere
Zeitlimit und ist nicht als bestanden ausgewiesen. Die uneingeschraenkte
Projekttestsuite, reale OpenWrt-/NSS-/PPE-Hardwaretests und die vollstaendige
funktionale 1:1-Gesamtabnahme bleiben offen.
