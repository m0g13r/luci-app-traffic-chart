# Go154 – IPv4-mapped IPv6 bleibt im DNS- und Conntrack-Labelpfad IPv6

## Gefundene Abweichung

Das unveraenderte `trafficchart-dns` normalisiert Client- und Zieladressen mit
`v6full()`. IPv4-mapped IPv6 (`::ffff:a.b.c.d`) bleibt deshalb eine IPv6-Adresse
und wird als acht Hextets in `dns.map` gespeichert. Der Go-Pfad verwendete an
mehreren DNS-Grenzen `canonicalIP()` bzw. `Unmap()` und wandelte dieselbe
Adresse vor dem Schreiben oder Lookup in IPv4 um. Damit gingen DNS-Map-Eintraege
und clientbezogene Lookups verloren oder kollidierten mit echten IPv4-Tupeln.

Die erste Korrektur nur im DNS-Parser waere nicht ausreichend gewesen: Der
Linux-Conntrack-Netlink-Decoder entpackte IPv4-mapped IPv6 bereits beim Lesen
der 128-Bit-Attribute. Der Procfs-ESP/AH-Abgleich und die Anzeigeform
`v6short(v6full(addr))` hatten dieselbe Familien-Verwechslung.

## Aenderungen

- Der Netify-Resolver verwendet fuer Flow-Tupel denselben familienerhaltenden
  Schluessel wie `apps.map`; `addrKey()` bleibt ausschliesslich fuer den
  getrennten Host-/Device-Identitaetsraum.
- `loadRDNS()` normalisiert `rdns.map`-Adressen mit der AWK-kompatiblen
  `legacyAggregatorV6Full()`-Regel, damit vollstaendige gemappte IPv6-Schluessel
  beim Laden nicht zu IPv4 entpackt werden.
- SNI-Flow-Tupel, Pre-/Post-NAT-Lookups und persistierte
  `sni.invalidate`-Eintraege behalten dieselbe 128-Bit-Identitaet.
- Skip-Diagnostik verwendet familienerhaltende Flow- und Quellschluessel;
  gemappte IPv6-Quellen kollidieren nicht mehr mit echten IPv4-Quellen.
- `canonicalDNSIP()` bildet die familiaerhaltende `v6full()`-Normalisierung fuer
  DNS-Client-, DNS-Answer-, DNS-Map- und Lookup-Schluessel ab. Mapped IPv6 wird
  in acht vollstaendige Hextets expandiert und nicht auf IPv4 entpackt.
- DNS-AAAA- und SVCB-/HTTPS-IPv6-Hints, Query-/Response-Clientadressen,
  `dns.map`-Schreib- und Lesewege sowie `dnsFind()` verwenden den DNS-spezifischen
  Schluesselraum.
- Der ctnetlink-Decoder behaelt bei `nfProtoIPv6` die vollstaendigen 16 Bytes.
  Ein IPv4-mapped Wert in einem IPv6-Tupel bleibt `netip.Addr.Is4In6()`.
- Der Procfs-ESP/AH-Identitaetsabgleich behaelt dieselbe IPv6-Familie, so dass
  die SPI-Zuordnung zu einem gemappten ctnetlink-Tupel passt.
- `trafficClass` fuehrt einen separaten `remoteKey` fuer den vollen
  DNS-/Flow-Map-Schluessel. Die angezeigte Remote-Adresse folgt `v6short()` und
  behält ebenfalls das gemappte IPv6-Format.
- `Flow.Key()` kollabiert gemappte IPv6-Tupel nicht mit einer echten IPv4-
  Verbindung.
- `addrKey()` bleibt ein separater Host-/Device-Identitaetsraum; seine
  IPv4-Mapped-Behandlung wird nicht pauschal auf DNS- und Flow-Label-Schluessel
  uebertragen.

## Differential- und Regressionstests

- `TestDNSIPv4MappedAAAAAddressMatchesShippedBusyBoxAWK` vergleicht den
  gemappten AAAA-Datensatz bytegenau mit `trafficchart-dns` unter BusyBox-AWK,
  liest die erzeugte Map erneut ein und prueft den DNS-Lookup.
- `TestDNSIPv4MappedClientAddressMatchesShippedBusyBoxAWK` prueft die gemappte
  Clientadresse in der `dns.map`-Spalte gegen das Shell-Original.
- `TestParseConntrackDumpPreservesIPv4MappedIPv6TupleFamily` verfolgt ein
  gemapptes IPv6-Tupel durch ctnetlink-Decoding und Flow-Klassifizierung,
  einschliesslich Remote-Key und Trennung von einer echten IPv4-Verbindung.
- `TestParseProcSecurityAssociationPreservesIPv4MappedIPv6Identity` prueft,
  dass die Procfs-SPI-Zuordnung gemappte IPv6-Tupel wiedererkennt.
- `TestTrafficClassDNSRemoteKeyPreservesIPv4MappedIPv6` prueft DNS-Schluessel,
  Client-/Remote-Lookup und die `v6short()`-Anzeigeform.
- `TestLegacyIPv6ShortMatchesAWKDisplayFormatting` deckt die gemappte
  IPv6-Darstellung zusaetzlich ab.
- `TestResolveLabelsUsesMappedIPv6NetifyTupleKey` prueft einen gemappten
  Netify-Tupel-Lookup fuer App und Host.
- `TestRDNSMapReaderPreservesMappedIPv6KeyLikeBusyBoxAWK` vergleicht den
  RDNS-Map-Schluessel byte-/wertgleich mit dem originalen BusyBox-AWK.
- `TestFlowSNILookupUsesMappedIPv6TupleKey` und
  `TestSNIInvalidationReaderPreservesMappedIPv6TupleKey` pruefen SNI-Map- und
  Invalidierungsidentitaet.
- `TestSkipDiagnosticsKeepsMappedIPv6SeparateFromIPv4` stellt getrennte
  Flow-Baselines und Quellzaehler fuer IPv4 und mapped IPv6 sicher.

## Verifikation in dieser Umgebung

- `go test -p 1 -parallel 1 ./... -count=1 -timeout=90s` – PASS (beide Pakete).
- `go test -p 1 -parallel 1 ./internal/traffic -count=1 -timeout=90s` – PASS.
- Fokussierter Race-Lauf fuer DNS, Netlink, Procfs, Netify, RDNS, SNI und
  Skip-Diagnostik – PASS.
- `go test -p 1 ./internal/traffic -run 'Test(ParseConntrackDump|ParseProcSecurityAssociation|AnnotateSecurityAssociation|Conntrack|DNS|DecodeDNS|NativeDNS|TrafficClassDNSRemoteKey|LegacyIPv6Short)' -count=1 -timeout=90s` – PASS.
- Fokussierter Race-Lauf fuer ctnetlink, Procfs-SPI, DNS-Map und `v6short()` – PASS.
- `go test -p 1 ./cmd/trafficchartd -count=1` – PASS.
- `go vet ./...`, gofmt, `make verify-layout` und BusyBox-Shellsyntax – PASS.

Das Go154-Archiv enthaelt nur Quellcode, Tests, Originalskripte und
Dokumentation. Es enthaelt keine Binaries, Cross-Builds oder Build-Verzeichnisse.

Go154 schliesst weitere konkrete IPv4-mapped-IPv6-Abweichungen in den DNS-,
Netify-, RDNS-, SNI-, Conntrack- und Skip-Diagnostikpfaden. Die vollstaendige
funktionale 1:1-Paritaet ist damit nicht abgenommen. Vollstaendige externe
Aggregator-Referenz-Seeds und reale OpenWrt-/Qualcomm-NSS-Hardwaretests bleiben
Gegenstand der weiteren Portierung.
