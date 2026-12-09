# Go332 – nDPI 4.14 Kerberos über TCP und UDP

Go332 ergänzt den Kerberos-Dissector aus nDPI 4.14 in der vorhandenen
nativen Go-DPI-Pipeline. Die Implementierung bleibt eigenständig in Go; es
werden weder CGO noch `libndpi` oder eine neue Laufzeitabhängigkeit ergänzt.

## Getrennte Protokoll-IDs

| Protokoll | Netify-ID | Netify-Master-ID | nDPI-4.14-Protokoll-/Detector-ID | Transport |
|---|---:|---:|---:|---|
| Kerberos | 111 | 111 | 111 | TCP und UDP |

Die Netify-Registry, der Reverse-Lookup und Text-/numerische Policy-Selektoren
sind für Kerberos ergänzt. Der Name wird als `KERBEROS` veröffentlicht.

## Paketregeln aus nDPI 4.14

- Kandidaten sind ausschließlich TCP-/UDP-Flows, bei denen Quell- oder
  Zielport 88 ist. Ein Porttreffer allein klassifiziert keinen Flow.
- Das Payload muss mindestens vier Bytes und insgesamt mehr als 64 Bytes
  enthalten.
- UDP verwendet die Datagrammlänge als erwartete Kerberos-Länge.
- TCP verwendet das vier Byte lange Big-Endian-Längenpräfix; die deklarierte
  Länge muss exakt der verbleibenden Payload entsprechen.
- Die deklarierte Kerberos-Länge muss kleiner als 12000 Bytes sein.
- Der Dissector sucht an den nDPI-Positionen 8 bis 15 (bei TCP nach dem
  Vier-Byte-Präfix) nach dem ASN.1-Marker `03 02 01`. Ein Marker mit dem
  Folgewert `0x05` wird bei der Suche übersprungen; der erste Marker mit einem
  anderen Folgewert beendet die Suche. Als Nachrichtentyp akzeptiert nDPI
  `0x0A`, `0x0C`, `0x1E`, `0x0D` und `0x0E`.
- TCP nutzt den vorhandenen sequenznummernbasierten Stream-Reassembler. Für
  Kerberos ist dessen Stream-Obergrenze auf 12003 Bytes begrenzt, passend zur
  nDPI-Grenze von weniger als 12000 Body-Bytes plus Vier-Byte-Präfix. Die
  höhere Grenze gilt nur für Kerberos und ändert nicht das Budget anderer
  TCP-Dissektoren.

## Capture und Policy

Der Linux-BPF-Kandidatenfilter lässt TCP und UDP Port 88 in IPv4 und IPv6
passieren. Die Benutzerraum-Erkennung validiert weiterhin Transport,
Längenpräfix und ASN.1-Marker. Netify-ID 111 wird auf nDPI-Detector-ID 111
zurückgeführt; `Kerberos=include` und numerische ID-Auswahl werden über die
bestehende Policy-Registry aufgelöst.

## Grenzen / verbleibende Paritätslücken

- Der nDPI-Dissector extrahiert bei bestimmten AS-REQ-/TGS-REP-Nachrichten
  zusätzliche Domänen-, Hostnamen- und Benutzernamen-Metadaten. Diese
  Metadatenextraktion ist in Go332 nicht portiert.
- nDPI nutzt einen Kerberos-spezifischen Puffer und einen Extra-Packet-Callback
  zur weiteren Betrachtung von Antworten. Go332 verwendet für die initiale
  Erkennung den allgemeinen begrenzten TCP-Stream-Reassembler; die
  Callback-/Metadaten-Semantik ist nicht vollständig nachgebildet.
- Die ASN.1-Prüfung bleibt absichtlich bei dem von nDPI verwendeten
  Signaturfenster. Eine vollständige RFC-4120-ASN.1-Decodierung,
  Ticket-Validierung, Kryptoanalyse oder Kerberos-Preauth-Auswertung ist nicht
  implementiert.
- Vollständige nDPI-4.14- oder Netify-Agent-v5.2-Parität ist weiterhin nicht
  erreicht. OpenWrt-Paketversion `317` bleibt unverändert; SDK-/IPK-Build und
  Routertest wurden in diesem Schritt nicht durchgeführt.

## Referenzen

- nDPI 4.14 `src/lib/protocols/kerberos.c`:
  https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/kerberos.c
- nDPI 4.14 Protokoll-IDs:
  https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h
- Netify Agent 4.5.13 `include/nd-protos.h` (Netify-ID und nDPI-Mapping):
  https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-protos.h

## Verifikation

Für Go332 erfolgreich ausgeführt:

- Go332-Kerberos-Erkennung, UDP-/TCP-Parser-Negativtests,
  ID-/Policy-Tests sowie IPv4-/IPv6-BPF-Kandidatenfiltertest:
  `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPIIdentifiesGo332|TestNativeDPIGo332|TestNetifyGo332|TestNetifyProtocolRegistryCarriesApplicationAndMasterIDs|TestNativeCaptureBPFRestrictsDirectTransportPorts' -count=1`
- Breitere native DPI-/Netify-/BPF-Regression:
  `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPI|TestNetify|TestNativeCaptureBPFRestrictsDirectTransportPorts' -count=1`
- Testkompilierung aller Pakete: `GOPROXY=off go test ./... -run '^$' -count=1`
- Build aller Pakete: `GOPROXY=off go build ./...`
- Vet aller Pakete: `GOPROXY=off go vet ./...`
- ZIP-Integritätsprüfung: `unzip -t traffic-port-go332.zip`

Die vollständige `go test ./...`-Testsuite wurde nicht ausgeführt. Ein echter
OpenWrt-SDK-/IPK-Build und ein Routertest wurden ebenfalls nicht durchgeführt.
