# Go334 – Kerberos-TGS-REP-Metadaten und Extra-Packet-Callback aus nDPI 4.14

Go334 setzt die Kerberos-Portierung aus Go332/Go333 fort. Der nDPI-4.14-
TGS-REP-Pfad `krb_parse()` und der nachgelagerte
`ndpi_search_kerberos_extra()`-Callback sind im nativen Go-DPI-Pfad ergänzt.
Die bestehende AS-REQ-/TGS-REQ-Erkennung, Netify-ID 111, Master-ID 111,
Policy-Zuordnung und Capture-Portauswahl bleiben bestehen.

## TGS-REP (`0x0D`)

- Der BER-Parser folgt den nDPI-Helfern `krb_decode_asn1_sequence_type()`,
  `krb_decode_asn1_string_type()`, `krb_decode_asn1_int_type()` und
  `krb_decode_asn1_blocks_skip()`.
- Wie im Referenzdissector beginnt `krb_parse()` bei Payload-Offset 8. Die
  Parserfolge validiert die Sequenz, `pvno == 5`, `msg-type == 0x0D`, die
  optionalen PADATA-/String-Blöcke und den Principal-Block.
- Domain wird aus dem ersten String nach den zwei vom C-Code übersprungenen
  Bytes gelesen. Hostname/Username stammen aus dem letzten Principal-String.
  Die nDPI-Verzweigung bei bereits gesetztem Flow-Hostname wird ebenfalls
  nachgebildet: Ist der Hostname bereits belegt, wird bei leerem Username der
  Principal mit `length - 1` als Username übernommen.
- Stringfelder aus `krb_parse()` werden auf 47 Bytes begrenzt, entsprechend den
  nDPI-Zielfeldern `char[48]`. Die vorhandenen Go333-AS-REQ-/TGS-REQ-Felder und
  deren bestehende Begrenzung wurden nicht umgebaut.
- DER-/BER-Parsing ist bewusst auf die nDPI-Parserfolge begrenzt und kein
  vollständiger RFC-4120-ASN.1-Decoder.

## Extra-Packet-Callback

- AS-REQ (`0x0A`) installiert den Callback für TCP und UDP.
- TGS-REQ (`0x0C`) installiert ihn nur für TCP.
- Ein erfolgreicher TGS-REP-Parse, AS-REP (`0x0E`) oder KRB-Error (`0x1E`)
  beendet den Callback.
- Die Obergrenze beträgt fünf Callback-Aufrufe. Wie in
  `ndpi_process_extra_packet()` wird der Zähler nur erhöht, wenn der Callback
  aktiv bleibt. Leere Pakete werden nicht dissektiert, zählen aber weiter,
  weil der Kerberos-Callback mit „weiter“ zurückkehrt. Nicht zusammenhängende
  TCP-Segmente laufen durch den vorhandenen begrenzten TCP-Stream-Reassembler.
- Zusätzlich gilt die vorhandene native Adapter-TTL von acht Sekunden für
  Extra-Packet-Zustände. nDPI selbst begrenzt diesen Callback über den
  Fünf-Paket-Zähler; die Zeitgrenze ist eine zusätzliche Go-Adaptergrenze.
- Erkannte TGS-REP-Metadaten aktualisieren beide Tuple-Richtungen und werden
  über das bereits vorhandene `dpi.map`- und Flow-JSON-Feldschema ausgegeben.

## Tests und Verifikation

Neue Go334-Tests prüfen TGS-REP Realm-/Hostname-/Username-Extraktion,
AS-REQ→TGS-REP über den TCP-Callback, bidirektionale Map-Aktualisierung,
die Fünf-Aufruf-Grenze einschließlich leerem Paket, TCP-vs-UDP-TGS-REQ,
vorhandene Hostname-Semantik und abgeschnittene BER-Eingaben.

Erfolgreich ausgeführt:

- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPIGo334|TestNativeDPIGo333' -count=1`
- `GOPROXY=off go test ./internal/traffic -run 'TestNativeDPI|TestNetify|TestNativeCaptureBPFRestrictsDirectTransportPorts' -count=1`
- `GOPROXY=off go test ./... -run '^$' -count=1`
- `GOPROXY=off go build ./...`
- `GOPROXY=off go vet ./...`

Die vollständige `go test ./...`-Testsuite und der Race-Lauf sind in dieser
Runde nicht als bestanden ausgewiesen. Der frühere Race-Lauf hatte das
Zeitlimit überschritten. OpenWrt-SDK-/IPK-Build und Routertest wurden nicht
durchgeführt; die Paketversion bleibt `317`.

## Weiter offene Grenzen

- Keine vollständige RFC-4120-ASN.1-/Ticketvalidierung, Preauthentication-
  Analyse, Ticketentschlüsselung oder Kerberos-Kryptografie.
- Der Go-Paketpfad kann TCP-Sequenzbereiche zur Stream-Reassembly erkennen,
  erhält aber kein eigenes nDPI-äquivalentes `tcp_retransmission`-Flag aus
  `networkPacket`; bereits konsumierte TCP-Sequenzbereiche werden durch den
  Reassembler nicht nochmals dissektiert.
- Die native Go-Adapter-TTL von acht Sekunden ist zusätzlicher Abbruchgrund
  neben dem nDPI-Fünf-Aufruf-Limit.
- Vollständige nDPI-4.14- und Netify-Agent-v5.2-Parität ist nicht erreicht.

## Referenzen

- nDPI 4.14 Kerberos-Dissector:
  https://github.com/ntop/nDPI/blob/4.14/src/lib/protocols/kerberos.c
- nDPI 4.14 BER-Längenparser:
  https://github.com/ntop/nDPI/blob/4.14/src/lib/ndpi_utils.c
- nDPI 4.14 Extra-Packet-Lifecycle (`ndpi_process_extra_packet()`):
  https://github.com/ntop/nDPI/blob/4.14/src/lib/ndpi_main.c
- nDPI 4.14 Protokoll-IDs:
  https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h
- Netify Agent 4.5.13 Protokollzuordnung:
  https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-protos.h
